import hashlib
import hmac
import re
import secrets
import string
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, Optional, Tuple
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from fastapi import HTTPException, Request, status

from app.config import settings

# Scrypt parameters compatible with Python 3.9+ stdlib
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 64

_PASSWORD_SYMBOLS = "!@#$%^&*()-_=+[]{}.,?"


def _derive_scrypt(plain: str, salt: bytes, dklen: int = _SCRYPT_DKLEN) -> bytes:
    kdf = Scrypt(salt=salt, length=dklen, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return kdf.derive(plain.encode("utf-8"))


def hash_password(plain: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _derive_scrypt(plain, salt, _SCRYPT_DKLEN)
    return "scrypt${}${}".format(salt.hex(), digest.hex())


def verify_password(plain: str, stored: str) -> bool:
    try:
        parts = stored.split("$")
        if len(parts) != 3 or parts[0] != "scrypt":
            return False
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
        actual = _derive_scrypt(plain, salt, len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def check_password_complexity(password: str) -> Tuple[bool, Optional[str]]:
    """Validate Microsoft 365 password complexity requirements."""
    if not password or len(password) < 8:
        return False, "密码长度至少为 8 位"
    if len(password) > 256:
        return False, "密码长度不能超过 256 位"
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)
    if not (has_lower and has_upper and has_digit and has_symbol):
        return False, "密码需同时包含大写字母、小写字母、数字和特殊符号"
    return True, None


def generate_strong_password(length: int = 14) -> str:
    length = max(12, min(length, 32))
    chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(_PASSWORD_SYMBOLS),
    ]
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits + _PASSWORD_SYMBOLS
    chars.extend(secrets.choice(alphabet) for _ in range(length - 4))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


class SecretCipher:
    """Encrypt and decrypt sensitive secrets (tenant client_secret, task passwords) using Fernet."""

    def __init__(self, key: Optional[bytes] = None) -> None:
        self._key = key

    def _fernet(self) -> Fernet:
        key = self._key if self._key is not None else settings.get_encryption_key()
        return Fernet(key)

    def encrypt(self, value: str) -> str:
        if value is None:
            return ""
        return self._fernet().encrypt(value.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str) -> str:
        if not token:
            return ""
        try:
            return self._fernet().decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("无法解密敏感数据，请检查 ENCRYPTION_KEY 或 .master.key 是否一致") from exc


cipher = SecretCipher()


def get_client_ip(request: Request) -> str:
    # Uvicorn processes forwarded headers only for explicitly trusted proxies.
    return request.client.host if request.client else "unknown"


def session_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def request_token(request: Request) -> str:
    token = request.cookies.get(settings.cookie_name, "")
    header = request.headers.get("authorization", "")
    return token or (header[7:].strip() if header.lower().startswith("bearer ") else "")


class LoginRateLimiter:
    """Simple in-memory sliding-window rate limiter against brute-force logins."""

    def __init__(
        self,
        max_attempts: int = 10,
        window_seconds: int = 300,
        max_keys: int = 10000,
        error_detail: str = "登录失败次数过多，请稍后再试",
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self.error_detail = error_detail
        self._failures: Dict[str, Deque[float]] = defaultdict(deque)

    def _cleanup_stale(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale_keys = [k for k, q in self._failures.items() if not q or q[-1] < cutoff]
        for k in stale_keys:
            self._failures.pop(k, None)

    def _prune(self, key: str, now: float) -> Deque[float]:
        if key not in self._failures:
            return deque()
        q = self._failures[key]
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if not q:
            self._failures.pop(key, None)
            return deque()
        return q

    def check(self, key: str) -> None:
        now = time.monotonic()
        if len(self._failures) > self.max_keys:
            self._cleanup_stale(now)
        q = self._prune(key, now)
        if len(q) >= self.max_attempts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=self.error_detail,
            )

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        if len(self._failures) > self.max_keys:
            self._cleanup_stale(now)
        q = self._prune(key, now)
        q.append(now)
        self._failures[key] = q

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


def encode_graph_ref(ref: str) -> str:
    """Validate and URL-encode a Graph user/object ID or UPN for path interpolation."""
    clean = (ref or "").strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean or "?" in clean or "\r" in clean or "\n" in clean:
        raise ValueError("无效的对象标识")
    return quote(clean, safe="@.-_")


def escape_odata_str(value: str) -> str:
    """Escape single quotes for OData string literals."""
    return str(value).replace("'", "''")


def sanitize_spreadsheet_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection (CWE-1236) in exported CSV/XLSX string cells."""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def build_content_disposition(filename: str) -> str:
    """Build an RFC 5987 Content-Disposition header safe for UTF-8/Chinese filenames."""
    clean = filename.replace('"', "").replace("\r", "").replace("\n", "").strip() or "download"
    ascii_fallback = re.sub(r"[^A-Za-z0-9._-]+", "_", clean).strip("_.") or "download"
    if "." in clean and "." not in ascii_fallback:
        ext = clean.rsplit(".", 1)[-1]
        ext_ascii = re.sub(r"[^A-Za-z0-9]+", "", ext)
        if ext_ascii:
            ascii_fallback = f"download.{ext_ascii}"
    encoded = quote(clean, safe="")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"


login_rate_limiter = LoginRateLimiter()
public_check_rate_limiter = LoginRateLimiter(
    max_attempts=20,
    window_seconds=60,
    error_detail="查重请求过于频繁，请稍后再试",
)
public_invalid_code_rate_limiter = LoginRateLimiter(
    max_attempts=10,
    window_seconds=900,
    error_detail="注册码尝试失败次数过多，请 15 分钟后再试",
)
public_submit_rate_limiter = LoginRateLimiter(
    max_attempts=10,
    window_seconds=3600,
    error_detail="提交注册过于频繁，请稍后再试",
)


def claim_operation(db, scope: str, key: Optional[str]) -> None:
    """Reject a duplicated submission even after a browser or service restart."""
    if not key:
        return  # Existing API clients can opt in by sending Idempotency-Key.
    from datetime import timedelta
    from sqlalchemy import delete
    from sqlalchemy.dialects.sqlite import insert
    from app.db.models import SubmittedOperation, utcnow
    if not re.fullmatch(r"[a-zA-Z0-9._-]{16,80}", key):
        raise HTTPException(400, "操作标识无效，请刷新后重试")
    result = db.execute(insert(SubmittedOperation).values(key=f"{scope}:{key}").on_conflict_do_nothing())
    if not result.rowcount:
        raise HTTPException(409, "此操作已提交，请先核实结果，勿重复操作")
    db.execute(delete(SubmittedOperation).where(SubmittedOperation.created_at < utcnow() - timedelta(days=7)))


def get_current_admin(request: Request) -> str:
    from app.db.models import AdminSession, AdminUser
    from app.db.database import db_session
    from sqlalchemy import select
    token = request_token(request)
    if token:
        with db_session() as db:
            account = db.scalar(
                select(AdminUser).join(AdminSession, AdminSession.username == AdminUser.username)
                .where(AdminSession.digest == session_digest(token), AdminSession.expires > int(time.time()))
            )
            if account:
                if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                    claim_operation(db, f"admin{account.id}", request.headers.get("idempotency-key"))
                return account.username
    raise HTTPException(401, "登录已过期，请重新登录")
