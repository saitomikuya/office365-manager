import base64
import hashlib
import os
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet


def _normalize_fernet_key(raw: str) -> bytes:
    """Accept either a valid Fernet base64 key or an arbitrary passphrase."""
    candidate = raw.strip().encode("utf-8")
    try:
        Fernet(candidate)
        return candidate
    except Exception:
        digest = hashlib.sha256(candidate).digest()
        return base64.urlsafe_b64encode(digest)


class Settings:
    """Application settings loaded from environment variables."""

    def __init__(self) -> None:
        self.app_name: str = "Office365 Manager"
        self.app_version: str = "2.7.10"

        default_data_dir = "/data"
        self.data_dir: Path = Path(os.environ.get("DATA_DIR", default_data_dir))
        self.port: int = int(os.environ.get("PORT", "5000"))
        self.timezone: str = os.environ.get("TZ", "Asia/Shanghai")

        self.admin_username: str = os.environ.get("ADMIN_USERNAME", "admin").strip() or "admin"
        self.admin_password: str = os.environ.get("ADMIN_PASSWORD", "admin")

        self.session_ttl_hours: int = int(os.environ.get("SESSION_TTL_HOURS", "24"))
        self.cookie_name: str = "o365_session"
        cookie_secure_env = os.environ.get("COOKIE_SECURE", "false").strip().lower()
        self.cookie_secure: bool = cookie_secure_env in ("1", "true", "yes", "on")

        # Resolve static frontend directory
        env_static = os.environ.get("STATIC_DIR")
        if env_static:
            self.static_dir: Path = Path(env_static)
        else:
            project_root = Path(__file__).resolve().parent.parent.parent
            docker_static = Path("/app/static")
            if docker_static.exists():
                self.static_dir = docker_static
            elif (project_root / "static").exists():
                self.static_dir = project_root / "static"
            else:
                self.static_dir = project_root / "frontend" / "dist"

        self.seed_sku_path: Path = Path(__file__).resolve().parent / "data" / "sku_product_mapping.json"

        self._encryption_key: Optional[bytes] = None
        self._secret_key: Optional[str] = None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "app.db"

    @property
    def tasks_dir(self) -> Path:
        return self.data_dir / "tasks"

    @property
    def master_key_path(self) -> Path:
        return self.data_dir / ".master.key"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.tasks_dir.mkdir(parents=True, exist_ok=True)

    def get_encryption_key(self) -> bytes:
        if self._encryption_key is not None:
            return self._encryption_key

        env_key = os.environ.get("ENCRYPTION_KEY", "").strip()
        if env_key:
            self._encryption_key = _normalize_fernet_key(env_key)
            return self._encryption_key

        self.ensure_dirs()
        key_file = self.master_key_path
        if key_file.exists():
            content = key_file.read_text(encoding="utf-8").strip()
            if content:
                self._encryption_key = _normalize_fernet_key(content)
                return self._encryption_key

        new_key = Fernet.generate_key()
        key_file.write_bytes(new_key)
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        self._encryption_key = new_key
        return self._encryption_key

    def get_secret_key(self) -> str:
        if self._secret_key is not None:
            return self._secret_key
        env_secret = os.environ.get("SECRET_KEY", "").strip()
        if env_secret:
            self._secret_key = env_secret
            return self._secret_key
        # Deterministically derive from master encryption key so sessions survive restarts
        derived = hashlib.sha256(b"o365-session:" + self.get_encryption_key()).hexdigest()
        self._secret_key = derived
        return self._secret_key


settings = Settings()
