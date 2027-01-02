import asyncio
import hashlib
import logging
from contextlib import contextmanager
from contextvars import ContextVar
import math
from datetime import timezone
from email.utils import parsedate_to_datetime
import random
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.services.graph_gate import GraphGate

_dispatch = ContextVar("task_dispatch", default=None)


@contextmanager
def task_dispatch(before_send=None, after_send=None):
    """Task-local hooks also cover token waits, backoff and nested license calls."""
    token = _dispatch.set((before_send, after_send) if before_send else None)
    try:
        yield
    finally:
        _dispatch.reset(token)


CLOUD_ENDPOINTS: Dict[str, Dict[str, str]] = {
    "global": {
        "name": "国际版 (Global)",
        "authority": "https://login.microsoftonline.com",
        "graph_base": "https://graph.microsoft.com/v1.0",
        "scope": "https://graph.microsoft.com/.default",
    },
    "china": {
        "name": "世纪互联 (21Vianet)",
        "authority": "https://login.chinacloudapi.cn",
        "graph_base": "https://microsoftgraph.chinacloudapi.cn/v1.0",
        "scope": "https://microsoftgraph.chinacloudapi.cn/.default",
    },
}

_RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
_MAX_RETRIES = 5

_TRACE_PATTERNS = [
    re.compile(r"(?:trace\s*id|trace_id)\s*[:=].*$", re.IGNORECASE),
    re.compile(r"(?:correlation\s*id|correlation_id)\s*[:=].*$", re.IGNORECASE),
    re.compile(r"(?:request\s*id|request-id|client-request-id)\s*[:=].*$", re.IGNORECASE),
    re.compile(r"(?:timestamp|date)\s*[:=].*$", re.IGNORECASE),
]
_ISO_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?")
_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")


def get_cloud_config(cloud_env: str) -> Dict[str, str]:
    env = (cloud_env or "global").strip().lower()
    if env not in CLOUD_ENDPOINTS:
        env = "global"
    return CLOUD_ENDPOINTS[env]


def normalize_error_message(message: str) -> str:
    """Normalize Graph API errors by removing dynamic IDs, timestamps, and JSON tails."""
    if not message:
        return "未知错误"
    text = message.strip().replace("\r", " ").replace("\n", " ")

    # Truncate trailing JSON payloads if preceded by a label
    if "{" in text and "}" in text:
        prefix = text.split("{", 1)[0].strip(" :：-")
        if prefix:
            text = prefix

    for pattern in _TRACE_PATTERNS:
        text = pattern.sub("", text).strip()

    text = _ISO_TS_RE.sub("<time>", text)
    text = _GUID_RE.sub("<id>", text)
    text = re.sub(r"\s+", " ", text).strip(" ,.;:|-")
    return text[:240] if text else "未知错误"


@dataclass
class GraphCredentials:
    org_id: str
    cloud_env: str
    tenant_id: str
    client_id: str
    client_secret: str
    config_version: str = ""

    @property
    def tenant_key(self) -> str:
        return f"tenant:{self.cloud_env.lower()}:{self.tenant_id.strip().lower()}"

    @property
    def version(self) -> str:
        # Never put the actual credential into a cache key.
        return hashlib.sha256(self.client_secret.encode()).hexdigest()


class GraphAPIError(Exception):
    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        error_code: Optional[str] = None,
        raw_body: Optional[Any] = None,
        retry_after: int = 0,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.raw_body = raw_body
        self.retry_after = retry_after


def extract_batch_error_message(status_code: int, body: Any) -> str:
    """Extract a readable error message from a Graph /$batch sub-response."""
    if status_code >= 500:
        return "写入结果待核实，请先核对目录状态"
    if isinstance(body, dict):
        err_obj = body.get("error")
        if isinstance(err_obj, dict):
            msg = err_obj.get("message") or err_obj.get("code")
            if msg:
                return str(msg)
        elif isinstance(err_obj, str) and err_obj.strip():
            return err_obj.strip()
    if isinstance(body, str) and body.strip():
        return body.strip()[:300]
    return f"HTTP {status_code}"


class GraphClient:
    """Unified async Microsoft Graph API client supporting Global and China (21Vianet) clouds.

    Features:
    - Tenant-scoped access token caching with per-org asyncio.Lock deduplication
    - Automatic token refresh on expiry (120s safety margin) and HTTP 401
    - Automatic retry with Retry-After support and exponential backoff on 429/5xx
    - Full @odata.nextLink pagination helper
    """

    def __init__(self, max_retries: int = _MAX_RETRIES) -> None:
        self._http: Optional[httpx.AsyncClient] = None
        self._token_cache: Dict[str, Tuple[str, float]] = {}
        self._token_failures: Dict[str, Tuple[float, int, str]] = {}
        self._persistent_cooldowns = False
        self._token_locks: Dict[str, asyncio.Lock] = {}
        self._tenant_cooldown_until: Dict[str, float] = {}
        self.gate = GraphGate()
        self._max_retries = max_retries

    def start(self) -> None:
        if self._http is None or self._http.is_closed:
            limits = httpx.Limits(max_connections=100, max_keepalive_connections=40)
            timeout = httpx.Timeout(connect=15.0, read=45.0, write=30.0, pool=15.0)
            self._http = httpx.AsyncClient(limits=limits, timeout=timeout)

    async def close(self) -> None:
        if self._http is not None and not self._http.is_closed:
            await self._http.aclose()
        self._http = None

    def _client(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            self.start()
        assert self._http is not None
        return self._http

    def _get_lock(self, cache_key: str) -> asyncio.Lock:
        lock = self._token_locks.get(cache_key)
        if lock is None:
            lock = asyncio.Lock()
            self._token_locks[cache_key] = lock
        return lock

    def restore_cooldowns(self) -> None:
        from sqlalchemy import delete, select
        from app.db.database import db_session
        from app.db.models import GraphCooldown

        self._tenant_cooldown_until.clear()
        now = time.time()
        with db_session() as db:
            db.execute(delete(GraphCooldown).where(GraphCooldown.until <= now))
            for row in db.scalars(select(GraphCooldown)):
                self._tenant_cooldown_until[row.tenant_key] = time.monotonic() + (row.until - now)
                self.gate.throttled(row.tenant_key)
        self._persistent_cooldowns = True

    def _note_tenant_cooldown(self, key: str, wait_s: float) -> None:
        until = time.monotonic() + max(0.0, wait_s)
        self._tenant_cooldown_until[key] = max(self._tenant_cooldown_until.get(key, 0), until)
        self.gate.throttled(key)
        if self._persistent_cooldowns and wait_s > 0:
            from app.db.database import db_session
            from app.db.models import GraphCooldown
            try:
                with db_session() as db:
                    deadline = math.ceil(time.time() + self._tenant_cooldown_until[key] - time.monotonic())
                    db.merge(GraphCooldown(tenant_key=key, until=deadline))
            except Exception:
                # Admission must still stop even when SQLite is unavailable.
                logging.getLogger(__name__).exception("Cannot persist Graph cooldown")

    def cooldown(self, creds: GraphCredentials) -> float:
        return max(0.0, max(self._tenant_cooldown_until.get(k, 0.0)
                            for k in (creds.tenant_key, creds.org_id)) - time.monotonic())

    def _rate_error(self, seconds: float) -> GraphAPIError:
        return GraphAPIError(
            f"微软要求稍后再试。此组织将在 {math.ceil(seconds)} 秒后恢复，其他组织可继续使用。",
            status_code=429, error_code="TooManyRequests", retry_after=max(1, math.ceil(seconds)),
        )

    async def _send(self, creds, method, url, kind, attempt=0, **kwargs):
        while True:
            remaining = self.cooldown(creds)
            if remaining > 10:
                raise self._rate_error(remaining)
            if remaining:
                await asyncio.sleep(remaining)
                continue
            async with self.gate.slot(creds.tenant_key, kind, lambda: not self.cooldown(creds)) as admitted:
                if not admitted:
                    continue
                # No await between final admission and entering the HTTP client.
                # This point serializes with task controls on the same event loop.
                hooks = _dispatch.get()
                if hooks:
                    hooks[0](kind)
                response = None
                try:
                    response = await self._client().request(method, url, **kwargs)
                except httpx.TimeoutException:
                    self.gate.note("timeouts")
                    raise
                finally:
                    if hooks and kind == "write":
                        rejected = response is not None and 400 <= response.status_code < 500 and response.status_code != 408
                        hooks[1](rejected)
                # Register cooldown before a queued sibling can start.
                if response.status_code == 429 or (
                    response.status_code == 503 and "retry-after" in response.headers
                ):
                    self._note_tenant_cooldown(creds.tenant_key, self._parse_retry_after(response, attempt))
                return response

    def invalidate_org_token(self, org_id: str) -> None:
        for key in list(self._token_failures):
            if key.startswith(f"{org_id}:"):
                self._token_failures.pop(key, None)
        keys_to_drop = [k for k in self._token_cache.keys() if k == org_id or k.startswith(f"{org_id}:")]
        for k in keys_to_drop:
            self._token_cache.pop(k, None)


    def _cache_key(self, creds: GraphCredentials) -> str:
        return f"{creds.org_id}:{creds.tenant_key}:{creds.client_id}:{creds.version}"

    async def get_access_token(self, creds: GraphCredentials, force_refresh: bool = False) -> str:
        if not creds.tenant_id or creds.tenant_id.strip().lower() == "none":
            raise GraphAPIError("租户 ID 无效", status_code=400, error_code="InvalidTenantId")
        if not creds.client_id or not creds.client_secret:
            raise GraphAPIError("缺少 Client ID 或 Client Secret", status_code=400, error_code="MissingCredentials")

        cache_key = self._cache_key(creds)
        now = time.monotonic()

        previous = self._token_cache.get(cache_key)
        if not force_refresh and previous and previous[1] > now + 120:
            return previous[0]

        lock = self._get_lock(cache_key)
        async with lock:
            now = time.monotonic()
            failure = self._token_failures.get(cache_key)
            if failure and failure[0] > now:
                raise GraphAPIError("此组织的应用凭据未通过验证，请检查租户、应用和密钥后重新检测。",
                                    status_code=failure[1], error_code=failure[2])
            self._token_failures.pop(cache_key, None)
            cached = self._token_cache.get(cache_key)
            if cached and cached[1] > now + 120 and (not force_refresh or cached is not previous):
                return cached[0]

            cloud = get_cloud_config(creds.cloud_env)
            token_url = f"{cloud['authority']}/{creds.tenant_id.strip()}/oauth2/v2.0/token"
            form_data = {
                "client_id": creds.client_id.strip(),
                "client_secret": creds.client_secret,
                "scope": cloud["scope"],
                "grant_type": "client_credentials",
            }
            try:
                resp = await self._send(creds, "POST", token_url, "token", data=form_data)
            except httpx.HTTPError as exc:
                raise GraphAPIError(f"获取访问令牌网络异常: {exc}", error_code="NetworkError") from exc

            if resp.status_code == 429 or (resp.status_code == 503 and self.cooldown(creds)):
                raise self._rate_error(self.cooldown(creds))
            if resp.status_code != 200:
                err_code = None
                err_msg = resp.text
                raw = None
                try:
                    raw = resp.json()
                    err_code = raw.get("error")
                    err_msg = raw.get("error_description") or raw.get("error") or resp.text
                except Exception:
                    pass
                if resp.status_code in (400, 401, 403):
                    if len(self._token_failures) >= 2000:
                        self._token_failures.pop(next(iter(self._token_failures)))
                    self._token_failures[cache_key] = (time.monotonic() + 60, resp.status_code, str(err_code or "InvalidClient"))
                raise GraphAPIError(
                    f"获取访问令牌失败: {err_msg}",
                    status_code=resp.status_code,
                    error_code=err_code,
                    raw_body=raw,
                )

            try:
                payload = resp.json()
                access_token = payload.get("access_token")
                expires_in = int(payload.get("expires_in", 3600))
            except (AttributeError, ValueError, TypeError) as exc:
                raise GraphAPIError("令牌响应格式异常，请稍后再试") from exc
            if not access_token:
                raise GraphAPIError("令牌响应中未包含 access_token", status_code=resp.status_code)
            self._token_cache[cache_key] = (access_token, time.monotonic() + max(expires_in, 0))
            return access_token

    def _parse_retry_after(self, resp: httpx.Response, attempt: int) -> float:
        return self._retry_seconds(resp.headers.get("retry-after"), attempt)

    @staticmethod
    def _retry_seconds(value: Any, attempt: int) -> float:
        if value is not None:
            try:
                delay = float(value)
                if math.isfinite(delay):
                    return max(0.05, delay)
            except (ValueError, TypeError):
                try:
                    at = parsedate_to_datetime(str(value))
                    if at.tzinfo is None:
                        at = at.replace(tzinfo=timezone.utc)
                    return max(0.05, at.timestamp() - time.time())
                except (ValueError, TypeError, OverflowError):
                    pass
        return min(2.0 ** attempt, 30.0) + random.uniform(0.05, 0.5)

    def _extract_error(self, resp: httpx.Response) -> Tuple[Optional[str], str, Any]:
        raw = None
        err_code = None
        msg = resp.text or f"HTTP {resp.status_code}"
        try:
            raw = resp.json()
            err_obj = raw.get("error") if isinstance(raw, dict) else None
            if isinstance(err_obj, dict):
                err_code = err_obj.get("code")
                msg = err_obj.get("message") or msg
            elif isinstance(err_obj, str):
                msg = err_obj
        except Exception:
            pass
        return err_code, msg, raw

    async def request(
        self,
        creds: GraphCredentials,
        method: str,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        allow_404: bool = False,
    ) -> Any:
        cloud = get_cloud_config(creds.cloud_env)
        if endpoint.startswith("http://") or endpoint.startswith("https://"):
            from urllib.parse import urlsplit
            target = urlsplit(endpoint)
            if target.scheme != "https" or target.netloc.lower() != urlsplit(cloud["graph_base"]).netloc.lower():
                raise GraphAPIError("目录分页地址不匹配，已停止读取")
            url = endpoint
        else:
            path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
            url = f"{cloud['graph_base']}{path}"

        read = method.upper() in ("GET", "HEAD")
        is_count = endpoint.endswith("/$count") or endpoint.endswith("$count")
        token_refreshed = False
        last_exc: Optional[Exception] = None

        for attempt in range(self._max_retries + 1):
            token = await self.get_access_token(creds, force_refresh=False)
            token_key = self._cache_key(creds)
            token_entry = self._token_cache.get(token_key)
            headers: Dict[str, str] = {
                "Authorization": f"Bearer {token}",
                "Accept": "text/plain" if is_count else "application/json",
            }
            if json_body is not None:
                headers["Content-Type"] = "application/json"
            if extra_headers:
                headers.update(extra_headers)

            try:
                resp = await self._send(
                    creds, method.upper(), url, "read" if read else "write", attempt,
                    headers=headers, params=params if not endpoint.startswith("http") else None,
                    json=json_body,
                )
            except httpx.HTTPError as exc:
                if not read:
                    self.gate.note("uncertain")
                    raise GraphAPIError("写入结果待核实，请先核对目录状态", error_code="WriteUncertain") from exc
                last_exc = exc
                if attempt < self._max_retries:
                    await asyncio.sleep(min(2.0 ** attempt, 15.0) + random.uniform(0.05, 0.3))
                    continue
                raise GraphAPIError(f"Graph API 网络异常: {exc}", error_code="NetworkError") from exc

            # Handle expired/revoked token once
            if resp.status_code == 401 and not token_refreshed:
                token_refreshed = True
                # Discard only the generation that actually failed. Concurrent 401s
                # must not discard a token just refreshed by another request.
                if token_entry and self._token_cache.get(token_key) is token_entry:
                    self._token_cache.pop(token_key, None)
                continue

            if not read and (resp.status_code >= 500 or resp.status_code in (202, 408) or resp.is_redirect):
                self.gate.note("uncertain")
                raise GraphAPIError("写入结果待核实，请先核对目录状态", status_code=resp.status_code, error_code="WriteUncertain")
            if resp.status_code == 429:
                wait_s = self.cooldown(creds)
                if wait_s > 10 or attempt >= self._max_retries:
                    raise self._rate_error(wait_s)
                continue
            if read and resp.status_code in _RETRYABLE_STATUS_CODES and attempt < self._max_retries:
                wait_s = self._parse_retry_after(resp, attempt)
                if wait_s > 10:
                    if not self.cooldown(creds):
                        self._note_tenant_cooldown(creds.tenant_key, wait_s)
                    raise self._rate_error(wait_s)
                await asyncio.sleep(wait_s)
                continue

            if allow_404 and resp.status_code == 404:
                return None

            if resp.status_code >= 400:
                err_code, msg, raw = self._extract_error(resp)
                raise GraphAPIError(msg, status_code=resp.status_code, error_code=err_code, raw_body=raw)

            if resp.status_code in (202, 204) or not resp.content:
                return {}

            if is_count:
                return resp.text.lstrip("\ufeff").strip()

            try:
                return resp.json()
            except ValueError as exc:
                if not read:
                    self.gate.note("uncertain")
                    raise GraphAPIError("写入结果待核实，请先核对目录状态", error_code="WriteUncertain") from exc
                raise GraphAPIError("目录响应格式异常，请稍后再试") from exc

        raise GraphAPIError(f"Graph API 请求重试耗尽: {last_exc}")

    async def get_all_pages(
        self,
        creds: GraphCredentials,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        max_pages: int = 200,
    ) -> List[Dict[str, Any]]:
        """Follow @odata.nextLink until all items are retrieved."""
        items: List[Dict[str, Any]] = []
        next_url: Optional[str] = endpoint
        current_params = params
        page_count = 0

        while next_url and page_count < max_pages:
            page_count += 1
            data = await self.request(
                creds,
                "GET",
                next_url,
                params=current_params,
                extra_headers=extra_headers,
            )
            current_params = None
            if not isinstance(data, dict):
                raise GraphAPIError("目录响应格式异常，请重试")
            values = data.get("value")
            if not isinstance(values, list):
                raise GraphAPIError("未能取得完整目录，请重试")
            items.extend(values)
            next_link = data.get("@odata.nextLink")
            next_url = str(next_link) if next_link else None

        if next_url:
            raise GraphAPIError("目录分页未完成，已中止操作。请缩小范围或联系管理员")
        return items

    async def batch_request(
        self,
        creds: GraphCredentials,
        requests_spec: List[Dict[str, Any]],
        chunk_size: int = 20,
        max_concurrency: int = 3,
        retry_404_attempts: int = 0,
    ) -> Dict[str, Tuple[int, Any]]:
        """Execute up to 20 Graph sub-requests per POST /$batch call with 429 retry."""
        if not requests_spec:
            return {}
        chunk_size = max(1, min(int(chunk_size or 20), 20))
        max_concurrency = max(1, min(int(max_concurrency or 3), 5))
        chunks = [requests_spec[i : i + chunk_size] for i in range(0, len(requests_spec), chunk_size)]
        sem = asyncio.Semaphore(max_concurrency)
        results: Dict[str, Tuple[int, Any]] = {}

        identifiers = [str(spec["id"]) for spec in requests_spec]
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("批次中的操作标识必须唯一")

        def uncertain(sid):
            self.gate.note("uncertain")
            results[sid] = (500, {"error": {"code": "WriteUncertain", "message": "写入结果待核实，请先核对目录状态"}})

        async def _run_chunk(chunk: List[Dict[str, Any]]) -> None:
            async with sem:
                pending = list(chunk)
                max_batch_retries = 4
                for attempt in range(max_batch_retries + 1):
                    try:
                        resp = await self.request(creds, "POST", "/$batch", json_body={"requests": pending})
                    except GraphAPIError as exc:
                        for spec in pending:
                            results[str(spec["id"])] = (
                                500 if exc.error_code == "WriteUncertain" else exc.status_code or 400,
                                {"error": {"code": exc.error_code or "BatchError", "message": exc.message}},
                            )
                        return

                    # A 200 envelope can contain missing, malformed or duplicate entries.
                    # Never replay a mutation just because its outcome was unreadable.
                    grouped: Dict[str, List[Dict[str, Any]]] = {}
                    entries = resp.get("responses") if isinstance(resp, dict) else None
                    delays = {}
                    if isinstance(entries, list):
                        for sub in entries:
                            if not isinstance(sub, dict):
                                continue
                            sid = str(sub.get("id"))
                            grouped.setdefault(sid, []).append(sub)
                            # Acknowledge even ambiguous backoff signals. Only a unique,
                            # explicit 429 is safe to replay, never an uncertain 503.
                            headers = sub.get("headers")
                            delay = next((v for k, v in headers.items()
                                          if str(k).lower() == "retry-after"), None) if isinstance(headers, dict) else None
                            if sub.get("status") == 429 or (sub.get("status") == 503 and delay is not None):
                                delays[sid] = self._retry_seconds(delay, attempt)
                                self._note_tenant_cooldown(creds.tenant_key, delays[sid])
                    throttled = []
                    max_wait = 0.0
                    for spec in pending:
                        sid = str(spec["id"])
                        matches = grouped.get(sid, [])
                        sub = matches[0] if len(matches) == 1 else {}
                        status = sub.get("status")
                        if (type(status) is not int or not 200 <= status < 500
                                or status in (202, 408) or 300 <= status < 400):
                            uncertain(sid)
                            continue
                        if status == 429:
                            wait_s = delays[sid]
                        elif status == 404 and attempt < retry_404_attempts:
                            wait_s = (2.0 if attempt == 0 else 3.0) + random.uniform(0.1, 0.4)
                        else:
                            results[sid] = (status, sub.get("body"))
                            continue
                        if attempt < max_batch_retries and wait_s <= 10:
                            throttled.append(spec)
                            max_wait = max(max_wait, wait_s)
                        else:
                            message = self._rate_error(wait_s).message if status == 429 else "未找到对象"
                            results[sid] = (status, {"error": {"message": message}})

                    if not throttled:
                        return
                    pending = throttled
                    await asyncio.sleep(max_wait)

        await asyncio.gather(*[_run_chunk(c) for c in chunks])
        return results


graph_client = GraphClient()
