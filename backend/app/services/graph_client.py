import asyncio
import random
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import httpx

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


class GraphAPIError(Exception):
    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        error_code: Optional[str] = None,
        raw_body: Optional[Any] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.raw_body = raw_body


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
        self._token_locks: Dict[str, asyncio.Lock] = {}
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

    def invalidate_org_token(self, org_id: str) -> None:
        keys_to_drop = [k for k in self._token_cache.keys() if k == org_id or k.startswith(f"{org_id}:")]
        for k in keys_to_drop:
            self._token_cache.pop(k, None)

    def _cache_key(self, creds: GraphCredentials) -> str:
        return f"{creds.org_id}:{creds.cloud_env}:{creds.tenant_id}:{creds.client_id}"

    async def get_access_token(self, creds: GraphCredentials, force_refresh: bool = False) -> str:
        if not creds.tenant_id or creds.tenant_id.strip().lower() == "none":
            raise GraphAPIError("租户 ID 无效", status_code=400, error_code="InvalidTenantId")
        if not creds.client_id or not creds.client_secret:
            raise GraphAPIError("缺少 Client ID 或 Client Secret", status_code=400, error_code="MissingCredentials")

        cache_key = self._cache_key(creds)
        now = time.monotonic()

        if not force_refresh:
            cached = self._token_cache.get(cache_key)
            if cached and cached[1] > now + 120:
                return cached[0]

        lock = self._get_lock(cache_key)
        async with lock:
            now = time.monotonic()
            if not force_refresh:
                cached = self._token_cache.get(cache_key)
                if cached and cached[1] > now + 120:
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
                resp = await self._client().post(token_url, data=form_data)
            except httpx.HTTPError as exc:
                raise GraphAPIError(f"获取访问令牌网络异常: {exc}", error_code="NetworkError") from exc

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
                raise GraphAPIError(
                    f"获取访问令牌失败: {err_msg}",
                    status_code=resp.status_code,
                    error_code=err_code,
                    raw_body=raw,
                )

            payload = resp.json()
            access_token = payload.get("access_token")
            if not access_token:
                raise GraphAPIError("令牌响应中未包含 access_token", status_code=resp.status_code)
            expires_in = int(payload.get("expires_in", 3600))
            self._token_cache[cache_key] = (access_token, time.monotonic() + max(expires_in, 180))
            return access_token

    def _parse_retry_after(self, resp: httpx.Response, attempt: int) -> float:
        retry_after = resp.headers.get("Retry-After") or resp.headers.get("retry-after")
        if retry_after:
            try:
                val = float(retry_after.strip())
                return max(0.05, min(val, 60.0))
            except ValueError:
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

        token_refreshed = False
        last_exc: Optional[Exception] = None

        for attempt in range(self._max_retries + 1):
            token = await self.get_access_token(creds, force_refresh=False)
            headers: Dict[str, str] = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            }
            if json_body is not None:
                headers["Content-Type"] = "application/json"
            if extra_headers:
                headers.update(extra_headers)

            try:
                resp = await self._client().request(
                    method.upper(),
                    url,
                    headers=headers,
                    params=params if not endpoint.startswith("http") else None,
                    json=json_body,
                )
            except httpx.HTTPError as exc:
                if method.upper() not in ("GET", "HEAD"):
                    raise GraphAPIError("写入结果待核实，请先核对目录状态", error_code="WriteUncertain") from exc
                last_exc = exc
                if attempt < self._max_retries:
                    await asyncio.sleep(min(2.0 ** attempt, 15.0) + random.uniform(0.05, 0.3))
                    continue
                raise GraphAPIError(f"Graph API 网络异常: {exc}", error_code="NetworkError") from exc

            # Handle expired/revoked token once
            if resp.status_code == 401 and not token_refreshed:
                token_refreshed = True
                self.invalidate_org_token(creds.org_id)
                await self.get_access_token(creds, force_refresh=True)
                continue

            # Retry on throttling / transient server errors
            if method.upper() not in ("GET", "HEAD") and resp.status_code >= 500:
                raise GraphAPIError("写入结果待核实，请先核对目录状态", status_code=resp.status_code, error_code="WriteUncertain")
            if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < self._max_retries:
                wait_s = self._parse_retry_after(resp, attempt)
                await asyncio.sleep(wait_s)
                continue

            if allow_404 and resp.status_code == 404:
                return None

            if resp.status_code >= 400:
                err_code, msg, raw = self._extract_error(resp)
                raise GraphAPIError(msg, status_code=resp.status_code, error_code=err_code, raw_body=raw)

            if resp.status_code in (202, 204) or not resp.content:
                return {}

            if endpoint.endswith("/$count") or endpoint.endswith("$count"):
                return resp.text.strip()

            content_type = resp.headers.get("content-type", "")
            if "application/json" in content_type.lower():
                return resp.json()
            try:
                return resp.json()
            except Exception:
                return resp.text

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


graph_client = GraphClient()
