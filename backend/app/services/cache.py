import asyncio
import threading
import time
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple


class TTLCache:
    """Lightweight thread-safe in-memory TTL cache with optional async singleflight deduplication."""

    def __init__(self, max_entries: int = 2000) -> None:
        self._data: Dict[str, Tuple[float, Any]] = {}
        self._lock = threading.RLock()
        self._max_entries = max_entries
        self.hits = 0
        self.misses = 0
        self._forced = set()
        self._inflight: Dict[Tuple[asyncio.AbstractEventLoop, str], asyncio.Future] = {}

    def _prune_expired_locked(self, now: float) -> None:
        expired = [k for k, (exp, _) in self._data.items() if exp <= now]
        for k in expired:
            self._data.pop(k, None)

    def get(self, key: str) -> Optional[Any]:
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                self.misses += 1
                return None
            exp, value = entry
            if exp <= now:
                self._data.pop(key, None)
                self.misses += 1
                return None
            self.hits += 1
            return value

    def set(self, key: str, value: Any, ttl_seconds: float = 60.0) -> None:
        if ttl_seconds <= 0:
            return
        now = time.monotonic()
        with self._lock:
            if len(self._data) >= self._max_entries:
                self._prune_expired_locked(now)
                if len(self._data) >= self._max_entries:
                    # Drop earliest-expiring items
                    oldest = sorted(self._data.items(), key=lambda kv: kv[1][0])[: max(1, self._max_entries // 5)]
                    for k, _ in oldest:
                        self._data.pop(k, None)
            self._data[key] = (now + ttl_seconds, value)

    def delete(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)
            for flight in list(self._inflight):
                if flight[1] == key:
                    del self._inflight[flight]

    def invalidate_prefix(self, prefix: str) -> int:
        with self._lock:
            keys = [k for k in self._data.keys() if k.startswith(prefix)]
            for k in keys:
                self._data.pop(k, None)
            for flight in list(self._inflight):
                if flight[1].startswith(prefix):
                    del self._inflight[flight]
            return len(keys)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._inflight.clear()


async def get_or_load_async(
    cache: TTLCache,
    key: str,
    ttl_seconds: float,
    loader: Callable[[], Awaitable[Any]],
    force_refresh: bool = False,
    on_store: Optional[Callable[[], None]] = None,
    on_failure: Optional[Callable[[Exception], None]] = None,
) -> Any:
    """Return cached value or coalesce concurrent async loads for the same key (singleflight)."""
    loop = asyncio.get_running_loop()
    flight_key = (loop, key)
    with cache._lock:
        if not force_refresh:
            cached = cache.get(key)
            if cached is not None:
                return cached
        existing = cache._inflight.get(flight_key)
        if existing is None or (force_refresh and existing not in cache._forced):
            fut = loop.create_future()
            if force_refresh:
                cache._forced.add(fut)
            cache._inflight[flight_key] = fut
        else:
            fut = existing

    if fut is existing:
        return await asyncio.shield(fut)
    try:
        try:
            result = await loader()
        except Exception as exc:
            with cache._lock:
                if on_failure is not None and cache._inflight.get(flight_key) is fut:
                    on_failure(exc)
            raise
        # A write or explicit refresh may have superseded this load while awaiting Graph.
        with cache._lock:
            if cache._inflight.get(flight_key) is fut:
                # Publish dependent entries only while this load still owns the key.
                if on_store is not None:
                    on_store()
                cache.set(key, result, ttl_seconds=ttl_seconds)
        fut.set_result(result)
        return result
    except BaseException as exc:
        fut.set_exception(exc)
        fut.exception()  # An owner with no waiters still observes the exception.
        raise
    finally:
        with cache._lock:
            cache._forced.discard(fut)
            if cache._inflight.get(flight_key) is fut:
                cache._inflight.pop(flight_key, None)


org_cache = TTLCache(max_entries=6000)
user_cache = TTLCache(max_entries=800)


def expire_inventory(*, mappings=True):
    """Only derived labels, thresholds and display rows depend on these settings."""
    if mappings:
        user_cache.clear()
    with org_cache._lock:
        keys = list(org_cache._data) + [flight[1] for flight in org_cache._inflight]
        for key in keys:
            if key.endswith((":skus", ":summary")) or (mappings and key.endswith(":sku_names")):
                org_cache.delete(key)


def invalidate_org_cache(org_id: Optional[str]) -> None:
    if not org_id:
        return
    org_cache.invalidate_prefix(f"{org_id}:")
    user_cache.invalidate_prefix(f"{org_id}:")


def invalidate_org_user_cache(org_id: Optional[str], include_roles: bool = False) -> None:
    """Invalidate volatile user/license/recycle/summary caches while preserving static org metadata."""
    if not org_id:
        return
    from sqlalchemy import update
    from app.db import database
    from app.db.models import OrganizationSnapshot

    user_cache.invalidate_prefix(f"{org_id}:")
    if database.engine is not None:
        with database.db_session() as db:
            db.execute(update(OrganizationSnapshot).where(OrganizationSnapshot.org_id == org_id)
                       .values(stale=True))
    prefixes = [
        f"{org_id}:users_page:",
        f"{org_id}:users_cursor:",
        f"{org_id}:all_users_scan",
        f"{org_id}:deleted_users",
        f"{org_id}:summary",
        f"{org_id}:skus",
        f"{org_id}:subscribed",
    ]
    if include_roles:
        prefixes.extend([
            f"{org_id}:role_assignments",
            f"{org_id}:activated_roles",
        ])
    for prefix in prefixes:
        org_cache.invalidate_prefix(prefix)
