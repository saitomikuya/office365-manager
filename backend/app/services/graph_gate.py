"""Process-local request budgets. A slot is held only while the transport is in use."""
import asyncio
import math
import time
from collections import Counter, deque
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar

_background = ContextVar("graph_background", default=False)


@contextmanager
def background_reads():
    token = _background.set(True)
    try:
        yield
    finally:
        _background.reset(token)


class GraphGate:
    """Atomic admission across all budgets. No tenant queues behind a busy neighbour."""

    def __init__(self):
        self._active = Counter()
        self._stable = Counter()
        self._reduced = {}
        self._waiters = []
        self._totals = Counter()
        self._wait_ms = deque(maxlen=2048)
        self._duration_ms = deque(maxlen=2048)

    def throttled(self, key):
        self._totals["throttled"] += 1
        self._reduced[key] = 1
        self._stable[key] = 0

    def note(self, metric):
        self._totals[metric] += 1

    def metrics(self):
        def p95(samples):
            return round(sorted(samples)[math.ceil(len(samples) * 0.95) - 1]) if samples else 0

        return {
            **self._totals, "running": self._active["all"], "queued": len(self._waiters),
            "queue_p95_ms": p95(self._wait_ms), "request_p95_ms": p95(self._duration_ms),
        }

    def _drain(self):
        # Interactive reads and writes have reserved capacity, including within a tenant.
        for waiter in list(self._waiters):
            future, key, background, budgets = waiter
            if future.done():
                self._waiters.remove(waiter)
                continue
            if self._active[key] >= self._reduced.get(key, 3):
                continue
            if any(self._active[k] >= limit for k, limit in budgets.items()):
                continue
            self._waiters.remove(waiter)
            for k in budgets:
                self._active[k] += 1
            future.set_result(True)

    @asynccontextmanager
    async def slot(self, key, kind, can_send=None):
        start = time.monotonic()
        background = _background.get()
        budgets = {"all": 8, key: 3}
        if background:
            budgets.update({"background": 5, ("background", key): 2})
        if kind == "write":
            budgets[("write", key)] = 1
        future = asyncio.get_running_loop().create_future()
        waiter = (future, key, background, budgets)
        self._waiters.append(waiter)
        self._drain()
        try:
            await future
            ready = time.monotonic()
            self._wait_ms.append((ready - start) * 1000)
            if can_send is not None and not can_send():
                self.note("deferred")
                yield False
                return
            self._totals[kind] += 1
            try:
                yield True
            finally:
                elapsed = time.monotonic() - ready
                self._duration_ms.append(elapsed * 1000)
                if elapsed > 5:
                    self._reduced[key] = min(2, self._reduced.get(key, 3))
                    self._stable[key] = 0
                elif key in self._reduced and (can_send is None or can_send()):
                    self._stable[key] += 1
                    if self._stable[key] >= 8:
                        self._reduced[key] += 1
                        self._stable[key] = 0
                        if self._reduced[key] >= 3:
                            self._reduced.pop(key)
                            self._stable.pop(key, None)
        finally:
            if waiter in self._waiters:
                self._waiters.remove(waiter)
            elif not future.cancelled():
                for k in budgets:
                    self._active[k] -= 1
                    if not self._active[k]:
                        del self._active[k]
            self._drain()
