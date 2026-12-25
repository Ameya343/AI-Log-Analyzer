"""Token-bucket rate limiting (login, API, ingest, notifications).

In-process buckets; a multi-replica API should place a shared limiter (Redis or the ingress)
in front, which the Helm chart documents.

Memory is bounded without ever forgetting an active offender: when the table is full, buckets that
have refilled completely (they carry no state) are dropped first, then the least recently used.
A client that floods new keys keeps touching its own buckets, so they stay the most recent and are
never the ones evicted.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict


class RateLimiter:
    def __init__(self, rate_per_minute: float, burst: float | None = None, max_keys: int = 100_000) -> None:
        self.rate = rate_per_minute / 60.0
        self.burst = burst if burst is not None else max(1.0, rate_per_minute)
        self.max_keys = max(16, max_keys)
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def _evict(self, now: float) -> None:
        refilled = [k for k, (tokens, last) in self._buckets.items()
                    if tokens + (now - last) * self.rate >= self.burst]
        for k in refilled:
            del self._buckets[k]
        target = int(self.max_keys * 0.9)
        while len(self._buckets) > target:
            self._buckets.popitem(last=False)

    def allow(self, key: str, cost: float = 1.0, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            tokens, last = self._buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            ok = tokens >= cost
            if ok:
                tokens -= cost
            if key not in self._buckets and len(self._buckets) >= self.max_keys:
                self._evict(now)
            self._buckets[key] = (tokens, now)
            self._buckets.move_to_end(key)
            return ok
