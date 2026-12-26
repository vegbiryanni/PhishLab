"""Small in-process sliding-window rate limiter.

This protects single-process deployments and development. Multi-worker
deployments should enforce equivalent limits at the reverse proxy or replace
this limiter with a Redis-backed one (the public ``check`` signature is stable).
"""

from __future__ import annotations

import threading
import time
from collections import deque

from app.core.config import settings
from app.core.errors import RateLimitError


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}

    def reset(self) -> None:
        with self._lock:
            self._events.clear()

    def check(self, key: str, *, limit: int, window_seconds: int, enabled: bool | None = None) -> None:
        if enabled is None:
            enabled = settings.rate_limit_enabled
        if not enabled:
            return
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._events.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(window_seconds - (now - bucket[0])) + 1)
                raise RateLimitError("Too many requests. Wait a moment and try again.", retry_after=retry_after)
            bucket.append(now)
            # Opportunistic cleanup so the dictionary does not grow without bound.
            if len(self._events) > 5000:
                stale = [k for k, v in self._events.items() if not v or v[-1] <= cutoff]
                for k in stale[:1000]:
                    self._events.pop(k, None)


limiter = SlidingWindowLimiter()
