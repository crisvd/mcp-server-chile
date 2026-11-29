"""Sliding-window rate limiter (per process). Protects against runaway agent loops and cost/abuse."""
from __future__ import annotations

import time
from collections import deque


class RateLimiter:
    def __init__(self, per_minute: int, write_per_minute: int, clock=time.monotonic):
        self.limits = {"all": per_minute, "write": write_per_minute}
        self._events = {"all": deque(), "write": deque()}
        self._clock = clock

    def _prune(self, bucket: str, now: float) -> None:
        q = self._events[bucket]
        while q and now - q[0] >= 60:
            q.popleft()

    def check(self, is_write: bool) -> float | None:
        """Record the call and return None if allowed, or the seconds to wait if the limit is exceeded."""
        now = self._clock()
        buckets = ["all"] + (["write"] if is_write else [])
        for b in buckets:
            self._prune(b, now)
            if len(self._events[b]) >= self.limits[b]:
                return max(1.0, 60 - (now - self._events[b][0]))
        for b in buckets:
            self._events[b].append(now)
        return None
