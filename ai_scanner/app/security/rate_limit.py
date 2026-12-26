"""
In-memory sliding-window rate limiter for API abuse protection.
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from typing import Deque, Optional


class RateLimiter:
    """Thread-safe sliding-window rate limiter keyed by (bucket, actor_key)."""

    def __init__(self, enabled: Optional[bool] = None):
        if enabled is None:
            env_val = os.environ.get("SENTINEL_RATE_LIMIT_ENABLED", "1").strip().lower()
            enabled = env_val not in {"0", "false", "no", "off"}
        self.enabled = enabled
        self._lock = threading.Lock()
        self._events: dict[str, Deque[float]] = {}

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """
        Check whether `key` is within `limit` requests per `window_seconds`.
        Returns `(allowed, retry_after_seconds)`.
        """
        if not self.enabled or limit <= 0:
            return True, 0

        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._events.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(window_seconds - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


_DEFAULT_LIMITER: Optional[RateLimiter] = None


def get_rate_limiter() -> RateLimiter:
    global _DEFAULT_LIMITER
    if _DEFAULT_LIMITER is None:
        _DEFAULT_LIMITER = RateLimiter()
    return _DEFAULT_LIMITER
