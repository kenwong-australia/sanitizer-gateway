"""In-memory token-bucket rate limiter per client key."""
from __future__ import annotations

import time
from collections import defaultdict
from threading import Lock

from app.config import RATE_LIMIT_RPM


class TokenBucket:
    """Token bucket: refill at RATE_LIMIT_RPM per minute, one token per request."""

    __slots__ = ("capacity", "tokens", "last_refill", "lock")

    def __init__(self, rpm: int) -> None:
        self.capacity = rpm
        self.tokens = float(rpm)
        self.last_refill = time.monotonic()
        self.lock = Lock()

    def consume(self) -> bool:
        """Try to consume one token. Returns True if allowed, False if rate limited."""
        with self.lock:
            now = time.monotonic()
            elapsed_minutes = (now - self.last_refill) / 60.0
            self.tokens = min(self.capacity, self.tokens + elapsed_minutes * self.capacity)
            self.last_refill = now
            if self.tokens >= 1:
                self.tokens -= 1
                return True
            return False


class RateLimiter:
    """Per-client rate limiter using token bucket."""

    def __init__(self, rpm: int = RATE_LIMIT_RPM) -> None:
        self.rpm = rpm
        self._buckets: dict[str, TokenBucket] = defaultdict(lambda: TokenBucket(rpm))
        self._lock = Lock()

    def allow(self, client_id: str) -> bool:
        """Returns True if request is allowed, False if rate limited."""
        with self._lock:
            bucket = self._buckets[client_id]
        return bucket.consume()


# Module-level singleton for the app
_limiter: RateLimiter | None = None


def get_limiter() -> RateLimiter:
    global _limiter
    if _limiter is None:
        _limiter = RateLimiter()
    return _limiter
