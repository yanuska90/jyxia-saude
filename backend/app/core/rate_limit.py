"""In-memory bounded sliding-window rate limiter for authentication endpoints."""

from __future__ import annotations

from collections import deque
import math
import threading
import time


class RateLimitExceededError(RuntimeError):
    """Raised when a client exceeds the configured request rate window."""

    def __init__(self, message: str, *, retry_after_seconds: int = 60) -> None:
        super().__init__(message)
        self.retry_after_seconds = max(1, int(retry_after_seconds))


def resolve_client_ip(
    direct_host: str | None,
    x_forwarded_for: str | None,
    *,
    trusted_proxy_ips: tuple[str, ...] = (),
) -> str:
    """Resolve client IP without trusting spoofable X-Forwarded-For from untrusted peers."""
    peer = (direct_host or "").strip()
    if peer and trusted_proxy_ips and peer in trusted_proxy_ips and x_forwarded_for:
        forwarded_first = x_forwarded_for.split(",", 1)[0].strip()
        if forwarded_first:
            return forwarded_first[:64]
    return (peer or "unknown")[:64]


class SlidingWindowRateLimiter:
    """Thread-safe bounded sliding-window rate limiter with stale-bucket eviction."""

    def __init__(
        self,
        *,
        max_requests: int = 30,
        window_seconds: int = 60,
        max_buckets: int = 10_000,
    ) -> None:
        self._max_requests = max(1, int(max_requests))
        self._window_seconds = max(1, int(window_seconds))
        self._max_buckets = max(64, int(max_buckets))
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(self, key: str, *, now: float | None = None) -> None:
        """Record an attempt for key or raise RateLimitExceededError if window is exhausted."""
        current = time.monotonic() if now is None else float(now)
        cutoff = current - self._window_seconds
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self._max_buckets:
                    self._evict_stale_locked(cutoff)
                if len(self._buckets) >= self._max_buckets:
                    oldest_key = next(iter(self._buckets))
                    self._buckets.pop(oldest_key, None)
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_requests:
                retry_after = max(1, math.ceil(self._window_seconds - (current - bucket[0])))
                raise RateLimitExceededError(
                    "Too many authentication requests; retry later.",
                    retry_after_seconds=retry_after,
                )

            bucket.append(current)

    def _evict_stale_locked(self, cutoff: float) -> None:
        stale_keys = [
            k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff
        ]
        for k in stale_keys:
            self._buckets.pop(k, None)
