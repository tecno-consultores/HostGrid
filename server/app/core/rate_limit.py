"""Thread-safe in-memory sliding-window rate limiter for auth and enrollment routes."""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

from fastapi import Request


class SlidingWindowRateLimiter:
    """Bounded per-key sliding-window rate limiter safe for async/multi-thread handlers."""

    def __init__(
        self,
        *,
        max_requests: int = 20,
        window_seconds: int = 60,
        max_keys: int = 4096,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_requests = max(1, max_requests)
        self._window_seconds = max(1, window_seconds)
        self._max_keys = max(16, max_keys)
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def _evict_if_full(self, key: str) -> None:
        if key in self._buckets:
            self._buckets.move_to_end(key)
            return
        while len(self._buckets) >= self._max_keys:
            self._buckets.popitem(last=False)

    def _prune_bucket(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def check(self, key: str) -> tuple[bool, int]:
        """Record request if within budget; return (allowed, retry_after_seconds)."""
        now = self._clock()
        cutoff = now - self._window_seconds
        with self._lock:
            self._evict_if_full(key)
            bucket = self._buckets.setdefault(key, deque())
            self._prune_bucket(bucket, cutoff)
            if len(bucket) >= self._max_requests:
                retry_after = max(1, int(bucket[0] + self._window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0


def _sanitize_ip_candidate(raw: str) -> str | None:
    cand = raw.strip()
    if not cand:
        return None
    try:
        return str(ipaddress.ip_address(cand))
    except ValueError:
        return None


def extract_client_ip(request: Request, *, trust_proxy_headers: bool) -> str:
    """Resolve client IP from socket or trusted X-Forwarded-For header."""
    if trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            first = forwarded.split(",", 1)[0]
            if (parsed := _sanitize_ip_candidate(first)) is not None:
                return parsed
    return request.client.host if request.client is not None else "unknown"
