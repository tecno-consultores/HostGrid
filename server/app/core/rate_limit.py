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


def _normalize_ip_address(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cand = raw.strip()
    if not cand:
        return None
    try:
        addr = ipaddress.ip_address(cand)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _sanitize_ip_candidate(raw: str) -> str | None:
    addr = _normalize_ip_address(raw)
    return str(addr) if addr is not None else None


def is_trusted_proxy_peer(
    peer_ip: str,
    trusted_proxy_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
) -> bool:
    """Return True when peer_ip matches trusted proxy CIDRs (or loopback only if unset)."""
    addr = _normalize_ip_address(peer_ip)
    if addr is None:
        return False
    if not trusted_proxy_cidrs:
        return addr.is_loopback
    return any(addr in net for net in trusted_proxy_cidrs)


def _resolve_rightmost_client_ip(
    forwarded: str,
    trusted_proxy_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> str | None:
    hops = [part.strip() for part in forwarded.split(",") if part.strip()]
    for raw_hop in reversed(hops):
        parsed = _sanitize_ip_candidate(raw_hop)
        if parsed is None:
            return None
        if not is_trusted_proxy_peer(parsed, trusted_proxy_cidrs):
            return parsed
    return _sanitize_ip_candidate(hops[-1]) if hops else None


def extract_client_ip(
    request: Request,
    *,
    trust_proxy_headers: bool,
    trusted_proxy_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
) -> str:
    """Resolve client IP from socket or rightmost untrusted X-Forwarded-For hop."""
    raw_peer = request.client.host if request.client is not None else "unknown"
    peer_ip = _sanitize_ip_candidate(raw_peer) or raw_peer
    if not trust_proxy_headers or not is_trusted_proxy_peer(peer_ip, trusted_proxy_cidrs):
        return peer_ip
    forwarded = request.headers.get("x-forwarded-for", "")
    resolved = _resolve_rightmost_client_ip(forwarded, trusted_proxy_cidrs) if forwarded else None
    return resolved or peer_ip
