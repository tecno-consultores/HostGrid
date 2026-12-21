"""Structured JSON logging, X-Request-ID correlation, and Prometheus 0.0.4 metrics."""

from __future__ import annotations

import json
import logging
import re
import threading
from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.core.syslog_sink import get_syslog_dropped_count

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_EXTRA_FIELDS = (
    "request_id",
    "method",
    "path",
    "status_code",
    "duration_ms",
    "client_ip",
)


def resolve_request_id(raw_header: str | None) -> str:
    """Return sanitized inbound X-Request-ID or generate a fresh UUIDv4 hex token."""
    cleaned = (raw_header or "").strip()
    if _REQUEST_ID_RE.match(cleaned):
        return cleaned
    return uuid4().hex


def _is_uuid_segment(segment: str) -> bool:
    try:
        UUID(segment)
        return True
    except ValueError:
        return False


def normalize_path_bucket(path: str) -> str:
    """Collapse UUID path segments into {id} to keep Prometheus label cardinality bounded."""
    parts = [("{id}" if _is_uuid_segment(part) else part) for part in path.split("/")]
    return "/".join(parts) or "/"


class JsonLogFormatter(logging.Formatter):
    """Render single-line structured JSON log records safe against log forging."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage().replace("\n", " ").replace("\r", " "),
        }
        for field in _SAFE_EXTRA_FIELDS:
            val = getattr(record, field, None)
            if val is not None:
                payload[field] = val
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


class MetricsRegistry:
    """Thread-safe in-process Prometheus exposition metrics collector."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._http_requests: dict[tuple[str, str, int], int] = {}
        self._duration_sum: dict[tuple[str, str], float] = {}
        self._duration_count: dict[tuple[str, str], int] = {}
        self._rate_limited_total = 0
        self._webhook_deliveries: dict[str, int] = {}

    def record_request(
        self,
        *,
        method: str,
        path: str,
        status_code: int,
        duration_seconds: float,
    ) -> None:
        """Record an HTTP request count and duration observation."""
        bucket = normalize_path_bucket(path)
        clean_method = method.upper()
        req_key = (clean_method, bucket, status_code)
        dur_key = (clean_method, bucket)
        with self._lock:
            self._http_requests[req_key] = self._http_requests.get(req_key, 0) + 1
            self._duration_sum[dur_key] = self._duration_sum.get(dur_key, 0.0) + max(
                0.0, duration_seconds
            )
            self._duration_count[dur_key] = self._duration_count.get(dur_key, 0) + 1

    def inc_rate_limited(self) -> None:
        """Increment rejected rate-limit request counter."""
        with self._lock:
            self._rate_limited_total += 1

    def inc_webhook_delivery(self, status: str) -> None:
        """Increment outbound webhook delivery outcome counter."""
        with self._lock:
            self._webhook_deliveries[status] = self._webhook_deliveries.get(status, 0) + 1

    def _snapshot(
        self,
    ) -> tuple[
        dict[tuple[str, str, int], int],
        dict[tuple[str, str], float],
        dict[tuple[str, str], int],
        int,
        dict[str, int],
    ]:
        with self._lock:
            return (
                dict(self._http_requests),
                dict(self._duration_sum),
                dict(self._duration_count),
                self._rate_limited_total,
                dict(self._webhook_deliveries),
            )

    @staticmethod
    def _append_http_metrics(
        lines: list[str],
        reqs: dict[tuple[str, str, int], int],
        dur_sum: dict[tuple[str, str], float],
        dur_count: dict[tuple[str, str], int],
    ) -> None:
        lines.extend([
            "# HELP hostgrid_http_requests_total Total HTTP requests handled.",
            "# TYPE hostgrid_http_requests_total counter",
        ])
        for (method, path, code), val in sorted(reqs.items()):
            lines.append(
                f'hostgrid_http_requests_total{{method="{method}",path="{path}",status="{code}"}} '
                f"{val}"
            )
        lines.extend([
            "# HELP hostgrid_http_request_duration_seconds_sum Total HTTP latency seconds.",
            "# TYPE hostgrid_http_request_duration_seconds_sum counter",
        ])
        for (method, path), dur_val in sorted(dur_sum.items()):
            lines.append(
                f'hostgrid_http_request_duration_seconds_sum{{method="{method}",path="{path}"}} '
                f"{dur_val:.6f}"
            )
        lines.extend([
            "# HELP hostgrid_http_request_duration_seconds_count Total timed HTTP requests.",
            "# TYPE hostgrid_http_request_duration_seconds_count counter",
        ])
        for (method, path), val in sorted(dur_count.items()):
            lines.append(
                f'hostgrid_http_request_duration_seconds_count{{method="{method}",path="{path}"}} '
                f"{val}"
            )

    def render_prometheus(self, db_gauges: dict[str, int]) -> str:
        """Render HTTP, rate-limit, webhook, and fleet DB gauges in Prometheus 0.0.4."""
        reqs, dur_sum, dur_count, rate_limited, deliveries = self._snapshot()
        lines: list[str] = []
        self._append_http_metrics(lines, reqs, dur_sum, dur_count)
        lines.extend([
            "# HELP hostgrid_auth_rate_limited_total Total auth/enrollment 429 blocks.",
            "# TYPE hostgrid_auth_rate_limited_total counter",
            f"hostgrid_auth_rate_limited_total {rate_limited}",
            "# HELP hostgrid_syslog_dropped_total Total Syslog SIEM events dropped on queue full.",
            "# TYPE hostgrid_syslog_dropped_total counter",
            f"hostgrid_syslog_dropped_total {get_syslog_dropped_count()}",
            "# HELP hostgrid_webhook_deliveries_total Outbound alert webhook deliveries.",
            "# TYPE hostgrid_webhook_deliveries_total counter",
        ])
        for status_key, val in sorted(deliveries.items()):
            lines.append(f'hostgrid_webhook_deliveries_total{{status="{status_key}"}} {val}')
        for gauge_name, gauge_val in sorted(db_gauges.items()):
            lines.append(f"# HELP {gauge_name} HostGrid fleet database gauge.")
            lines.append(f"# TYPE {gauge_name} gauge")
            lines.append(f"{gauge_name} {gauge_val}")
        return "\n".join(lines) + "\n"
