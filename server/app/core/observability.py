# SPDX-License-Identifier: GPL-3.0-only
"""Structured JSON logging, X-Request-ID correlation, and Prometheus 0.0.4 metrics."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
import time
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from app.core.syslog_sink import get_syslog_dropped_count

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_WORKER_FILE_RE = re.compile(r"^worker-(\d+)\.json$")
_MULTIPROC_FLUSH_INTERVAL_SEC = 1.0
_SAFE_EXTRA_FIELDS = (
    "request_id",
    "method",
    "path",
    "status_code",
    "duration_ms",
    "client_ip",
)

_MetricsSnapshot = tuple[
    dict[tuple[str, str, int], int],
    dict[tuple[str, str], float],
    dict[tuple[str, str], int],
    int,
    dict[str, int],
    int,
]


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


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _serialize_snapshot(snap: _MetricsSnapshot) -> dict[str, object]:
    reqs, dur_sum, dur_count, rate_limited, deliveries, syslog_dropped = snap
    return {
        "http_requests": [[m, p, c, v] for (m, p, c), v in reqs.items()],
        "duration_sum": [[m, p, v] for (m, p), v in dur_sum.items()],
        "duration_count": [[m, p, v] for (m, p), v in dur_count.items()],
        "rate_limited_total": rate_limited,
        "webhook_deliveries": deliveries,
        "syslog_dropped_total": syslog_dropped,
    }


def _as_int(value: object) -> int:
    return int(value) if isinstance(value, (int, float, str)) else 0


def _as_float(value: object) -> float:
    return float(value) if isinstance(value, (int, float, str)) else 0.0


def _merge_http_requests(
    items: object,
    reqs: dict[tuple[str, str, int], int],
) -> None:
    if not isinstance(items, list):
        return
    for row in items:
        if isinstance(row, list) and len(row) == 4:
            key = (str(row[0]), str(row[1]), _as_int(row[2]))
            reqs[key] = reqs.get(key, 0) + _as_int(row[3])


def _merge_duration_sum(
    items: object,
    dur_sum: dict[tuple[str, str], float],
) -> None:
    if not isinstance(items, list):
        return
    for row in items:
        if isinstance(row, list) and len(row) == 3:
            key = (str(row[0]), str(row[1]))
            dur_sum[key] = dur_sum.get(key, 0.0) + _as_float(row[2])


def _merge_duration_count(
    items: object,
    dur_count: dict[tuple[str, str], int],
) -> None:
    if not isinstance(items, list):
        return
    for row in items:
        if isinstance(row, list) and len(row) == 3:
            key = (str(row[0]), str(row[1]))
            dur_count[key] = dur_count.get(key, 0) + _as_int(row[2])


def _merge_deliveries(
    mapping: object,
    deliveries: dict[str, int],
) -> None:
    if not isinstance(mapping, dict):
        return
    for status_k, val in mapping.items():
        deliveries[str(status_k)] = deliveries.get(str(status_k), 0) + _as_int(val)


def _merge_worker_payload(
    raw: dict[str, object],
    reqs: dict[tuple[str, str, int], int],
    dur_sum: dict[tuple[str, str], float],
    dur_count: dict[tuple[str, str], int],
    deliveries: dict[str, int],
) -> tuple[int, int]:
    _merge_http_requests(raw.get("http_requests"), reqs)
    _merge_duration_sum(raw.get("duration_sum"), dur_sum)
    _merge_duration_count(raw.get("duration_count"), dur_count)
    _merge_deliveries(raw.get("webhook_deliveries"), deliveries)
    return _as_int(raw.get("rate_limited_total", 0)), _as_int(raw.get("syslog_dropped_total", 0))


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
    """Thread-safe Prometheus collector with optional multi-worker directory aggregation."""

    def __init__(self, *, multiproc_dir: str = "") -> None:
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._http_requests: dict[tuple[str, str, int], int] = {}
        self._duration_sum: dict[tuple[str, str], float] = {}
        self._duration_count: dict[tuple[str, str], int] = {}
        self._rate_limited_total = 0
        self._webhook_deliveries: dict[str, int] = {}
        self._multiproc_dir = Path(multiproc_dir.strip()) if multiproc_dir.strip() else None
        self._last_flush_monotonic = 0.0
        self._pid = os.getpid()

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
        self._maybe_flush_multiproc(force=False)

    def inc_rate_limited(self) -> None:
        """Increment rejected rate-limit request counter."""
        with self._lock:
            self._rate_limited_total += 1
        self._maybe_flush_multiproc(force=False)

    def inc_webhook_delivery(self, status: str) -> None:
        """Increment outbound webhook delivery outcome counter."""
        with self._lock:
            self._webhook_deliveries[status] = self._webhook_deliveries.get(status, 0) + 1
        self._maybe_flush_multiproc(force=False)

    def _snapshot(self) -> _MetricsSnapshot:
        with self._lock:
            return (
                dict(self._http_requests),
                dict(self._duration_sum),
                dict(self._duration_count),
                self._rate_limited_total,
                dict(self._webhook_deliveries),
                get_syslog_dropped_count(),
            )

    def _maybe_flush_multiproc(self, *, force: bool) -> None:
        if self._multiproc_dir is None:
            return
        now = time.monotonic()
        with self._lock:
            if not force and (now - self._last_flush_monotonic) < _MULTIPROC_FLUSH_INTERVAL_SEC:
                return
            self._last_flush_monotonic = now
        self._write_worker_snapshot()

    def _write_worker_snapshot(self) -> None:
        if self._multiproc_dir is None:
            return
        with self._write_lock:
            self._write_worker_snapshot_locked(self._multiproc_dir)

    def _write_worker_snapshot_locked(self, target_dir: Path) -> None:
        tmp_path: Path | None = None
        try:
            target_dir.mkdir(parents=True, exist_ok=True)
            data = json.dumps(_serialize_snapshot(self._snapshot()), separators=(",", ":"))
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".worker-{self._pid}-",
                suffix=".tmp",
                dir=str(target_dir),
            )
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(data)
            final_path = target_dir / f"worker-{self._pid}.json"
            os.replace(tmp_path, final_path)
        except OSError:
            if tmp_path is not None:
                with suppress(OSError):
                    tmp_path.unlink(missing_ok=True)

    def cleanup_worker_file(self) -> None:
        """Remove this worker's multiproc metrics file on graceful shutdown."""
        if self._multiproc_dir is None:
            return
        try:
            (self._multiproc_dir / f"worker-{self._pid}.json").unlink(missing_ok=True)
        except OSError:
            return

    @staticmethod
    def _load_json_dict(path: Path) -> dict[str, object] | None:
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def _read_active_worker_file(self, path: Path) -> dict[str, object] | None:
        match = _WORKER_FILE_RE.match(path.name)
        if not match:
            return None
        pid = int(match.group(1))
        if pid != self._pid and not _is_pid_alive(pid):
            with suppress(OSError):
                path.unlink(missing_ok=True)
            return None
        return self._load_json_dict(path)

    def _aggregate_multiproc_snapshot(self) -> _MetricsSnapshot:
        if self._multiproc_dir is None:
            return self._snapshot()
        self._write_worker_snapshot()
        reqs: dict[tuple[str, str, int], int] = {}
        dur_sum: dict[tuple[str, str], float] = {}
        dur_count: dict[tuple[str, str], int] = {}
        deliveries: dict[str, int] = {}
        rate_limited = 0
        syslog_dropped = 0
        for entry in sorted(self._multiproc_dir.glob("worker-*.json")):
            payload = self._read_active_worker_file(entry)
            if payload is None:
                continue
            rl_inc, sd_inc = _merge_worker_payload(payload, reqs, dur_sum, dur_count, deliveries)
            rate_limited += rl_inc
            syslog_dropped += sd_inc
        return reqs, dur_sum, dur_count, rate_limited, deliveries, syslog_dropped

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
        reqs, dur_sum, dur_count, rate_limited, deliveries, syslog_dropped = (
            self._aggregate_multiproc_snapshot()
        )
        lines: list[str] = []
        self._append_http_metrics(lines, reqs, dur_sum, dur_count)
        lines.extend([
            "# HELP hostgrid_auth_rate_limited_total Total auth/enrollment 429 blocks.",
            "# TYPE hostgrid_auth_rate_limited_total counter",
            f"hostgrid_auth_rate_limited_total {rate_limited}",
            "# HELP hostgrid_syslog_dropped_total Total Syslog SIEM events dropped on queue full.",
            "# TYPE hostgrid_syslog_dropped_total counter",
            f"hostgrid_syslog_dropped_total {syslog_dropped}",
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
