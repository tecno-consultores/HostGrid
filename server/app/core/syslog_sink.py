# SPDX-License-Identifier: GPL-3.0-only
"""Optional RFC 5424/5425 UDP/TCP/TLS 1.3 Syslog SIEM sink for post-commit WORM forwarding."""

from __future__ import annotations

import logging
import queue
import socket
import ssl
import threading
import time
from datetime import UTC, datetime
from urllib.parse import urlparse

_APP_NAME = "hostgrid-server"
_DEFAULT_FACILITY = 10  # authpriv
_MAX_MSG_BYTES = 4096
_MAX_QUEUE_SIZE = 1024
_SOCKET_TIMEOUT_SEC = 1.0
_FALLBACK_LOGGER = logging.getLogger("hostgrid.syslog_sink")
_DEFAULT_PORTS = {"udp": 514, "tcp": 514, "tls": 6514}


class SyslogSiemSink:
    """Non-blocking best-effort RFC 5424/5425 Syslog emitter over UDP, TCP, or TLS 1.3."""

    def __init__(self, target_url: str = "", ca_cert: str = "") -> None:
        self._scheme: str = ""
        self._host: str = ""
        self._port: int = 0
        self._ca_cert: str = ""
        self._dropped_total: int = 0
        self._hostname: str = socket.gethostname()[:64] or "hostgrid"
        self._lock = threading.Lock()
        self._drain_cond = threading.Condition(self._lock)
        self._pending_count: int = 0
        self._queue: queue.Queue[tuple[str, str, int, bytes]] = queue.Queue(
            maxsize=_MAX_QUEUE_SIZE
        )
        self._worker: threading.Thread | None = None
        self.configure(target_url, ca_cert=ca_cert)

    def configure(self, target_url: str, *, ca_cert: str = "") -> None:
        """Configure or disable the SIEM destination (`udp://`, `tcp://`, or `tls://`)."""
        cleaned = target_url.strip()
        if not cleaned:
            self._clear_target()
            return
        parsed = urlparse(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in _DEFAULT_PORTS or not parsed.hostname:
            raise ValueError(
                "HOSTGRID_SYSLOG_SIEM_URL must use udp://, tcp://, or tls:// host:port."
            )
        with self._lock:
            self._scheme = scheme
            self._host = parsed.hostname
            self._port = parsed.port or _DEFAULT_PORTS[scheme]
            self._ca_cert = ca_cert.strip()

    def _clear_target(self) -> None:
        with self._lock:
            self._scheme = ""
            self._host = ""
            self._port = 0
            self._ca_cert = ""

    @property
    def enabled(self) -> bool:
        """Return True when a valid Syslog SIEM target is configured."""
        with self._lock:
            return bool(self._scheme and self._host and self._port > 0)

    @property
    def dropped_total(self) -> int:
        """Total Syslog messages dropped due to bounded queue saturation."""
        with self._lock:
            return self._dropped_total

    def format_rfc5424(
        self,
        *,
        severity: int,
        msgid: str,
        message: str,
        facility: int = _DEFAULT_FACILITY,
    ) -> bytes:
        """Format a single-line RFC 5424 Syslog payload."""
        clamped_sev = max(0, min(7, severity))
        pri = (max(0, min(23, facility)) * 8) + clamped_sev
        ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        safe_msgid = (msgid.strip().replace(" ", "_") or "-")[:32]
        clean_msg = message.replace("\r", " ").replace("\n", " ").strip()
        line = f"<{pri}>1 {ts} {self._hostname} {_APP_NAME} - {safe_msgid} - {clean_msg}"
        return line.encode("utf-8", errors="replace")[:_MAX_MSG_BYTES]

    def _send_udp(self, host: str, port: int, payload: bytes) -> None:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        af, socktype, proto, _, sockaddr = infos[0]
        with socket.socket(af, socktype, proto) as sock:
            sock.settimeout(_SOCKET_TIMEOUT_SEC)
            sock.sendto(payload, sockaddr)

    def _send_tcp(self, host: str, port: int, payload: bytes) -> None:
        with socket.create_connection((host, port), timeout=_SOCKET_TIMEOUT_SEC) as sock:
            sock.settimeout(_SOCKET_TIMEOUT_SEC)
            sock.sendall(payload + b"\n")

    def _send_tls(self, host: str, port: int, ca_cert: str, payload: bytes) -> None:
        ctx = ssl.create_default_context(cafile=ca_cert or None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        framed = f"{len(payload)} ".encode("ascii") + payload
        with (
            socket.create_connection((host, port), timeout=_SOCKET_TIMEOUT_SEC) as raw_sock,
            ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock,
        ):
            tls_sock.settimeout(_SOCKET_TIMEOUT_SEC)
            tls_sock.sendall(framed)

    def _transmit(
        self,
        scheme: str,
        host: str,
        port: int,
        payload: bytes,
        ca_cert: str = "",
    ) -> bool:
        try:
            if scheme == "udp":
                self._send_udp(host, port, payload)
            elif scheme == "tls":
                resolved_ca = ca_cert or self._ca_cert
                self._send_tls(host, port, resolved_ca, payload)
            else:
                self._send_tcp(host, port, payload)
            return True
        except OSError as exc:
            _FALLBACK_LOGGER.warning("syslog_siem_forward_failed: %s", exc)
            return False

    def _worker_loop(self) -> None:
        while True:
            scheme, host, port, payload = self._queue.get()
            try:
                self._transmit(scheme, host, port, payload)
            finally:
                self._queue.task_done()
                with self._drain_cond:
                    self._pending_count = max(0, self._pending_count - 1)
                    if self._pending_count == 0:
                        self._drain_cond.notify_all()

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(
                    target=self._worker_loop,
                    daemon=True,
                    name="hostgrid-syslog-siem",
                )
                self._worker.start()

    def flush(self, timeout: float = 2.0) -> bool:
        """Wait up to `timeout` seconds for queued RFC 5424/5425 messages to drain."""
        deadline = time.monotonic() + max(0.0, timeout)
        with self._drain_cond:
            while self._pending_count > 0 or self._queue.unfinished_tasks > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return False
                self._drain_cond.wait(timeout=remaining)
            return True

    def emit(
        self,
        *,
        severity: int,
        msgid: str,
        message: str,
        facility: int = _DEFAULT_FACILITY,
    ) -> bool:
        """Enqueue an RFC 5424/5425 event without blocking the caller's event loop."""
        with self._lock:
            scheme, host, port = self._scheme, self._host, self._port
        if not (scheme and host and port > 0):
            return False
        payload = self.format_rfc5424(
            severity=severity,
            msgid=msgid,
            message=message,
            facility=facility,
        )
        self._ensure_worker()
        try:
            with self._drain_cond:
                self._queue.put_nowait((scheme, host, port, payload))
                self._pending_count += 1
            return True
        except queue.Full:
            with self._lock:
                self._dropped_total += 1
            _FALLBACK_LOGGER.warning("syslog_siem_queue_full: dropping event %s", msgid)
            return False


_GLOBAL_SYSLOG_SINK = SyslogSiemSink()


def configure_syslog_sink(target_url: str, *, ca_cert: str = "") -> None:
    """Update the process-wide Syslog SIEM sink target."""
    _GLOBAL_SYSLOG_SINK.configure(target_url, ca_cert=ca_cert)


def flush_syslog_sink(timeout: float = 2.0) -> bool:
    """Drain queued events on the active global Syslog SIEM sink."""
    return _GLOBAL_SYSLOG_SINK.flush(timeout=timeout)


def get_syslog_dropped_count() -> int:
    """Return total dropped events on the process-wide Syslog SIEM sink."""
    return _GLOBAL_SYSLOG_SINK.dropped_total


def emit_syslog_event(
    *,
    severity: int,
    msgid: str,
    message: str,
    facility: int = _DEFAULT_FACILITY,
) -> bool:
    """Forward an RFC 5424/5425 event asynchronously through the active global Syslog SIEM sink."""
    return _GLOBAL_SYSLOG_SINK.emit(
        severity=severity,
        msgid=msgid,
        message=message,
        facility=facility,
    )
