# SPDX-License-Identifier: GPL-3.0-only
"""Optional RFC 5424 UDP/TCP Syslog SIEM sink for WORM audit and error forwarding."""

from __future__ import annotations

import logging
import socket
from datetime import UTC, datetime
from urllib.parse import urlparse

_APP_NAME = "hostgrid-server"
_DEFAULT_FACILITY = 10  # authpriv
_MAX_MSG_BYTES = 4096
_SOCKET_TIMEOUT_SEC = 0.5
_FALLBACK_LOGGER = logging.getLogger("hostgrid.syslog_sink")


class SyslogSiemSink:
    """Best-effort RFC 5424 Syslog emitter over UDP or TCP (never blocks API flows)."""

    def __init__(self, target_url: str = "") -> None:
        self._scheme: str = ""
        self._host: str = ""
        self._port: int = 0
        self._hostname: str = socket.gethostname()[:64] or "hostgrid"
        self.configure(target_url)

    def configure(self, target_url: str) -> None:
        """Configure or disable the SIEM destination (`udp://host:port` or `tcp://host:port`)."""
        cleaned = target_url.strip()
        if not cleaned:
            self._scheme = ""
            self._host = ""
            self._port = 0
            return
        parsed = urlparse(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in {"udp", "tcp"} or not parsed.hostname:
            raise ValueError(
                "HOSTGRID_SYSLOG_SIEM_URL must use udp://host:port or tcp://host:port."
            )
        self._scheme = scheme
        self._host = parsed.hostname
        self._port = parsed.port or 514

    @property
    def enabled(self) -> bool:
        """Return True when a valid Syslog SIEM target is configured."""
        return bool(self._scheme and self._host and self._port > 0)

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

    def _send_udp(self, payload: bytes) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(_SOCKET_TIMEOUT_SEC)
            sock.sendto(payload, (self._host, self._port))

    def _send_tcp(self, payload: bytes) -> None:
        addr = (self._host, self._port)
        with socket.create_connection(addr, timeout=_SOCKET_TIMEOUT_SEC) as sock:
            sock.settimeout(_SOCKET_TIMEOUT_SEC)
            sock.sendall(payload + b"\n")

    def emit(
        self,
        *,
        severity: int,
        msgid: str,
        message: str,
        facility: int = _DEFAULT_FACILITY,
    ) -> bool:
        """Transmit an RFC 5424 event if enabled; swallow transport failures safely."""
        if not self.enabled:
            return False
        payload = self.format_rfc5424(
            severity=severity,
            msgid=msgid,
            message=message,
            facility=facility,
        )
        try:
            if self._scheme == "udp":
                self._send_udp(payload)
            else:
                self._send_tcp(payload)
            return True
        except OSError as exc:
            _FALLBACK_LOGGER.warning("syslog_siem_forward_failed: %s", exc)
            return False


_GLOBAL_SYSLOG_SINK = SyslogSiemSink()


def configure_syslog_sink(target_url: str) -> None:
    """Update the process-wide Syslog SIEM sink target."""
    _GLOBAL_SYSLOG_SINK.configure(target_url)


def emit_syslog_event(
    *,
    severity: int,
    msgid: str,
    message: str,
    facility: int = _DEFAULT_FACILITY,
) -> bool:
    """Forward an RFC 5424 event through the active global Syslog SIEM sink."""
    return _GLOBAL_SYSLOG_SINK.emit(
        severity=severity,
        msgid=msgid,
        message=message,
        facility=facility,
    )
