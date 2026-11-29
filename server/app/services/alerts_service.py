"""Vault-protected outbound HMAC-SHA256 security alert webhook service."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
from datetime import UTC, datetime
from typing import Any
from urllib.parse import ParseResult, urlparse
from uuid import UUID, uuid4

import httpx
from sqlalchemy import delete, desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.observability import MetricsRegistry
from app.core.rbac import ADMIN_ONLY, OPERATOR_OR_ADMIN, ActorContext, require_roles
from app.core.security import format_rfc3339, sha256_hex
from app.core.vault import VaultCryptoEnvelope, ephemeral_secret_buffer
from app.db.models import AlertDelivery, AlertWebhook
from app.schemas.common import PaginatedResponse
from app.schemas.ops import (
    AlertDeliveryResponse,
    AlertWebhookCreateRequest,
    AlertWebhookResponse,
)
from app.services.worm import append_audit_log

ALERT_WEBHOOK_VAULT_PURPOSE = "alert_webhook_secret"


def _is_ip_blocked(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _validate_ip_literal(raw: str, *, allow_private: bool) -> bool:
    cleaned = raw.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if not allow_private and _is_ip_blocked(addr):
        raise DomainError(
            status_code=422,
            title="Blocked Webhook Destination",
            detail="Webhook destination cannot resolve to loopback, private, or link-local IP.",
            error_type="urn:hostgrid:error:webhook_ssrf_blocked",
        )
    return True


def _validate_scheme(parsed: ParseResult, *, allow_insecure: bool) -> None:
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and allow_insecure:
        return
    raise DomainError(
        status_code=422,
        title="Unsafe Webhook URL",
        detail="Webhook target_url must use https://.",
        error_type="urn:hostgrid:error:webhook_ssrf_blocked",
    )


def _ensure_hostname_allowed(host: str, *, allow_private: bool) -> None:
    normalized = host.strip().lower()
    if not normalized:
        raise DomainError(
            status_code=422,
            title="Invalid Webhook URL",
            detail="Webhook target_url must contain a valid hostname.",
            error_type="urn:hostgrid:error:webhook_ssrf_blocked",
        )
    if _validate_ip_literal(normalized, allow_private=allow_private):
        return
    if not allow_private and (normalized == "localhost" or normalized.endswith(".local")):
        raise DomainError(
            status_code=422,
            title="Blocked Webhook Hostname",
            detail="Localhost and .local webhook targets are blocked for SSRF protection.",
            error_type="urn:hostgrid:error:webhook_ssrf_blocked",
        )


def validate_webhook_target_url(target_url: str, *, settings: Settings) -> str:
    """Validate scheme, absence of embedded credentials, and SSRF IP/hostname safety."""
    cleaned = target_url.strip()
    parsed = urlparse(cleaned)
    _validate_scheme(parsed, allow_insecure=settings.hostgrid_allow_insecure_webhooks)
    if parsed.username or parsed.password:
        raise DomainError(
            status_code=422,
            title="Invalid Webhook URL",
            detail="Webhook target_url must not contain embedded credentials.",
            error_type="urn:hostgrid:error:webhook_ssrf_blocked",
        )
    _ensure_hostname_allowed(
        parsed.hostname or "",
        allow_private=settings.hostgrid_allow_private_webhooks,
    )
    return cleaned


def _ensure_resolved_ips_safe(target_url: str) -> None:
    parsed = urlparse(target_url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise DomainError(
            status_code=502,
            title="Webhook DNS Failure",
            detail=f"Failed to resolve webhook host: {exc}",
            error_type="urn:hostgrid:error:webhook_dns_failed",
        ) from exc
    for info in infos:
        _validate_ip_literal(str(info[4][0]), allow_private=False)


def compute_webhook_signature(
    secret_bytes: bytes | bytearray,
    timestamp: str,
    body_bytes: bytes,
) -> str:
    """Compute sha256=<hex> HMAC over `<timestamp>.<body_bytes>`."""
    signed_msg = f"{timestamp}.".encode("ascii") + body_bytes
    digest = hmac.new(bytes(secret_bytes), signed_msg, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _serialize_webhook(row: AlertWebhook, vault: VaultCryptoEnvelope) -> AlertWebhookResponse:
    return AlertWebhookResponse(
        id=row.id,
        name=row.name,
        target_url=row.target_url,
        events=list(row.events_json),
        is_active=row.is_active,
        vault_kid=vault.envelope_kid(row.secret_encrypted) or vault.active_kid,
        created_at=format_rfc3339(row.created_at),
        updated_at=format_rfc3339(row.updated_at),
    )


def _serialize_delivery(row: AlertDelivery) -> AlertDeliveryResponse:
    return AlertDeliveryResponse(
        id=row.id,
        webhook_id=row.webhook_id,
        event_type=row.event_type,
        payload_sha256=row.payload_sha256,
        status=row.status,
        http_status=row.http_status,
        error_detail=row.error_detail,
        delivered_at=format_rfc3339(row.delivered_at),
    )


async def list_alert_webhooks(
    session: AsyncSession,
    *,
    actor: ActorContext,
    settings: Settings,
) -> PaginatedResponse[AlertWebhookResponse]:
    """List configured outbound webhooks without exposing secrets (operator/admin)."""
    require_roles(actor, OPERATOR_OR_ADMIN)
    vault = VaultCryptoEnvelope.from_settings(settings)
    rows = (
        await session.execute(select(AlertWebhook).order_by(AlertWebhook.created_at.desc()))
    ).scalars().all()
    items = [_serialize_webhook(row, vault) for row in rows]
    return PaginatedResponse(items=items, total=len(items), limit=100, offset=0)


async def create_alert_webhook(
    session: AsyncSession,
    *,
    actor: ActorContext,
    settings: Settings,
    payload: AlertWebhookCreateRequest,
) -> AlertWebhookResponse:
    """Create a Vault-encrypted signed alert webhook and audit in WORM (admin only)."""
    require_roles(actor, ADMIN_ONLY)
    if actor.actor_id is None:
        raise DomainError(
            status_code=403,
            title="Forbidden",
            detail="Human administrator identity is required.",
            error_type="urn:hostgrid:error:forbidden",
        )
    safe_url = validate_webhook_target_url(payload.target_url, settings=settings)
    vault = VaultCryptoEnvelope.from_settings(settings)
    webhook_id = uuid4()
    encrypted = vault.encrypt(
        payload.secret.encode(),
        scope=str(webhook_id),
        purpose=ALERT_WEBHOOK_VAULT_PURPOSE,
    )
    row = AlertWebhook(
        id=webhook_id,
        name=payload.name,
        target_url=safe_url,
        secret_encrypted=encrypted,
        events_json=list(payload.events),
        is_active=payload.is_active,
        created_by=actor.actor_id,
    )
    session.add(row)
    await session.flush()
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="alert_webhook.created",
        resource_type="alert_webhook",
        resource_id=str(row.id),
        details={"name": row.name, "events": row.events_json, "vault_kid": vault.active_kid},
    )
    await session.commit()
    return _serialize_webhook(row, vault)


async def delete_alert_webhook(
    session: AsyncSession,
    *,
    actor: ActorContext,
    webhook_id: UUID,
) -> None:
    """Delete an alert webhook subscription and log WORM event (admin only)."""
    require_roles(actor, ADMIN_ONLY)
    row = (
        await session.execute(select(AlertWebhook).where(AlertWebhook.id == webhook_id))
    ).scalar_one_or_none()
    if row is None:
        raise DomainError(
            status_code=404,
            title="Not Found",
            detail="Alert webhook not found.",
            error_type="urn:hostgrid:error:not_found",
        )
    name = row.name
    await session.execute(delete(AlertDelivery).where(AlertDelivery.webhook_id == webhook_id))
    await session.delete(row)
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="alert_webhook.deleted",
        resource_type="alert_webhook",
        resource_id=str(webhook_id),
        details={"name": name},
    )
    await session.commit()


async def list_alert_deliveries(
    session: AsyncSession,
    *,
    actor: ActorContext,
    limit: int = 50,
    offset: int = 0,
) -> PaginatedResponse[AlertDeliveryResponse]:
    """List recent outbound webhook delivery receipts (operator/admin)."""
    require_roles(actor, OPERATOR_OR_ADMIN)
    rows = (
        await session.execute(
            select(AlertDelivery)
            .order_by(desc(AlertDelivery.delivered_at))
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()
    items = [_serialize_delivery(row) for row in rows]
    return PaginatedResponse(items=items, total=len(items), limit=limit, offset=offset)


def _sign_webhook_body(
    vault: VaultCryptoEnvelope,
    webhook: AlertWebhook,
    timestamp: str,
    body_bytes: bytes,
) -> str:
    with ephemeral_secret_buffer(
        vault.decrypt(
            webhook.secret_encrypted,
            scope=str(webhook.id),
            purpose=ALERT_WEBHOOK_VAULT_PURPOSE,
        )
    ) as secret_buf:
        return compute_webhook_signature(secret_buf, timestamp, body_bytes)


async def _post_signed_payload(
    *,
    webhook: AlertWebhook,
    event_type: str,
    timestamp: str,
    signature: str,
    body_bytes: bytes,
    transport: httpx.AsyncBaseTransport | None,
) -> tuple[str, int | None, str | None]:
    headers = {
        "Content-Type": "application/json",
        "X-HostGrid-Event": event_type,
        "X-HostGrid-Timestamp": timestamp,
        "X-HostGrid-Signature-256": signature,
    }
    try:
        async with httpx.AsyncClient(
            timeout=5.0,
            follow_redirects=False,
            transport=transport,
        ) as client:
            resp = await client.post(webhook.target_url, content=body_bytes, headers=headers)
        if 200 <= resp.status_code < 300:
            return "delivered", resp.status_code, None
        return "failed", resp.status_code, f"HTTP {resp.status_code}"
    except Exception as exc:
        return "failed", None, str(exc)[:500]


def _check_delivery_ssrf(
    webhook: AlertWebhook,
    *,
    settings: Settings,
    has_mock_transport: bool,
) -> str | None:
    try:
        validate_webhook_target_url(webhook.target_url, settings=settings)
        if not has_mock_transport and not settings.hostgrid_allow_private_webhooks:
            _ensure_resolved_ips_safe(webhook.target_url)
    except DomainError as exc:
        return exc.detail[:500]
    return None


async def _deliver_one(
    session: AsyncSession,
    *,
    webhook: AlertWebhook,
    vault: VaultCryptoEnvelope,
    settings: Settings,
    event_type: str,
    payload: dict[str, Any],
    transport: httpx.AsyncBaseTransport | None,
    metrics: MetricsRegistry | None,
) -> AlertDeliveryResponse:
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    envelope = {"event": event_type, "timestamp": ts, "data": payload}
    body_bytes = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode()
    payload_hash = sha256_hex(body_bytes)

    ssrf_err = _check_delivery_ssrf(
        webhook,
        settings=settings,
        has_mock_transport=(transport is not None),
    )
    status: str
    http_status: int | None
    err_detail: str | None
    if ssrf_err is not None:
        status, http_status, err_detail = "skipped_ssrf", None, ssrf_err
    else:
        sig = _sign_webhook_body(vault, webhook, ts, body_bytes)
        status, http_status, err_detail = await _post_signed_payload(
            webhook=webhook,
            event_type=event_type,
            timestamp=ts,
            signature=sig,
            body_bytes=body_bytes,
            transport=transport,
        )

    delivery = AlertDelivery(
        webhook_id=webhook.id,
        event_type=event_type,
        payload_sha256=payload_hash,
        status=status,
        http_status=http_status,
        error_detail=err_detail,
    )
    session.add(delivery)
    if metrics is not None:
        metrics.inc_webhook_delivery(status)
    await session.commit()
    return _serialize_delivery(delivery)


async def dispatch_alert_event(
    session: AsyncSession,
    *,
    settings: Settings,
    event_type: str,
    payload: dict[str, Any],
    webhook_id: UUID | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    metrics: MetricsRegistry | None = None,
) -> list[AlertDeliveryResponse]:
    """Dispatch signed alert event to active subscribed webhooks (isolated best-effort)."""
    stmt = select(AlertWebhook).where(AlertWebhook.is_active.is_(True))
    if webhook_id is not None:
        stmt = stmt.where(AlertWebhook.id == webhook_id)
    webhooks = (await session.execute(stmt)).scalars().all()
    matched = [
        wh
        for wh in webhooks
        if webhook_id is not None or event_type in (wh.events_json or [])
    ]
    if not matched:
        return []
    vault = VaultCryptoEnvelope.from_settings(settings)
    results: list[AlertDeliveryResponse] = []
    for wh in matched:
        results.append(
            await _deliver_one(
                session,
                webhook=wh,
                vault=vault,
                settings=settings,
                event_type=event_type,
                payload=payload,
                transport=transport,
                metrics=metrics,
            )
        )
    return results


async def send_test_webhook(
    session: AsyncSession,
    *,
    actor: ActorContext,
    settings: Settings,
    webhook_id: UUID,
    transport: httpx.AsyncBaseTransport | None = None,
    metrics: MetricsRegistry | None = None,
) -> AlertDeliveryResponse:
    """Trigger an explicit signed test delivery for an admin-selected webhook."""
    require_roles(actor, ADMIN_ONLY)
    row = (
        await session.execute(select(AlertWebhook).where(AlertWebhook.id == webhook_id))
    ).scalar_one_or_none()
    if row is None:
        raise DomainError(
            status_code=404,
            title="Not Found",
            detail="Alert webhook not found.",
            error_type="urn:hostgrid:error:not_found",
        )
    deliveries = await dispatch_alert_event(
        session,
        settings=settings,
        event_type="ops.test",
        payload={"webhook_id": str(row.id), "webhook_name": row.name},
        webhook_id=row.id,
        transport=transport,
        metrics=metrics,
    )
    if not deliveries:
        raise DomainError(
            status_code=409,
            title="Webhook Inactive",
            detail="Target webhook is inactive and cannot receive test deliveries.",
            error_type="urn:hostgrid:error:webhook_inactive",
        )
    return deliveries[0]
