"""Vault-protected outbound HMAC-SHA256 security alert webhook service."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import socket
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import ParseResult, urlparse, urlunparse
from uuid import UUID, uuid4

import httpx
from sqlalchemy import and_, delete, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.observability import MetricsRegistry
from app.core.rbac import ADMIN_ONLY, OPERATOR_OR_ADMIN, ActorContext, require_roles
from app.core.security import format_rfc3339, sha256_hex, utc_now
from app.core.vault import VaultCryptoEnvelope, ephemeral_secret_buffer
from app.db.models import AlertDelivery, AlertWebhook, WebhookOutbox
from app.schemas.common import PaginatedResponse
from app.schemas.ops import (
    AlertDeliveryResponse,
    AlertWebhookCreateRequest,
    AlertWebhookResponse,
    AlertWebhookUpdateRequest,
)
from app.services.worm import append_audit_log

ALERT_WEBHOOK_VAULT_PURPOSE = "alert_webhook_secret"
_OUTBOX_BACKOFF_SECONDS: tuple[int, ...] = (5, 30, 120, 600, 1800)
_OUTBOX_LEASE_SECONDS = 120
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")


def _is_ip_blocked(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr in _NAT64_WELL_KNOWN:
            return True
    return (
        not addr.is_global
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or addr.is_link_local
        or addr.is_loopback
        or addr.is_private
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


def _ensure_idna_hostname(normalized: str) -> None:
    try:
        normalized.encode("idna")
    except UnicodeError as exc:
        raise DomainError(
            status_code=422,
            title="Invalid Webhook URL",
            detail="Webhook target_url contains an invalid IDNA hostname.",
            error_type="urn:hostgrid:error:webhook_ssrf_blocked",
        ) from exc


def _ensure_hostname_allowed(host: str, *, allow_private: bool) -> None:
    normalized = host.strip().rstrip(".").lower()
    if not normalized:
        raise DomainError(
            status_code=422,
            title="Invalid Webhook URL",
            detail="Webhook target_url must contain a valid hostname.",
            error_type="urn:hostgrid:error:webhook_ssrf_blocked",
        )
    if _validate_ip_literal(normalized, allow_private=allow_private):
        return
    _ensure_idna_hostname(normalized)
    if not allow_private and (
        normalized == "localhost" or normalized.endswith((".localhost", ".local"))
    ):
        raise DomainError(
            status_code=422,
            title="Blocked Webhook Hostname",
            detail="Localhost, .localhost, and .local targets are blocked for SSRF protection.",
            error_type="urn:hostgrid:error:webhook_ssrf_blocked",
        )


def _validate_port(parsed: ParseResult) -> None:
    try:
        port = parsed.port
    except ValueError as exc:
        raise DomainError(
            status_code=422,
            title="Invalid Webhook URL",
            detail="Webhook target_url contains an invalid port.",
            error_type="urn:hostgrid:error:webhook_ssrf_blocked",
        ) from exc
    if port == 0:
        raise DomainError(
            status_code=422,
            title="Invalid Webhook URL",
            detail="Webhook target_url port must be between 1 and 65535.",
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
    _validate_port(parsed)
    _ensure_hostname_allowed(
        parsed.hostname or "",
        allow_private=settings.hostgrid_allow_private_webhooks,
    )
    return cleaned


async def _resolve_safe_pinned_target(
    target_url: str,
    *,
    allow_private: bool,
) -> tuple[str, str, str]:
    parsed = urlparse(target_url)
    host = parsed.hostname or ""
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port or default_port
    loop = asyncio.get_running_loop()
    try:
        ascii_host = host.encode("idna").decode("ascii")
        infos = await loop.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise DomainError(
            status_code=502,
            title="Webhook DNS Failure",
            detail=f"Failed to resolve webhook host: {exc}",
            error_type="urn:hostgrid:error:webhook_dns_failed",
        ) from exc
    pinned_ip = _pick_validated_ip(infos, allow_private=allow_private)
    host_part = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_url = urlunparse(
        (parsed.scheme, f"{host_part}:{port}", parsed.path or "/", parsed.params, parsed.query, "")
    )
    host_header = ascii_host if port == default_port else f"{ascii_host}:{port}"
    return pinned_url, host_header, ascii_host


def _pick_validated_ip(
    infos: list[Any],
    *,
    allow_private: bool,
) -> str:
    pinned_ip = ""
    for info in infos:
        ip_str = str(info[4][0])
        _validate_ip_literal(ip_str, allow_private=allow_private)
        if not pinned_ip:
            pinned_ip = ip_str
    if not pinned_ip:
        raise DomainError(
            status_code=502,
            title="Webhook DNS Failure",
            detail="DNS resolution returned no usable IP addresses.",
            error_type="urn:hostgrid:error:webhook_dns_failed",
        )
    return pinned_ip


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
    limit: int = 50,
    offset: int = 0,
) -> PaginatedResponse[AlertWebhookResponse]:
    """List configured outbound webhooks without exposing secrets (operator/admin)."""
    require_roles(actor, OPERATOR_OR_ADMIN)
    vault = VaultCryptoEnvelope.from_settings(settings)
    total = int((await session.execute(select(func.count(AlertWebhook.id)))).scalar_one())
    rows = (
        await session.execute(
            select(AlertWebhook)
            .order_by(AlertWebhook.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()
    items = [_serialize_webhook(row, vault) for row in rows]
    return PaginatedResponse(items=items, total=total, limit=limit, offset=offset)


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


def _apply_webhook_patch_fields(
    row: AlertWebhook,
    payload: AlertWebhookUpdateRequest,
    *,
    settings: Settings,
) -> list[str]:
    changed: list[str] = []
    if payload.name is not None:
        row.name = payload.name
        changed.append("name")
    if payload.target_url is not None:
        row.target_url = validate_webhook_target_url(payload.target_url, settings=settings)
        changed.append("target_url")
    if payload.events is not None:
        row.events_json = list(payload.events)
        changed.append("events")
    if payload.is_active is not None:
        row.is_active = payload.is_active
        changed.append("is_active")
    return changed


async def update_alert_webhook(
    session: AsyncSession,
    *,
    actor: ActorContext,
    settings: Settings,
    webhook_id: UUID,
    payload: AlertWebhookUpdateRequest,
) -> AlertWebhookResponse:
    """Partially update webhook settings or rotate secret in Vault (admin only)."""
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
    vault = VaultCryptoEnvelope.from_settings(settings)
    changed = _apply_webhook_patch_fields(row, payload, settings=settings)
    if payload.secret is not None:
        row.secret_encrypted = vault.encrypt(
            payload.secret.encode(),
            scope=str(row.id),
            purpose=ALERT_WEBHOOK_VAULT_PURPOSE,
        )
        changed.append("secret")
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="alert_webhook.updated",
        resource_type="alert_webhook",
        resource_id=str(row.id),
        details={"changed_fields": changed, "is_active": row.is_active},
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
    total = int((await session.execute(select(func.count(AlertDelivery.id)))).scalar_one())
    rows = (
        await session.execute(
            select(AlertDelivery)
            .order_by(desc(AlertDelivery.delivered_at))
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()
    items = [_serialize_delivery(row) for row in rows]
    return PaginatedResponse(items=items, total=total, limit=limit, offset=offset)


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
    request_url: str,
    host_header: str | None,
    sni_hostname: str | None,
    event_type: str,
    timestamp: str,
    signature: str,
    body_bytes: bytes,
    timeout_sec: float,
    transport: httpx.AsyncBaseTransport | None,
) -> tuple[str, int | None, str | None]:
    headers = {
        "Content-Type": "application/json",
        "X-HostGrid-Event": event_type,
        "X-HostGrid-Timestamp": timestamp,
        "X-HostGrid-Signature-256": signature,
    }
    if host_header:
        headers["Host"] = host_header
    extensions: dict[str, Any] = {}
    try:
        if sni_hostname and request_url.startswith("https://"):
            extensions["sni_hostname"] = sni_hostname.encode("idna")
        async with httpx.AsyncClient(
            timeout=timeout_sec,
            follow_redirects=False,
            transport=transport,
        ) as client:
            req = client.build_request(
                "POST",
                request_url,
                content=body_bytes,
                headers=headers,
                extensions=extensions,
            )
            resp = await client.send(req)
        if 200 <= resp.status_code < 300:
            return "delivered", resp.status_code, None
        return "failed", resp.status_code, f"HTTP {resp.status_code}"
    except Exception as exc:
        return "failed", None, str(exc)[:500]


async def _prepare_delivery_target(
    webhook: AlertWebhook,
    *,
    settings: Settings,
    has_mock_transport: bool,
) -> tuple[str, str | None, str | None, str | None, str | None]:
    try:
        safe_url = validate_webhook_target_url(webhook.target_url, settings=settings)
        if has_mock_transport:
            return safe_url, None, None, None, None
        pinned_url, host_hdr, orig_host = await _resolve_safe_pinned_target(
            safe_url,
            allow_private=settings.hostgrid_allow_private_webhooks,
        )
        return pinned_url, host_hdr, orig_host, None, None
    except DomainError as exc:
        err_status = (
            "failed"
            if exc.error_type == "urn:hostgrid:error:webhook_dns_failed"
            else "skipped_ssrf"
        )
        return webhook.target_url, None, None, err_status, exc.detail[:500]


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
    commit: bool = True,
) -> AlertDeliveryResponse:
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    envelope = {"event": event_type, "timestamp": ts, "data": payload}
    body_bytes = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode()
    payload_hash = sha256_hex(body_bytes)

    req_url, host_hdr, sni_host, prep_status, prep_err = await _prepare_delivery_target(
        webhook,
        settings=settings,
        has_mock_transport=(transport is not None),
    )
    status: str
    http_status: int | None
    err_detail: str | None
    if prep_status is not None:
        status, http_status, err_detail = prep_status, None, prep_err
    else:
        sig = _sign_webhook_body(vault, webhook, ts, body_bytes)
        status, http_status, err_detail = await _post_signed_payload(
            request_url=req_url,
            host_header=host_hdr,
            sni_hostname=sni_host,
            event_type=event_type,
            timestamp=ts,
            signature=sig,
            body_bytes=body_bytes,
            timeout_sec=settings.hostgrid_webhook_timeout_sec,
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
    if commit:
        await session.commit()
    else:
        await session.flush()
    return _serialize_delivery(delivery)


async def enqueue_webhook_outbox(
    session: AsyncSession,
    *,
    webhooks: list[AlertWebhook],
    event_type: str,
    payload: dict[str, Any],
) -> list[WebhookOutbox]:
    """Persist outbound webhook events into transactional outbox for retried async delivery."""
    now = utc_now()
    entries = [
        WebhookOutbox(
            webhook_id=wh.id,
            event_type=event_type,
            payload_json=payload,
            status="pending",
            attempts=0,
            max_attempts=len(_OUTBOX_BACKOFF_SECONDS),
            next_attempt_at=now,
        )
        for wh in webhooks
    ]
    session.add_all(entries)
    await session.commit()
    return entries


def _compute_next_backoff(attempt_number: int) -> timedelta:
    idx = min(max(0, attempt_number - 1), len(_OUTBOX_BACKOFF_SECONDS) - 1)
    return timedelta(seconds=_OUTBOX_BACKOFF_SECONDS[idx])


def _apply_outbox_attempt_outcome(
    item: WebhookOutbox,
    *,
    status: str,
    error_detail: str | None,
    now: datetime,
) -> None:
    item.attempts += 1
    item.updated_at = now
    if status in {"delivered", "skipped_ssrf"}:
        item.status = status
        item.last_error = error_detail
        return
    item.last_error = error_detail
    if item.attempts >= item.max_attempts:
        item.status = "dead_letter"
        return
    item.status = "retrying"
    item.next_attempt_at = now + _compute_next_backoff(item.attempts)


async def _load_webhooks_map(
    session: AsyncSession,
    items: list[WebhookOutbox],
) -> dict[UUID, AlertWebhook]:
    wh_ids = {item.webhook_id for item in items}
    wh_rows = (
        await session.execute(select(AlertWebhook).where(AlertWebhook.id.in_(wh_ids)))
    ).scalars().all()
    return {row.id: row for row in wh_rows}


async def _claim_due_outbox_items(
    session: AsyncSession,
    *,
    now: datetime,
    limit: int,
) -> tuple[list[WebhookOutbox], dict[UUID, AlertWebhook]]:
    stale_cutoff = now - timedelta(seconds=_OUTBOX_LEASE_SECONDS)
    due_cond = and_(
        WebhookOutbox.status.in_(("pending", "retrying")),
        WebhookOutbox.next_attempt_at <= now,
    )
    stale_cond = and_(
        WebhookOutbox.status == "in_progress",
        WebhookOutbox.updated_at <= stale_cutoff,
    )
    stmt = (
        select(WebhookOutbox)
        .where(or_(due_cond, stale_cond))
        .order_by(WebhookOutbox.next_attempt_at.asc(), WebhookOutbox.created_at.asc())
        .limit(limit)
    )
    if session.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    items = list((await session.execute(stmt)).scalars().all())
    if not items:
        return [], {}
    for item in items:
        item.status = "in_progress"
        item.updated_at = now
    wh_map = await _load_webhooks_map(session, items)
    await session.commit()
    return items, wh_map


async def _process_claimed_outbox_item(
    session: AsyncSession,
    *,
    item: WebhookOutbox,
    webhook: AlertWebhook | None,
    vault: VaultCryptoEnvelope,
    settings: Settings,
    transport: httpx.AsyncBaseTransport | None,
    metrics: MetricsRegistry | None,
) -> None:
    if webhook is None or not webhook.is_active:
        item.status = "dead_letter"
        item.last_error = "Webhook deleted or inactive."
        item.updated_at = utc_now()
        await session.commit()
        return
    receipt = await _deliver_one(
        session,
        webhook=webhook,
        vault=vault,
        settings=settings,
        event_type=item.event_type,
        payload=item.payload_json,
        transport=transport,
        metrics=metrics,
        commit=False,
    )
    _apply_outbox_attempt_outcome(
        item,
        status=receipt.status,
        error_detail=receipt.error_detail,
        now=utc_now(),
    )
    await session.commit()


async def process_due_webhook_outbox(
    session: AsyncSession,
    *,
    settings: Settings,
    limit: int = 20,
    transport: httpx.AsyncBaseTransport | None = None,
    metrics: MetricsRegistry | None = None,
) -> int:
    """Claim due webhook outbox entries atomically, deliver outside DB lock, and persist outcome."""
    items, wh_map = await _claim_due_outbox_items(session, now=utc_now(), limit=limit)
    if not items:
        return 0
    vault = VaultCryptoEnvelope.from_settings(settings)
    for item in items:
        await _process_claimed_outbox_item(
            session,
            item=item,
            webhook=wh_map.get(item.webhook_id),
            vault=vault,
            settings=settings,
            transport=transport,
            metrics=metrics,
        )
    return len(items)


async def dispatch_alert_event(
    session: AsyncSession,
    *,
    settings: Settings,
    event_type: str,
    payload: dict[str, Any],
    webhook_id: UUID | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    metrics: MetricsRegistry | None = None,
    immediate: bool = False,
) -> list[AlertDeliveryResponse]:
    """Dispatch signed alert event immediately (test/mock) or via persistent PG outbox."""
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
    should_deliver_now = immediate or transport is not None or event_type == "ops.test"
    if not should_deliver_now:
        await enqueue_webhook_outbox(
            session,
            webhooks=matched,
            event_type=event_type,
            payload=payload,
        )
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
