"""WORM immutable audit log service with SHA-256 hash chaining."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import desc, event, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac import ALL_USER_ROLES, ActorContext, require_roles
from app.core.security import canonical_json_bytes, format_rfc3339, sha256_hex, utc_now
from app.core.syslog_sink import emit_syslog_event
from app.db.base import AUDIT_HMAC_SESSION_KEY
from app.db.models import AuditLog
from app.schemas.host import AuditLogItem, AuditVerifyResponse

GENESIS_HASH = "0" * 64


def _resolve_audit_hmac_key(explicit_key: str | None = None) -> str:
    if explicit_key is not None:
        return explicit_key.strip()
    return os.environ.get("HOSTGRID_AUDIT_HMAC_KEY", "").strip()


def _resolve_session_audit_hmac_key(
    session: AsyncSession,
    explicit_key: str | None = None,
) -> str:
    if explicit_key is not None:
        return explicit_key.strip()
    if AUDIT_HMAC_SESSION_KEY in session.info:
        return str(session.info[AUDIT_HMAC_SESSION_KEY]).strip()
    return os.environ.get("HOSTGRID_AUDIT_HMAC_KEY", "").strip()


def compute_audit_record_hash(
    *,
    seq_num: int,
    prev_record_hash: str,
    occurred_at: datetime,
    actor_username: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any],
    hmac_key: str | None = None,
) -> str:
    """Compute deterministic HMAC-SHA256 (or SHA-256 fallback) hash for an audit record."""
    payload = {
        "seq_num": seq_num,
        "prev_record_hash": prev_record_hash,
        "occurred_at": format_rfc3339(occurred_at),
        "actor_username": actor_username,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details,
    }
    raw_bytes = canonical_json_bytes(payload)
    resolved_key = _resolve_audit_hmac_key(hmac_key)
    if resolved_key:
        return hmac.new(resolved_key.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
    return sha256_hex(raw_bytes)


async def _acquire_worm_lock(session: AsyncSession) -> None:
    bind = session.get_bind()
    if bind.dialect.name == "postgresql":
        await session.execute(text("SELECT pg_advisory_xact_lock(hashtext('hostgrid_worm_audit'))"))


def _syslog_severity_for_action(action: str) -> int:
    lowered = action.lower()
    if any(token in lowered for token in ("failed", "locked", "tamper", "rollback", "revoked")):
        return 4
    return 5


def _attach_post_commit_syslog_hooks(session: AsyncSession) -> None:
    """Ensure WORM syslog events are only emitted after DB COMMIT and discarded on ROLLBACK."""
    if session.info.get("_syslog_hooks_attached"):
        return
    sync_sess = session.sync_session

    def _on_commit(_sess: object) -> None:
        pending = session.info.pop("_pending_syslog_events", [])
        for severity, msgid, message in pending:
            emit_syslog_event(severity=severity, msgid=msgid, message=message)

    def _on_rollback(_sess: object) -> None:
        session.info.pop("_pending_syslog_events", None)

    event.listen(sync_sess, "after_commit", _on_commit)
    event.listen(sync_sess, "after_rollback", _on_rollback)
    session.info["_syslog_hooks_attached"] = True


def _queue_post_commit_syslog(
    session: AsyncSession,
    *,
    severity: int,
    msgid: str,
    message: str,
) -> None:
    _attach_post_commit_syslog_hooks(session)
    pending: list[tuple[int, str, str]] = session.info.setdefault("_pending_syslog_events", [])
    pending.append((severity, msgid, message))


async def append_audit_log(
    session: AsyncSession,
    *,
    actor_id: UUID | None,
    actor_username: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append an immutable hash-chained record to audit_logs."""
    # Flush pending domain INSERT/UPDATE statements before acquiring the global WORM lock
    # so Tier-1 row/FK locks are always acquired before Tier-2 hostgrid_worm_audit (AB-BA proof).
    await session.flush()
    await _acquire_worm_lock(session)
    latest_result = await session.execute(
        select(AuditLog).order_by(desc(AuditLog.seq_num)).limit(1)
    )
    latest = latest_result.scalar_one_or_none()
    seq_num = 1 if latest is None else latest.seq_num + 1
    prev_hash = GENESIS_HASH if latest is None else latest.record_hash
    occurred_at = utc_now()
    safe_details = details or {}
    record_hash = compute_audit_record_hash(
        seq_num=seq_num,
        prev_record_hash=prev_hash,
        occurred_at=occurred_at,
        actor_username=actor_username,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=safe_details,
        hmac_key=_resolve_session_audit_hmac_key(session),
    )
    entry = AuditLog(
        seq_num=seq_num,
        id=uuid4(),
        occurred_at=occurred_at,
        actor_id=actor_id,
        actor_username=actor_username,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details_json=safe_details,
        prev_record_hash=prev_hash,
        record_hash=record_hash,
    )
    session.add(entry)
    await session.flush()
    _queue_post_commit_syslog(
        session,
        severity=_syslog_severity_for_action(action),
        msgid=action,
        message=json.dumps(
            {
                "seq_num": seq_num,
                "actor": actor_username,
                "action": action,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "record_hash": record_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ),
    )
    return entry


def _is_record_valid(
    entry: AuditLog,
    expected_seq: int,
    expected_prev: str,
    *,
    hmac_key: str | None = None,
) -> bool:
    if entry.seq_num != expected_seq or entry.prev_record_hash != expected_prev:
        return False
    expected_hash = compute_audit_record_hash(
        seq_num=entry.seq_num,
        prev_record_hash=entry.prev_record_hash,
        occurred_at=entry.occurred_at,
        actor_username=entry.actor_username,
        action=entry.action,
        resource_type=entry.resource_type,
        resource_id=entry.resource_id,
        details=entry.details_json,
        hmac_key=hmac_key,
    )
    return hmac.compare_digest(entry.record_hash, expected_hash)


async def verify_audit_chain(
    session: AsyncSession,
    *,
    actor: ActorContext | None = None,
    hmac_key: str | None = None,
) -> AuditVerifyResponse:
    """Verify full monotonic sequence and HMAC/SHA-256 chain integrity via streaming chunks."""
    if actor is not None:
        require_roles(actor, ALL_USER_ROLES)
    resolved_hmac_key = _resolve_session_audit_hmac_key(session, hmac_key)
    stmt = select(AuditLog).order_by(AuditLog.seq_num.asc()).execution_options(yield_per=500)
    stream = await session.stream_scalars(stmt)
    first_seq: int | None = None
    last_seq: int | None = None
    last_hash: str | None = None
    checked = 0
    expected_prev = GENESIS_HASH
    broken_at: int | None = None

    async for entry in stream:
        if first_seq is None:
            first_seq = entry.seq_num
        checked += 1
        last_seq = entry.seq_num
        last_hash = entry.record_hash
        if broken_at is None and not _is_record_valid(
            entry, checked, expected_prev, hmac_key=resolved_hmac_key
        ):
            broken_at = entry.seq_num
        expected_prev = entry.record_hash

    return AuditVerifyResponse(
        valid=(broken_at is None),
        checked_records=checked,
        first_seq_num=first_seq,
        last_seq_num=last_seq,
        last_record_hash=last_hash,
        broken_at_seq_num=broken_at,
    )


def serialize_audit_log(entry: AuditLog) -> AuditLogItem:
    """Convert ORM AuditLog row into API response schema."""
    return AuditLogItem(
        seq_num=entry.seq_num,
        id=entry.id,
        occurred_at=format_rfc3339(entry.occurred_at),
        actor_id=entry.actor_id,
        actor_username=entry.actor_username,
        action=entry.action,
        resource_type=entry.resource_type,
        resource_id=entry.resource_id,
        details=entry.details_json,
        prev_record_hash=entry.prev_record_hash,
        record_hash=entry.record_hash,
    )
