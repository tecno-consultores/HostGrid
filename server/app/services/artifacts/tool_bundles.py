"""Signed portable tool bundle registry, manifest signing, and safe streaming download."""

from __future__ import annotations

import asyncio
import base64
import io
import os
import re
import tarfile
import tempfile
from pathlib import Path
from typing import IO
from uuid import UUID

from sqlalchemy import Select, case, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.rbac import (
    ADMIN_ONLY,
    ALL_USER_ROLES,
    OPERATOR_OR_ADMIN,
    ActorContext,
    Role,
    require_roles,
)
from app.core.security import (
    canonical_json_bytes,
    format_rfc3339,
    sha256_hex,
    sign_ed25519_b64,
    utc_now,
    verify_ed25519_b64,
)
from app.db.models import ToolBundle
from app.schemas.common import PaginatedResponse
from app.schemas.host import (
    ToolBundleListItem,
    ToolBundleManifestResponse,
    ToolBundleUpdateRequest,
)
from app.services.worm import append_audit_log

_SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")
ALLOWED_BUNDLE_ARCHES = frozenset({"noarch", "amd64", "arm64", "386"})
MAX_TOOL_NAME_LEN = 64
MAX_TOOL_VERSION_LEN = 32
MAX_TOOL_BUNDLE_BYTES = 50 * 1024 * 1024
MAX_TAR_MEMBERS = 2000
DEFAULT_MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
_TAR_READ_CHUNK_BYTES = 65536


def validate_safe_segment(value: str, field_name: str, *, max_length: int = 128) -> str:
    """Reject path traversal, overlong values, or illegal characters in bundle identifiers."""
    if not value or len(value) > max_length or not _SAFE_NAME_RE.match(value) or ".." in value:
        raise DomainError(
            status_code=400,
            title="Bad Request",
            detail=f"Invalid {field_name} identifier.",
            error_type="urn:hostgrid:error:invalid_path_segment",
        )
    return value


def validate_bundle_arch(value: str) -> str:
    """Enforce SPEC.md section 2.2.11 architecture allow-list (noarch|amd64|arm64|386)."""
    cleaned = validate_safe_segment(value, "arch", max_length=32)
    if cleaned not in ALLOWED_BUNDLE_ARCHES:
        raise DomainError(
            status_code=400,
            title="Bad Request",
            detail="Unsupported bundle architecture (allowed: noarch, amd64, arm64, 386).",
            error_type="urn:hostgrid:error:invalid_arch",
        )
    return cleaned


def build_manifest_canonical_json(bundle: ToolBundle) -> str:
    """Construct the exact sorted-key canonical JSON signed with Ed25519."""
    payload = {
        "arch": bundle.arch,
        "filename": bundle.filename,
        "sha256": bundle.sha256,
        "size_bytes": bundle.size_bytes,
        "tool_name": bundle.tool_name,
        "version": bundle.version,
    }
    return canonical_json_bytes(payload).decode("utf-8")


def resolve_safe_bundle_path(bundles_dir: str, filename: str) -> Path:
    """Resolve legacy flat bundle path strictly within bundles_dir preventing path traversal."""
    validate_safe_segment(filename, "filename")
    base = Path(os.path.realpath(bundles_dir))
    candidate = Path(os.path.realpath(base / filename))
    if candidate.parent != base:
        raise DomainError(
            status_code=400,
            title="Bad Request",
            detail="Bundle path escapes configured artifact root.",
            error_type="urn:hostgrid:error:path_traversal",
        )
    return candidate


def resolve_bundle_storage_path(
    bundles_dir: str,
    tool_name: str,
    version: str,
    arch: str,
    filename: str,
) -> Path:
    """Resolve isolated per-(tool, version, arch) path inside bundles_dir preventing collisions."""
    clean_tool = validate_safe_segment(tool_name, "tool_name", max_length=MAX_TOOL_NAME_LEN)
    clean_ver = validate_safe_segment(version, "version", max_length=MAX_TOOL_VERSION_LEN)
    clean_arch = validate_bundle_arch(arch)
    clean_file = validate_safe_segment(filename, "filename")
    base = Path(os.path.realpath(bundles_dir))
    subdir = Path(os.path.realpath(base / clean_tool / clean_ver / clean_arch))
    candidate = Path(os.path.realpath(subdir / clean_file))
    if candidate.parent != subdir or not candidate.is_relative_to(base):
        raise DomainError(
            status_code=400,
            title="Bad Request",
            detail="Bundle path escapes configured artifact root.",
            error_type="urn:hostgrid:error:path_traversal",
        )
    return candidate


def _validate_tar_member(member: tarfile.TarInfo) -> None:
    name = member.name.removeprefix("./")
    if (
        member.issym()
        or member.islnk()
        or not (member.isfile() or member.isdir())
        or name.startswith("/")
        or "\\" in name
        or ".." in Path(name).parts
    ):
        raise DomainError(
            status_code=422,
            title="Unsafe Tool Archive",
            detail=f"Tool bundle archive contains unsafe member '{member.name}'.",
            error_type="urn:hostgrid:error:unsafe_tool_bundle",
        )


def _raise_uncompressed_limit_exceeded(limit_bytes: int) -> None:
    raise DomainError(
        status_code=422,
        title="Tool Archive Exceeds Uncompressed Limit",
        detail=f"Tool bundle uncompressed payload exceeds {limit_bytes} bytes.",
        error_type="urn:hostgrid:error:tool_bundle_decompression_limit",
    )


def _stream_read_bounded(
    extracted: IO[bytes],
    remaining_budget: int,
    limit_bytes: int,
) -> int:
    read_total = 0
    while chunk := extracted.read(_TAR_READ_CHUNK_BYTES):
        read_total += len(chunk)
        if read_total > remaining_budget:
            _raise_uncompressed_limit_exceeded(limit_bytes)
    return read_total


def _measure_tar_member_bytes(
    tf: tarfile.TarFile,
    member: tarfile.TarInfo,
    remaining_budget: int,
    limit_bytes: int,
) -> int:
    if member.size > remaining_budget:
        _raise_uncompressed_limit_exceeded(limit_bytes)
    if not member.isfile():
        return 0
    extracted = tf.extractfile(member)
    if extracted is None:
        return 0
    return _stream_read_bounded(extracted, remaining_budget, limit_bytes)


def _validate_tar_members_bounded(
    tf: tarfile.TarFile,
    max_uncompressed_bytes: int,
) -> None:
    count = 0
    total_uncompressed = 0
    for member in tf:
        count += 1
        if count > MAX_TAR_MEMBERS:
            raise DomainError(
                status_code=422,
                title="Too Many Archive Entries",
                detail=f"Tool bundle archive exceeds maximum {MAX_TAR_MEMBERS} entries.",
                error_type="urn:hostgrid:error:unsafe_tool_bundle",
            )
        _validate_tar_member(member)
        remaining = max_uncompressed_bytes - total_uncompressed
        total_uncompressed += _measure_tar_member_bytes(
            tf, member, remaining, max_uncompressed_bytes
        )
    if count == 0:
        raise DomainError(
            status_code=422,
            title="Empty Tool Archive",
            detail="Tool bundle archive must contain at least one entry.",
            error_type="urn:hostgrid:error:invalid_tool_bundle",
        )


def _validate_tool_tarball(
    tarball_bytes: bytes,
    *,
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
) -> None:
    try:
        with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tf:
            _validate_tar_members_bounded(tf, max_uncompressed_bytes)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise DomainError(
            status_code=422,
            title="Invalid Tool Archive",
            detail="Tool bundle upload must be a valid gzip-compressed tar archive.",
            error_type="urn:hostgrid:error:invalid_tool_bundle",
        ) from exc


def _write_bundle_file_sync(
    bundles_dir: str,
    tool_name: str,
    version: str,
    arch: str,
    filename: str,
    tarball_bytes: bytes,
) -> tuple[Path, bool]:
    target_path = resolve_bundle_storage_path(bundles_dir, tool_name, version, arch, filename)
    existed_before = target_path.exists()
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".bundle-", suffix=".tmp", dir=str(target_path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(tarball_bytes)
        os.replace(tmp_name, target_path)
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return target_path, existed_before


def _validate_provided_signature(
    settings: Settings,
    canonical_bytes: bytes,
    clean_sig: str,
) -> str:
    try:
        raw_sig = base64.b64decode(clean_sig, validate=True)
    except ValueError as exc:
        raise DomainError(
            status_code=422,
            title="Invalid Bundle Signature",
            detail="Provided signature_b64 is not valid Base64.",
            error_type="urn:hostgrid:error:invalid_signature",
        ) from exc
    if len(raw_sig) != 64:
        raise DomainError(
            status_code=422,
            title="Invalid Bundle Signature",
            detail="Ed25519 signature_b64 must decode to exactly 64 bytes.",
            error_type="urn:hostgrid:error:invalid_signature",
        )
    if not settings.hostgrid_bundle_signing_pubkey_b64.strip():
        raise DomainError(
            status_code=422,
            title="Bundle Signing Key Not Configured",
            detail=(
                "HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64 must be configured to verify "
                "provided Ed25519 signatures."
            ),
            error_type="urn:hostgrid:error:signing_key_unconfigured",
        )
    if not verify_ed25519_b64(
        settings.hostgrid_bundle_signing_pubkey_b64,
        canonical_bytes,
        clean_sig,
    ):
        raise DomainError(
            status_code=422,
            title="Invalid Bundle Signature",
            detail="Provided Ed25519 signature failed verification against signing public key.",
            error_type="urn:hostgrid:error:invalid_signature",
        )
    return clean_sig


async def _find_existing_bundle(
    session: AsyncSession,
    *,
    clean_tool: str,
    clean_ver: str,
    clean_arch: str,
) -> ToolBundle | None:
    return (
        await session.execute(
            select(ToolBundle).where(
                ToolBundle.tool_name == clean_tool,
                ToolBundle.version == clean_ver,
                ToolBundle.arch == clean_arch,
            )
        )
    ).scalar_one_or_none()


async def _enforce_overwrite_authorization(
    session: AsyncSession,
    *,
    actor: ActorContext,
    existing: ToolBundle | None,
    clean_tool: str,
    clean_ver: str,
    clean_arch: str,
    clean_file: str,
) -> None:
    """Enforce D-05 OPT-A: only admin may overwrite/reactivate an existing bundle (AU-2 WORM)."""
    if existing is None or actor.role == Role.ADMIN:
        return
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="bundle.register_denied",
        resource_type="tool_bundle",
        resource_id=f"{clean_tool}:{clean_ver}:{clean_arch}",
        details={
            "reason": "non_admin_overwrite_or_reactivate_forbidden",
            "existing_bundle_id": str(existing.id),
            "existing_is_active": existing.is_active,
            "requested_filename": clean_file,
        },
    )
    await session.commit()
    raise DomainError(
        status_code=403,
        title="Forbidden",
        detail="Only administrators may overwrite or reactivate an existing tool bundle.",
        error_type="urn:hostgrid:error:forbidden",
    )


def _apply_bundle_upsert(
    session: AsyncSession,
    *,
    existing: ToolBundle | None,
    clean_tool: str,
    clean_ver: str,
    clean_arch: str,
    clean_file: str,
    digest: str,
    resolved_sig: str,
    size_bytes: int,
) -> ToolBundle:
    if existing is None:
        bundle = ToolBundle(
            tool_name=clean_tool,
            version=clean_ver,
            arch=clean_arch,
            filename=clean_file,
            sha256=digest,
            signature_b64=resolved_sig,
            size_bytes=size_bytes,
            is_active=True,
        )
        session.add(bundle)
        return bundle
    existing.filename = clean_file
    existing.sha256 = digest
    existing.signature_b64 = resolved_sig
    existing.size_bytes = size_bytes
    existing.is_active = True
    existing.published_at = utc_now()
    return existing


def _cleanup_superseded_bundle_file(
    bundles_dir: str,
    *,
    clean_tool: str,
    clean_ver: str,
    clean_arch: str,
    previous_filename: str | None,
    current_filename: str,
) -> None:
    if previous_filename is None or previous_filename == current_filename:
        return
    old_path = resolve_bundle_storage_path(
        bundles_dir, clean_tool, clean_ver, clean_arch, previous_filename
    )
    old_path.unlink(missing_ok=True)


async def register_tool_bundle(
    session: AsyncSession,
    *,
    settings: Settings,
    actor: ActorContext,
    tool_name: str,
    version: str,
    arch: str,
    filename: str,
    tarball_bytes: bytes,
    signature_b64: str | None = None,
) -> ToolBundleManifestResponse:
    """Store and sign (or verify provided signature of) a portable tool bundle."""
    require_roles(actor, OPERATOR_OR_ADMIN)
    clean_tool = validate_safe_segment(tool_name, "tool_name", max_length=MAX_TOOL_NAME_LEN)
    clean_ver = validate_safe_segment(version, "version", max_length=MAX_TOOL_VERSION_LEN)
    clean_arch = validate_bundle_arch(arch)
    clean_file = validate_safe_segment(filename, "filename")
    existing = await _find_existing_bundle(
        session, clean_tool=clean_tool, clean_ver=clean_ver, clean_arch=clean_arch
    )
    await _enforce_overwrite_authorization(
        session,
        actor=actor,
        existing=existing,
        clean_tool=clean_tool,
        clean_ver=clean_ver,
        clean_arch=clean_arch,
        clean_file=clean_file,
    )
    await asyncio.to_thread(
        _validate_tool_tarball,
        tarball_bytes,
        max_uncompressed_bytes=settings.max_bundle_uncompressed_bytes,
    )

    digest = sha256_hex(tarball_bytes)
    size_bytes = len(tarball_bytes)
    temp_bundle = ToolBundle(
        tool_name=clean_tool,
        version=clean_ver,
        arch=clean_arch,
        filename=clean_file,
        sha256=digest,
        signature_b64="",
        size_bytes=size_bytes,
    )
    canonical = build_manifest_canonical_json(temp_bundle)
    resolved_sig = _resolve_signature(settings, canonical.encode("utf-8"), signature_b64)
    previous_filename = existing.filename if existing is not None else None

    written_path, existed_before = await asyncio.to_thread(
        _write_bundle_file_sync,
        settings.hostgrid_bundles_dir,
        clean_tool,
        clean_ver,
        clean_arch,
        clean_file,
        tarball_bytes,
    )

    try:
        bundle = _apply_bundle_upsert(
            session,
            existing=existing,
            clean_tool=clean_tool,
            clean_ver=clean_ver,
            clean_arch=clean_arch,
            clean_file=clean_file,
            digest=digest,
            resolved_sig=resolved_sig,
            size_bytes=size_bytes,
        )
        await append_audit_log(
            session,
            actor_id=actor.actor_id,
            actor_username=actor.username,
            action="tool_bundle.registered",
            resource_type="tool_bundle",
            resource_id=f"{clean_tool}:{clean_ver}:{clean_arch}",
            details={"filename": clean_file, "sha256": digest, "size_bytes": size_bytes},
        )
        await session.commit()
    except Exception:
        await session.rollback()
        if not existed_before:
            written_path.unlink(missing_ok=True)
        raise
    await asyncio.to_thread(
        _cleanup_superseded_bundle_file,
        settings.hostgrid_bundles_dir,
        clean_tool=clean_tool,
        clean_ver=clean_ver,
        clean_arch=clean_arch,
        previous_filename=previous_filename,
        current_filename=clean_file,
    )
    return _to_manifest_response(bundle)


def _resolve_signature(
    settings: Settings,
    canonical_bytes: bytes,
    provided_sig: str | None,
) -> str:
    if provided_sig and provided_sig.strip():
        return _validate_provided_signature(settings, canonical_bytes, provided_sig.strip())
    if settings.hostgrid_bundle_signing_privkey_b64:
        return sign_ed25519_b64(settings.hostgrid_bundle_signing_privkey_b64, canonical_bytes)
    raise DomainError(
        status_code=422,
        title="Missing Signature",
        detail="Provide Ed25519 signature_b64 or configure HOSTGRID_BUNDLE_SIGNING_PRIVKEY_B64.",
        error_type="urn:hostgrid:error:missing_signature",
    )


def _build_bundle_lookup_stmt(
    clean_tool: str,
    version: str,
    clean_arch: str | None,
) -> Select[ToolBundle]:
    stmt = select(ToolBundle).where(
        ToolBundle.tool_name == clean_tool,
        ToolBundle.is_active.is_(True),
    )
    if clean_arch is not None:
        stmt = stmt.where(ToolBundle.arch == clean_arch)
    noarch_first = case((ToolBundle.arch == "noarch", 0), else_=1)
    if version == "latest":
        return stmt.order_by(
            desc(ToolBundle.published_at),
            noarch_first,
            ToolBundle.arch.asc(),
            ToolBundle.id.asc(),
        ).limit(1)
    clean_ver = validate_safe_segment(version, "version", max_length=MAX_TOOL_VERSION_LEN)
    return (
        stmt.where(ToolBundle.version == clean_ver)
        .order_by(
            noarch_first,
            desc(ToolBundle.published_at),
            ToolBundle.arch.asc(),
            ToolBundle.id.asc(),
        )
        .limit(1)
    )


async def _find_tool_bundle(
    session: AsyncSession,
    tool_name: str,
    version: str,
    arch: str | None = None,
) -> ToolBundle:
    clean_tool = validate_safe_segment(tool_name, "tool_name", max_length=MAX_TOOL_NAME_LEN)
    stripped_arch = arch.strip() if arch is not None else ""
    clean_arch = validate_bundle_arch(stripped_arch) if stripped_arch else None
    stmt = _build_bundle_lookup_stmt(clean_tool, version, clean_arch)
    bundle = (await session.execute(stmt)).scalar_one_or_none()
    if bundle is None:
        raise DomainError(
            status_code=404,
            title="Not Found",
            detail="Requested tool bundle was not found.",
            error_type="urn:hostgrid:error:not_found",
        )
    return bundle


def _to_manifest_response(bundle: ToolBundle) -> ToolBundleManifestResponse:
    base_url = f"/api/v1/bundles/{bundle.tool_name}/{bundle.version}/download"
    download_url = base_url if bundle.arch == "noarch" else f"{base_url}?arch={bundle.arch}"
    return ToolBundleManifestResponse(
        tool_name=bundle.tool_name,
        version=bundle.version,
        arch=bundle.arch,
        filename=bundle.filename,
        sha256=bundle.sha256,
        size_bytes=bundle.size_bytes,
        manifest_canonical_json=build_manifest_canonical_json(bundle),
        signature_b64=bundle.signature_b64,
        download_url=download_url,
    )


def _to_bundle_list_item(bundle: ToolBundle) -> ToolBundleListItem:
    base_url = f"/api/v1/bundles/{bundle.tool_name}/{bundle.version}/download"
    download_url = base_url if bundle.arch == "noarch" else f"{base_url}?arch={bundle.arch}"
    return ToolBundleListItem(
        id=bundle.id,
        tool_name=bundle.tool_name,
        version=bundle.version,
        arch=bundle.arch,
        filename=bundle.filename,
        sha256=bundle.sha256,
        size_bytes=bundle.size_bytes,
        is_active=bundle.is_active,
        published_at=format_rfc3339(bundle.published_at),
        download_url=download_url,
    )


async def list_tool_bundles(
    session: AsyncSession,
    *,
    actor: ActorContext,
    limit: int = 50,
    offset: int = 0,
) -> PaginatedResponse[ToolBundleListItem]:
    """List registered portable tool bundles ordered newest first (viewer+)."""
    require_roles(actor, ALL_USER_ROLES)
    total = int((await session.execute(select(func.count(ToolBundle.id)))).scalar_one())
    rows = (
        await session.execute(
            select(ToolBundle)
            .order_by(desc(ToolBundle.published_at), ToolBundle.tool_name.asc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()
    return PaginatedResponse(
        items=[_to_bundle_list_item(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


async def update_tool_bundle(
    session: AsyncSession,
    *,
    actor: ActorContext,
    bundle_id: UUID,
    payload: ToolBundleUpdateRequest,
) -> ToolBundleListItem:
    """Activate or deactivate a registered portable tool bundle (admin only, WORM)."""
    require_roles(actor, ADMIN_ONLY)
    bundle = (
        await session.execute(select(ToolBundle).where(ToolBundle.id == bundle_id))
    ).scalar_one_or_none()
    if bundle is None:
        raise DomainError(
            status_code=404,
            title="Not Found",
            detail="Tool bundle not found.",
            error_type="urn:hostgrid:error:not_found",
        )
    bundle.is_active = payload.is_active
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="tool_bundle.updated",
        resource_type="tool_bundle",
        resource_id=str(bundle.id),
        details={
            "tool_name": bundle.tool_name,
            "version": bundle.version,
            "arch": bundle.arch,
            "is_active": bundle.is_active,
        },
    )
    await session.commit()
    return _to_bundle_list_item(bundle)


async def get_tool_bundle_manifest(
    session: AsyncSession,
    *,
    actor: ActorContext,
    tool_name: str,
    version: str,
    arch: str | None = None,
) -> ToolBundleManifestResponse:
    """Return signed manifest metadata for a portable tool bundle."""
    if not actor.is_agent:
        require_roles(actor, ALL_USER_ROLES)
    bundle = await _find_tool_bundle(session, tool_name, version, arch=arch)
    return _to_manifest_response(bundle)


async def get_tool_bundle_file(
    session: AsyncSession,
    *,
    settings: Settings,
    actor: ActorContext,
    tool_name: str,
    version: str,
    arch: str | None = None,
) -> tuple[Path, ToolBundle]:
    """Resolve and verify on-disk bundle tarball for download."""
    if not actor.is_agent:
        require_roles(actor, OPERATOR_OR_ADMIN)
    bundle = await _find_tool_bundle(session, tool_name, version, arch=arch)
    path = resolve_bundle_storage_path(
        settings.hostgrid_bundles_dir,
        bundle.tool_name,
        bundle.version,
        bundle.arch,
        bundle.filename,
    )
    if not path.is_file():
        legacy_path = resolve_safe_bundle_path(settings.hostgrid_bundles_dir, bundle.filename)
        if legacy_path.is_file():
            path = legacy_path
        else:
            raise DomainError(
                status_code=404,
                title="Not Found",
                detail="Bundle archive file missing on storage.",
                error_type="urn:hostgrid:error:bundle_missing",
            )
    return path, bundle
