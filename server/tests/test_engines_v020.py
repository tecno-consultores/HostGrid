# SPDX-License-Identifier: GPL-3.0-only
"""Task 7 tests: APK/OVAL/OSV ranges, cve-cache, EOL rescoring, analyzers, and bundle security."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.core.config import Settings
from app.core.security import sha256_hex
from app.db.models import Finding
from app.schemas.snapshot import ServiceItem
from app.services.cve.feed_parsers import parse_osv_feed, parse_oval_feed
from app.services.cve.versioning import compare_distro_versions, is_version_vulnerable
from app.services.normalizer.native_analyzers import analyze_sysctl
from tests.conftest import login_as


def _make_tar_gz(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_apk_prerelease_oval_lte_and_osv_introduced_multibranch() -> None:
    """Verify APK _alpha.._rc < release < _p, OVAL <=, and OSV [introduced, fixed) ranges."""
    assert compare_distro_versions("1.2.3_alpha1", "1.2.3_beta1") == -1
    assert compare_distro_versions("1.2.3_beta1", "1.2.3_pre1") == -1
    assert compare_distro_versions("1.2.3_pre1", "1.2.3_rc1") == -1
    assert compare_distro_versions("1.2.3_rc1", "1.2.3") == -1
    assert compare_distro_versions("1.2.3", "1.2.3_p1") == -1
    assert is_version_vulnerable("1.2.3_rc1", "1.2.3") is True
    assert is_version_vulnerable("1.2.3_p1", "1.2.3") is False

    oval_xml = """<?xml version="1.0"?>
    <oval_definitions>
      <definitions>
        <definition id="oval:1">
          <metadata><title>OpenSSL LTE</title><reference ref_id="CVE-2025-1111"/></metadata>
          <criteria><criterion test_ref="oval:t:1" comment="openssl check"/></criteria>
        </definition>
      </definitions>
      <tests>
        <dpkginfo_test id="oval:t:1">
          <object object_ref="oval:o:1"/><state state_ref="oval:s:1"/>
        </dpkginfo_test>
      </tests>
      <objects><dpkginfo_object id="oval:o:1"><name>openssl</name></dpkginfo_object></objects>
      <states>
        <dpkginfo_state id="oval:s:1">
          <evr operation="less than or equal">3.0.11-1</evr>
        </dpkginfo_state>
      </states>
    </oval_definitions>"""
    oval_advs = parse_oval_feed(oval_xml, default_ecosystem="Debian:12")
    assert len(oval_advs) == 1
    assert oval_advs[0].fixed_version == "<=3.0.11-1"
    assert is_version_vulnerable("3.0.11-1", oval_advs[0].fixed_version) is True
    assert is_version_vulnerable("3.0.11-2", oval_advs[0].fixed_version) is False

    osv_payload = json.dumps(
        {
            "vulns": [
                {
                    "id": "OSV-2025-1",
                    "aliases": ["CVE-2025-2222"],
                    "summary": "Multi-branch vulnerability",
                    "affected": [
                        {
                            "package": {"ecosystem": "Debian:12", "name": "libfoo"},
                            "ranges": [
                                {"events": [{"introduced": "1.0.0"}, {"fixed": "1.2.5"}]},
                                {"events": [{"introduced": "2.0.0"}, {"fixed": "2.1.3"}]},
                            ],
                        }
                    ],
                }
            ]
        }
    )
    osv_advs = parse_osv_feed(osv_payload)
    assert len(osv_advs) == 1
    expr = osv_advs[0].fixed_version
    assert expr == ">=1.0.0,<1.2.5 || >=2.0.0,<2.1.3"
    assert is_version_vulnerable("0.9.9", expr) is False
    assert is_version_vulnerable("1.1.0", expr) is True
    assert is_version_vulnerable("1.2.5", expr) is False
    assert is_version_vulnerable("2.0.4", expr) is True
    assert is_version_vulnerable("2.1.3", expr) is False
    assert is_version_vulnerable("2.0.0", ">1.9.0,<2.1.0") is True
    assert is_version_vulnerable("2.0.0", "   ") is True


def test_native_analyzers_full_sysctl_ssh_and_insecure_services() -> None:
    """Verify all 10 sysctl params, ssh.* directives, and active legacy insecure services."""
    from app.services.normalizer.native_analyzers import analyze_services

    findings = analyze_sysctl(
        {
            "net.ipv4.ip_forward": "1",
            "kernel.kptr_restrict": "0",
            "kernel.randomize_va_space": "0",
            "net.ipv4.conf.all.accept_redirects": "1",
            "net.ipv4.conf.all.send_redirects": "1",
            "net.ipv4.conf.all.rp_filter": "0",
            "net.ipv4.tcp_syncookies": "0",
            "fs.suid_dumpable": "2",
            "fs.protected_symlinks": "0",
            "fs.protected_hardlinks": "0",
            "ssh.PermitRootLogin": "yes",
            "ssh.PasswordAuthentication": "yes",
        }
    )
    rule_ids = {f.rule_id for f in findings}
    assert {
        "SYSCTL_NET_IPV4_IP_FORWARD",
        "SYSCTL_KERNEL_KPTR_RESTRICT",
        "SYSCTL_KERNEL_RANDOMIZE_VA_SPACE",
        "SYSCTL_NET_IPV4_CONF_ALL_ACCEPT_REDIRECTS",
        "SYSCTL_NET_IPV4_CONF_ALL_SEND_REDIRECTS",
        "SYSCTL_NET_IPV4_CONF_ALL_RP_FILTER",
        "SYSCTL_NET_IPV4_TCP_SYNCOOKIES",
        "SYSCTL_FS_SUID_DUMPABLE",
        "SYSCTL_FS_PROTECTED_SYMLINKS",
        "SYSCTL_FS_PROTECTED_HARDLINKS",
        "SSH_PERMIT_ROOT_LOGIN",
        "SSH_PASSWORD_AUTHENTICATION",
    }.issubset(rule_ids)
    ssh_tools = {f.source_tool for f in findings if f.rule_id.startswith("SSH_")}
    assert ssh_tools == {"native_ssh"}

    svc_findings = analyze_services(
        [
            ServiceItem(name="telnetd.service", state="running", init_system="systemd"),
            ServiceItem(name="vsftpd", state="active", init_system="sysvinit"),
            ServiceItem(name="rshd", state="stopped", init_system="sysvinit"),
        ]
    )
    assert len(svc_findings) == 2
    assert all(f.category == "hardening" for f in svc_findings)


async def test_cve_cache_archiving_ilike_escape_and_eol_rescoring(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
    test_settings: Settings,
) -> None:
    """Verify SHA-256 CVE feed cache archive, ILIKE wildcard escaping, and EOL finding rescoring."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    osv_raw = json.dumps(
        {
            "vulns": [
                {
                    "id": "OSV-CACHE-1",
                    "aliases": ["CVE-2025-3333"],
                    "summary": "Cache archiving test",
                    "affected": [
                        {
                            "package": {"ecosystem": "Debian:12", "name": "curl"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "8.0.0"}]}],
                        }
                    ],
                }
            ]
        }
    )
    imp = await api_client.post(
        "/api/v1/cves/import-feed",
        headers=headers,
        json={"feed_format": "osv", "payload": osv_raw, "rescan_fleet": False},
    )
    assert imp.status_code == 200, imp.text

    expected_sha = sha256_hex(osv_raw.encode("utf-8"))
    cache_dir = Path(test_settings.hostgrid_cve_cache_dir)
    archived_feed = cache_dir / f"{expected_sha}.feed"
    archived_meta = cache_dir / f"{expected_sha}.meta.json"
    assert archived_feed.is_file()
    assert archived_feed.read_text(encoding="utf-8") == osv_raw
    assert archived_meta.is_file()

    # Ingest supported Debian 12 host with curl + insecure sysctl
    snap_resp = await api_client.post(
        "/api/v1/snapshots/import-agentless",
        headers=headers,
        json={
            "hostname": "srv-eol-rescore.internal",
            "machine_id_hash": sha256_hex("srv-eol-rescore-mid"),
            "environment": "prod",
            "collected_at": datetime.now(UTC).isoformat(),
            "connectivity_mode": "agentless",
            "probe": {
                "os_family": "debian",
                "os_name": "Debian GNU/Linux",
                "os_version": "12",
                "kernel_version": "6.1.0",
                "arch": "amd64",
                "init_system": "systemd",
                "capabilities": {},
            },
            "packages": [
                {
                    "package_manager": "dpkg",
                    "name": "curl",
                    "version": "7.88.1-10",
                    "arch": "amd64",
                }
            ],
            "sysctl": {"kernel.randomize_va_space": "0"},
        },
    )
    assert snap_resp.status_code == 201
    snap_id = snap_resp.json()["snapshot_id"]

    # ILIKE wildcard '%' must NOT match unrelated packages
    wild_search = await api_client.get("/api/v1/cves/search?q=%25", headers=headers)
    assert wild_search.status_code == 200
    assert wild_search.json()["total"] == 0

    # Mark Debian 12 as EOL -> existing findings on latest snapshot MUST be rescored (+12)
    eol_upd = await api_client.post(
        "/api/v1/eol/import",
        headers=headers,
        json={
            "entries": [
                {
                    "os_family": "debian",
                    "os_version": "12",
                    "standard_eol_date": "2020-01-01",
                }
            ],
            "reevaluate_fleet": True,
        },
    )
    assert eol_upd.status_code == 200

    async with app_instance.state.session_factory() as session:
        rows = (
            await session.execute(select(Finding).where(Finding.snapshot_id == UUID(snap_id)))
        ).scalars().all()
        sysctl_row = next(r for r in rows if r.rule_id == "SYSCTL_KERNEL_RANDOMIZE_VA_SPACE")
        assert float(sysctl_row.contextual_score) == 90.0
        assert sysctl_row.severity == "critical"
        assert "host_eol(+12)" in sysctl_row.contextual_factors_json


async def test_bundle_anti_downgrade_hkdf_hmac_and_tool_tarball_validation(
    api_client: httpx.AsyncClient,
    test_settings: Settings,
) -> None:
    """Verify enrolled host rejects sha256_integrity_only & raw HMAC, and rejects bad tool tars."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    # 1. Tool bundle rejects non-tar.gz payload before writing to disk
    bad_tool = await api_client.post(
        "/api/v1/bundles/register",
        headers=headers,
        data={"tool_name": "lynis", "version": "9.9.1", "arch": "noarch"},
        files={"file": ("bad.tar.gz", b"not-a-tarball", "application/gzip")},
    )
    assert bad_tool.status_code == 422
    assert not (Path(test_settings.hostgrid_bundles_dir) / "lynis" / "9.9.1").exists()

    # Symlink inside tool bundle tarball rejected
    sym_buf = io.BytesIO()
    with tarfile.open(fileobj=sym_buf, mode="w:gz") as tf:
        sym = tarfile.TarInfo(name="evil-link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    bad_sym = await api_client.post(
        "/api/v1/bundles/register",
        headers=headers,
        data={"tool_name": "lynis", "version": "9.9.2", "arch": "noarch"},
        files={"file": ("sym.tar.gz", sym_buf.getvalue(), "application/gzip")},
    )
    assert bad_sym.status_code == 422

    # 2. Enroll host and verify anti-downgrade + HKDF HMAC separation on air-gapped .bundle
    tok = await api_client.post(
        "/api/v1/enrollments/tokens",
        headers=headers,
        json={"label": "airgap-hkdf", "environment": "prod", "ttl_minutes": 30},
    )
    mid = sha256_hex("srv-airgap-enrolled-01")
    reg = await api_client.post(
        "/api/v1/enrollments/register",
        json={
            "enrollment_token": tok.json()["enrollment_token"],
            "hostname": "srv-airgap-enrolled-01",
            "machine_id_hash": mid,
            "os_family": "debian",
            "os_name": "Debian GNU/Linux",
            "os_version": "12",
            "kernel_version": "6.1.0",
            "arch": "amd64",
            "init_system": "systemd",
            "connectivity_mode": "airgapped",
        },
    )
    assert reg.status_code == 201
    cred_hash = sha256_hex(reg.json()["agent_credential"])

    snap_bytes = json.dumps(
        {
            "hostname": "srv-airgap-enrolled-01",
            "machine_id_hash": mid,
            "collected_at": datetime.now(UTC).isoformat(),
            "agent_version": "0.2.0",
            "probe": {
                "os_family": "debian",
                "os_name": "Debian GNU/Linux",
                "os_version": "12",
                "kernel_version": "6.1.0",
                "arch": "amd64",
                "init_system": "systemd",
                "capabilities": {},
            },
        }
    ).encode("utf-8")

    # Downgrade to sha256_integrity_only on an enrolled host MUST fail 422
    downgrade_manifest = json.dumps(
        {
            "bundle_format_version": "1.0",
            "bundle_id": str(uuid4()),
            "created_at": datetime.now(UTC).isoformat(),
            "hostname": "srv-airgap-enrolled-01",
            "machine_id_hash": mid,
            "agent_version": "0.2.0",
            "signature_mode": "sha256_integrity_only",
            "files": {
                "snapshot.json": {
                    "sha256": sha256_hex(snap_bytes),
                    "size_bytes": len(snap_bytes),
                }
            },
        }
    ).encode("utf-8")
    downgrade_tar = _make_tar_gz(
        [("manifest.json", downgrade_manifest), ("snapshot.json", snap_bytes)]
    )
    downgrade_resp = await api_client.post(
        "/api/v1/snapshots/import-bundle",
        headers=headers,
        files={"file": ("downgrade.bundle", downgrade_tar, "application/gzip")},
    )
    assert downgrade_resp.status_code == 422
    assert downgrade_resp.json()["type"] == "urn:hostgrid:error:signature_downgrade"

    # Legacy raw cred_hash HMAC MUST be rejected once HKDF key derivation is enforced
    hmac_manifest = json.dumps(
        {
            "bundle_format_version": "1.0",
            "bundle_id": str(uuid4()),
            "created_at": datetime.now(UTC).isoformat(),
            "hostname": "srv-airgap-enrolled-01",
            "machine_id_hash": mid,
            "agent_version": "0.2.0",
            "signature_mode": "hmac_host",
            "files": {
                "snapshot.json": {
                    "sha256": sha256_hex(snap_bytes),
                    "size_bytes": len(snap_bytes),
                }
            },
        }
    ).encode("utf-8")
    raw_mac = base64.b64encode(
        hmac.new(cred_hash.encode("utf-8"), hmac_manifest, hashlib.sha256).digest()
    )
    raw_resp = await api_client.post(
        "/api/v1/snapshots/import-bundle",
        headers=headers,
        files={
            "file": (
                "raw-hmac.bundle",
                _make_tar_gz(
                    [
                        ("manifest.json", hmac_manifest),
                        ("manifest.sig", raw_mac),
                        ("snapshot.json", snap_bytes),
                    ]
                ),
                "application/gzip",
            )
        },
    )
    assert raw_resp.status_code == 422

    # HKDF-derived host key MUST succeed (201)
    from app.core.security import derive_bundle_hmac_key

    hkdf_mac = base64.b64encode(
        hmac.new(derive_bundle_hmac_key(cred_hash), hmac_manifest, hashlib.sha256).digest()
    )
    hkdf_resp = await api_client.post(
        "/api/v1/snapshots/import-bundle",
        headers=headers,
        files={
            "file": (
                "hkdf-hmac.bundle",
                _make_tar_gz(
                    [
                        ("manifest.json", hmac_manifest),
                        ("manifest.sig", hkdf_mac),
                        ("snapshot.json", snap_bytes),
                    ]
                ),
                "application/gzip",
            )
        },
    )
    assert hkdf_resp.status_code == 201, hkdf_resp.text


async def test_agentless_bsd_pkg_solaris_pkginfo_and_webhook_dns_classification(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify FreeBSD pkg & Solaris pkginfo packages ingest cleanly and DNS errors log as failed."""
    from unittest.mock import AsyncMock

    import app.services.alerts_service as alerts_mod
    from app.core.errors import DomainError
    from app.db.models import AlertWebhook

    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    for pm_name, host_name, pkg_name in (
        ("pkg", "freebsd-legacy-01", "openssl"),
        ("pkginfo", "solaris-legacy-01", "SUNWopenssl"),
    ):
        resp = await api_client.post(
            "/api/v1/snapshots/import-agentless",
            headers=headers,
            json={
                "hostname": host_name,
                "machine_id_hash": sha256_hex(host_name),
                "environment": "prod",
                "collected_at": datetime.now(UTC).isoformat(),
                "connectivity_mode": "agentless",
                "probe": {
                    "os_family": "other",
                    "os_name": host_name,
                    "os_version": "11",
                    "kernel_version": "11.4",
                    "arch": "amd64",
                    "init_system": "unknown",
                    "capabilities": {},
                },
                "packages": [
                    {
                        "package_manager": pm_name,
                        "name": pkg_name,
                        "version": "1.1.1w",
                        "arch": "amd64",
                    }
                ],
            },
        )
        assert resp.status_code == 201, resp.text

    # DNS resolution failure during webhook delivery must be classified as 'failed'
    dns_err = DomainError(
        status_code=502,
        title="Bad Gateway",
        detail="Unable to resolve webhook hostname via DNS.",
        error_type="urn:hostgrid:error:webhook_dns_failed",
    )
    fake_wh = AlertWebhook(
        id=uuid4(),
        name="dns-fail-hook",
        target_url="https://hooks.example.org/events",
        secret_encrypted=str(uuid4()),
        events_json=["ops.test"],
        is_active=True,
        created_by=uuid4(),
    )
    monkeypatch.setattr(
        alerts_mod,
        "_resolve_safe_pinned_target",
        AsyncMock(side_effect=dns_err),
    )
    _, _, _, prep_status, prep_detail = await alerts_mod._prepare_delivery_target(
        fake_wh,
        settings=test_settings,
        has_mock_transport=False,
    )
    assert prep_status == "failed"
    assert prep_detail and "DNS" in prep_detail
    _ = app_instance
