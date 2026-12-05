"""Integration and security tests for offline EOL catalog API and MCP JSON-RPC 2.0 server."""

from __future__ import annotations

import asyncio
import io
import json
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError

from app.core.rbac import ActorContext, Role
from app.mcp.__main__ import main as mcp_cli_main
from app.mcp.__main__ import run_stdio_session
from app.mcp.dispatcher import dispatch_mcp_request
from app.mcp.schemas import McpJsonRpcRequest, SearchCvesArgs
from tests.conftest import FIXTURES_DIR, login_as


class _FakeTtyStdin(io.StringIO):
    def isatty(self) -> bool:
        return True


class _FakePipeStdin(io.StringIO):
    def isatty(self) -> bool:
        return False


async def _seed_host_snapshot_for_mcp(
    client: httpx.AsyncClient,
    *,
    admin_hdr: dict[str, str],
) -> tuple[str, str]:
    tok_resp = await client.post(
        "/api/v1/enrollments/tokens",
        headers=admin_hdr,
        json={"label": "mcp-test-host", "environment": "prod", "ttl_minutes": 30},
    )
    assert tok_resp.status_code == 201
    enroll_tok = tok_resp.json()["enrollment_token"]

    reg = await client.post(
        "/api/v1/enrollments/register",
        json={
            "enrollment_token": enroll_tok,
            "hostname": "srv-mcp-01.internal",
            "machine_id_hash": "b" * 64,
            "os_family": "debian",
            "os_name": "Debian GNU/Linux",
            "os_version": "12",
            "kernel_version": "6.1.0-26-amd64",
            "arch": "amd64",
            "init_system": "systemd",
            "connectivity_mode": "lan",
            "environment": "prod",
        },
    )
    assert reg.status_code == 201
    host_id = str(reg.json()["host_id"])
    agent_cred = str(reg.json()["agent_credential"])

    lynis_dat = (FIXTURES_DIR / "lynis_debian8.dat").read_text(encoding="utf-8")
    snap = await client.post(
        "/api/v1/snapshots",
        headers={"Authorization": f"Bearer {agent_cred}"},
        json={
            "host_id": host_id,
            "collected_at": "2026-11-28T18:00:00.000Z",
            "agent_version": "0.1.0",
            "connectivity_mode": "lan",
            "probe": {
                "os_family": "debian",
                "os_name": "Debian GNU/Linux",
                "os_version": "12",
                "kernel_version": "6.1.0-26-amd64",
                "arch": "amd64",
                "init_system": "systemd",
                "capabilities": {},
            },
            "packages": [
                {
                    "package_manager": "dpkg",
                    "name": "openssl",
                    "source_package": "openssl",
                    "epoch": "",
                    "version": "3.0.11-1~deb12u2",
                    "release": "",
                    "arch": "amd64",
                }
            ],
            "network": {
                "listening_sockets": [
                    {
                        "proto": "tcp",
                        "local_addr": ".".join(("0", "0", "0", "0")),
                        "port": 443,
                        "process": "nginx",
                        "pid": 100,
                    }
                ]
            },
            "services": [],
            "sysctl": {},
            "repos": {
                "access_ok": True,
                "gpg_verified": True,
                "configured_sources": [],
                "check_detail": "ok",
            },
            "lynis": {"executed": True, "lynis_version": "3.1.4", "report_dat": lynis_dat},
        },
    )
    assert snap.status_code == 201
    return host_id, str(snap.json()["snapshot_id"])


async def test_eol_catalog_listing_import_and_reevaluation(api_client: httpx.AsyncClient) -> None:
    """Verify offline EOL catalog GET, RBAC guard, import upsert, and fleet re-evaluation."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    viewer_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    op_hdr = {"Authorization": f"Bearer {op_tok}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}

    host_id, snap_id = await _seed_host_snapshot_for_mcp(api_client, admin_hdr=admin_hdr)

    catalog = await api_client.get("/api/v1/eol?os_family=debian", headers=viewer_hdr)
    assert catalog.status_code == 200
    assert any(item["os_version"] == "12" for item in catalog.json()["items"])

    forbidden = await api_client.post(
        "/api/v1/eol/import",
        headers=op_hdr,
        json={
            "entries": [
                {
                    "os_family": "debian",
                    "os_version": "12",
                    "standard_eol_date": "2026-01-01",
                }
            ],
            "reevaluate_fleet": True,
        },
    )
    assert forbidden.status_code == 403

    imported = await api_client.post(
        "/api/v1/eol/import",
        headers=admin_hdr,
        json={
            "entries": [
                {
                    "os_family": "debian",
                    "os_version": "12",
                    "codename": "bookworm",
                    "release_date": "2023-06-10",
                    "standard_eol_date": "2026-01-01",
                    "extended_eol_date": "2028-06-30",
                    "notes": "Retrofitted offline EOL override",
                },
                {
                    "os_family": "ubuntu",
                    "os_version": "25.04",
                    "codename": "plucky",
                    "standard_eol_date": "2026-12-15",
                    "notes": "Approaching test window",
                },
                {
                    "os_family": "debian",
                    "os_version": "14",
                    "codename": "forky",
                    "standard_eol_date": "2032-08-01",
                },
            ],
            "reevaluate_fleet": True,
        },
    )
    assert imported.status_code == 200
    imp_data = imported.json()
    assert imp_data["upserted"] == 3
    assert imp_data["hosts_reevaluated"] == 1
    assert imp_data["eol_hosts_count"] == 1

    host_after = await api_client.get(f"/api/v1/hosts/{host_id}", headers=viewer_hdr)
    assert host_after.status_code == 200
    assert host_after.json()["eol_status"] == "eol"

    findings = await api_client.get(
        f"/api/v1/snapshots/{snap_id}/findings?category=eol",
        headers=viewer_hdr,
    )
    assert findings.status_code == 200
    assert findings.json()["total"] == 1
    assert findings.json()["items"][0]["rule_id"] == "OS_EOL"

    reeval = await api_client.post("/api/v1/eol/reevaluate-fleet", headers=admin_hdr)
    assert reeval.status_code == 200
    assert reeval.json()["eol_hosts_count"] == 1

    worm = await api_client.get("/api/v1/audit/logs?limit=10", headers=viewer_hdr)
    actions = [item["action"] for item in worm.json()["items"]]
    assert "eol_catalog.imported" in actions
    assert "eol_catalog.fleet_reevaluated" in actions


async def _rpc_call(
    api_client: httpx.AsyncClient,
    *,
    headers: dict[str, str],
    req_id: str | int,
    method: str,
    params: dict[str, object] | None = None,
) -> dict[str, object]:
    resp = await api_client.post(
        "/api/v1/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params or {},
        },
    )
    assert resp.status_code == 200
    body: dict[str, object] = resp.json()
    return body


async def test_mcp_http_tools_lifecycle_and_rbac(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify MCP JSON-RPC 2.0 discovery, all tools, RBAC enforcement, and logout revocation."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    viewer_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    op_hdr = {"Authorization": f"Bearer {op_tok}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}

    host_id, snap_id = await _seed_host_snapshot_for_mcp(api_client, admin_hdr=admin_hdr)

    init_body = await _rpc_call(api_client, headers=viewer_hdr, req_id=1, method="initialize")
    init_res = init_body["result"]
    assert isinstance(init_res, dict)
    assert init_res["serverInfo"]["name"] == "hostgrid-mcp"

    notif = await api_client.post(
        "/api/v1/mcp",
        headers=viewer_hdr,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert notif.status_code == 202

    notif_with_id = await _rpc_call(
        api_client, headers=viewer_hdr, req_id=2, method="notifications/initialized"
    )
    assert notif_with_id["result"] == {}

    ping_res = await _rpc_call(api_client, headers=viewer_hdr, req_id=3, method="ping")
    assert ping_res["result"] == {}

    tools_body = await _rpc_call(api_client, headers=viewer_hdr, req_id=4, method="tools/list")
    tools_res = tools_body["result"]
    assert isinstance(tools_res, dict)
    tool_names = [t["name"] for t in tools_res["tools"]]
    assert len(tool_names) == 10
    assert "propose_patch_plan" in tool_names

    read_calls: list[tuple[str, dict[str, object]]] = [
        ("list_hosts", {"limit": 10}),
        ("get_host_detail", {"host_id": host_id}),
        ("get_snapshot_drift", {"snapshot_id": snap_id}),
        ("list_snapshot_findings", {"snapshot_id": snap_id}),
        ("search_cves", {"query": "openssl"}),
        ("export_host_report", {"host_id": host_id, "report_format": "markdown"}),
        ("export_host_report", {"host_id": host_id, "report_format": "json"}),
        ("list_eol_catalog", {"os_family": "debian"}),
        ("verify_worm_audit", {}),
        ("list_patch_plans", {}),
    ]
    for idx, (tool_name, args) in enumerate(read_calls, start=10):
        out = await _rpc_call(
            api_client,
            headers=viewer_hdr,
            req_id=idx,
            method="tools/call",
            params={"name": tool_name, "arguments": args},
        )
        assert "result" in out, out

    plan_args = {
        "title": "MCP Proposed OpenSSL Update",
        "target_host_ids": [host_id],
        "packages": ["openssl"],
        "canary_percent": 50,
        "max_wave_percent": 100,
        "idempotency_key": str(uuid4()),
    }
    viewer_denied = await _rpc_call(
        api_client,
        headers=viewer_hdr,
        req_id=30,
        method="tools/call",
        params={"name": "propose_patch_plan", "arguments": plan_args},
    )
    assert viewer_denied["error"]["code"] == -32003  # type: ignore[index]

    async with app_instance.state.session_factory() as direct_session:
        direct_viewer = ActorContext(actor_id=None, username="direct_v", role=Role.VIEWER)
        direct_res = await dispatch_mcp_request(
            direct_session,
            actor=direct_viewer,
            raw_payload={
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {"name": "propose_patch_plan", "arguments": plan_args},
            },
        )
        assert direct_res is not None
        assert direct_res["error"]["code"] == -32003

    op_plan = await _rpc_call(
        api_client,
        headers=op_hdr,
        req_id=32,
        method="tools/call",
        params={"name": "propose_patch_plan", "arguments": plan_args},
    )
    assert op_plan["result"]["structuredContent"]["status"] == "DRY_RUN_READY"  # type: ignore[index]

    unknown_tool = await _rpc_call(
        api_client,
        headers=viewer_hdr,
        req_id=40,
        method="tools/call",
        params={"name": "nonexistent_tool", "arguments": {}},
    )
    assert unknown_tool["error"]["code"] == -32601  # type: ignore[index]

    bad_args = await _rpc_call(
        api_client,
        headers=viewer_hdr,
        req_id=41,
        method="tools/call",
        params={"name": "list_hosts", "arguments": {"unexpected_extra": True}},
    )
    assert bad_args["error"]["code"] == -32602  # type: ignore[index]

    bad_call_params = await _rpc_call(
        api_client,
        headers=viewer_hdr,
        req_id=42,
        method="tools/call",
        params={"arguments": {}},
    )
    assert bad_call_params["error"]["code"] == -32602  # type: ignore[index]

    unknown_method = await _rpc_call(
        api_client, headers=viewer_hdr, req_id=43, method="resources/list"
    )
    assert unknown_method["error"]["code"] == -32601  # type: ignore[index]

    missing_host = await _rpc_call(
        api_client,
        headers=viewer_hdr,
        req_id=44,
        method="tools/call",
        params={"name": "get_host_detail", "arguments": {"host_id": str(uuid4())}},
    )
    assert missing_host["error"]["code"] == -32004  # type: ignore[index]

    invalid_rpc = await api_client.post("/api/v1/mcp", headers=viewer_hdr, json={"id": 45})
    assert invalid_rpc.status_code == 200
    assert invalid_rpc.json()["error"]["code"] == -32600

    assert (await api_client.post("/api/v1/auth/logout", headers=viewer_hdr)).status_code == 200
    revoked_call = await api_client.post(
        "/api/v1/mcp",
        headers=viewer_hdr,
        json={"jsonrpc": "2.0", "id": 46, "method": "ping"},
    )
    assert revoked_call.status_code == 401


def test_mcp_schema_validation_rejects_control_chars() -> None:
    """Ensure MCP schemas enforce StrictBaseModel single-line sanitization."""
    with pytest.raises(ValidationError):
        McpJsonRpcRequest.model_validate({"jsonrpc": "2.0", "method": "ping\nbad"})
    with pytest.raises(ValidationError):
        SearchCvesArgs.model_validate({"query": "openssl\x00"})


async def test_mcp_stdio_cli_and_session(
    app_instance: FastAPI,
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify stdio MCP CLI TTY guard, auth failure handling, and JSON-RPC loop."""
    tty_out = io.StringIO()
    tty_err = io.StringIO()
    assert (
        mcp_cli_main(
            [],
            stdin=_FakeTtyStdin(""),
            stdout=tty_out,
            stderr=tty_err,
            settings=app_instance.state.settings,
        )
        == 0
    )
    assert "usage:" in tty_out.getvalue().lower()
    assert (
        mcp_cli_main(
            ["--help"],
            stdin=_FakePipeStdin(""),
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        == 0
    )

    monkeypatch.delenv("HOSTGRID_MCP_TOKEN", raising=False)
    no_tok_err = io.StringIO()
    assert (
        mcp_cli_main(
            ["--stdio"],
            stdin=_FakePipeStdin(""),
            stdout=io.StringIO(),
            stderr=no_tok_err,
            settings=app_instance.state.settings,
        )
        == 1
    )
    assert "HOSTGRID_MCP_TOKEN" in no_tok_err.getvalue()

    bad_tok_err = io.StringIO()
    bad_tok = ".".join(("invalid", "jwt", "token"))
    code = await run_stdio_session(
        session_factory=app_instance.state.session_factory,
        settings=app_instance.state.settings,
        token=bad_tok,
        stdin=io.StringIO(""),
        stdout=io.StringIO(),
        stderr=bad_tok_err,
    )
    assert code == 1
    assert "Authentication failed" in bad_tok_err.getvalue()

    viewer_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    lines = "\n".join(
        [
            "",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            "{not-valid-json",
            "[]",
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "list_eol_catalog", "arguments": {"limit": 5}},
                }
            ),
        ]
    )
    monkeypatch.setenv("HOSTGRID_MCP_TOKEN", viewer_tok)
    cli_out = io.StringIO()
    cli_err = io.StringIO()
    ok_code = await asyncio.to_thread(
        mcp_cli_main,
        ["--stdio"],
        stdin=_FakePipeStdin(lines + "\n"),
        stdout=cli_out,
        stderr=cli_err,
        settings=app_instance.state.settings,
    )
    assert ok_code == 0, cli_err.getvalue()
    replies = [json.loads(row) for row in cli_out.getvalue().strip().splitlines()]
    assert replies[0]["result"]["serverInfo"]["name"] == "hostgrid-mcp"
    assert replies[1]["error"]["code"] == -32700
    assert replies[2]["error"]["code"] == -32600
    assert replies[3]["result"]["structuredContent"]["total"] >= 1
