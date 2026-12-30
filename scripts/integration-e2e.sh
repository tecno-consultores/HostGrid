#!/bin/sh
# Full-stack Docker E2E integration test over TLS 1.3 + mTLS + DMZ Relay + PostgreSQL 17 + hostgrid-agent.

set -eu

export COMPOSE_PARALLEL_LIMIT=1

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
COMPOSE_FILE="$ROOT_DIR/deploy/docker-compose.integration.yml"
SYSLOG_COMPOSE_FILE="$ROOT_DIR/deploy/docker-compose.syslog.yml"
PROJECT_NAME="hostgrid-e2e-$$"
SYSLOG_CONTAINER="${PROJECT_NAME}-syslog"
SYSLOG_HOST_PORT=$((25140 + ($$ % 10000)))
ALPINE_IMAGE="${ALPINE_IMAGE:-alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e}"
PY_IMAGE="${PY_IMAGE:-python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016}"

# Keep ephemeral E2E workspace strictly under /tmp for Zero-Footprint on the source repo.
TMP_DIR=$(mktemp -d /tmp/hostgrid-e2e.XXXXXX)
mkdir -p "$TMP_DIR/syslog" "$TMP_DIR/rollback" "$TMP_DIR/e2e-pm" "$TMP_DIR/e2e-init"
chmod 0700 "$TMP_DIR"

cleanup() {
    docker rm -f "$SYSLOG_CONTAINER" >/dev/null 2>&1 || true
    docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

rand_hex() {
    od -An -tx1 -N"$1" /dev/urandom | tr -d ' \t\n'
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64) printf 'amd64\n' ;;
        aarch64|arm64) printf 'arm64\n' ;;
        *)
            printf 'Error: unsupported host architecture %s for E2E agent test.\n' "$(uname -m)" >&2
            exit 1
            ;;
    esac
}

ARCH=$(detect_arch)
AGENT_BIN="$ROOT_DIR/dist/agent/hostgrid-agent-linux-$ARCH"
if [ ! -x "$AGENT_BIN" ]; then
    make -C "$ROOT_DIR" build-agent
fi

PKI_DIR="$TMP_DIR/pki"
docker run --rm --restart=no --init --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -v "$ROOT_DIR:$ROOT_DIR" \
    -v "$TMP_DIR:$TMP_DIR" \
    -w "$ROOT_DIR" \
    "$PY_IMAGE" sh "$ROOT_DIR/deploy/generate-pki.sh" \
    --out-dir "$PKI_DIR" --container-readable --force >/dev/null

HOSTGRID_E2E_PG_PASSWORD=$(rand_hex 32)
HOSTGRID_E2E_APP_DB_PASSWORD=$(rand_hex 32)
HOSTGRID_E2E_JWT_SECRET=$(rand_hex 32)
HOSTGRID_E2E_AUDIT_HMAC_KEY=$(rand_hex 32)
HOSTGRID_E2E_ADMIN_PASSWORD=$(rand_hex 24)
HOSTGRID_E2E_VAULT_KEYRING_JSON=$(docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$(id -u):$(id -g)" "$PY_IMAGE" python3 -c 'import base64, json, secrets; print(json.dumps({"k1": base64.b64encode(secrets.token_bytes(32)).decode("ascii")}))')
HOSTGRID_E2E_ED25519_PUB_B64=$(cat "$PKI_DIR/ed25519/bundle-signing.pub.b64")
HOSTGRID_E2E_ED25519_PRIV_B64=$(cat "$PKI_DIR/ed25519/bundle-signing.priv.b64")
export HOSTGRID_E2E_PG_PASSWORD HOSTGRID_E2E_APP_DB_PASSWORD HOSTGRID_E2E_JWT_SECRET HOSTGRID_E2E_AUDIT_HMAC_KEY HOSTGRID_E2E_ADMIN_PASSWORD
export HOSTGRID_E2E_VAULT_KEYRING_JSON HOSTGRID_E2E_ED25519_PUB_B64 HOSTGRID_E2E_ED25519_PRIV_B64
export HOSTGRID_E2E_PKI_DIR="$PKI_DIR"

# Synthetic minimal Lynis portable script for isolated execution verification
LYNIS_SRC="$TMP_DIR/lynis-src"
LYNIS_OUT="$TMP_DIR/lynis-out"
mkdir -p "$LYNIS_SRC" "$LYNIS_OUT" "$TMP_DIR/state" "$TMP_DIR/agent-cfg"
cat > "$LYNIS_SRC/lynis" <<'EOF'
#!/bin/sh
set -eu
report=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --report-file)
            shift
            report="${1:-}"
            ;;
    esac
    shift
done
if [ -n "$report" ]; then
    cat > "$report" <<'REPORT'
lynis_version=3.1.4
hardening_index=78
warning[]=SSH-7408|Consider hardening SSH configuration|sshd_config|
REPORT
fi
EOF
chmod 0755 "$LYNIS_SRC/lynis"

docker run --rm --restart=no --init --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -v "$ROOT_DIR:$ROOT_DIR" \
    -v "$TMP_DIR:$TMP_DIR" \
    -w "$ROOT_DIR" \
    "$PY_IMAGE" sh "$ROOT_DIR/tools-packaging/build_lynis_bundle.sh" \
    --source-dir "$LYNIS_SRC" \
    --version 3.1.4 \
    --out-dir "$LYNIS_OUT" \
    --privkey "$PKI_DIR/ed25519/bundle-signing.key" >/dev/null

# Start real ephemeral RFC 5424 UDP syslog collector BEFORE docker compose up so the
# official deploy/docker-compose.syslog.yml overlay streams real container logs AND
# server forwards real RFC 5424 WORM SIEM audit events via HOSTGRID_SYSLOG_SIEM_URL.
docker run -d --rm \
    --name "$SYSLOG_CONTAINER" \
    --restart=no \
    --init \
    --cpus=0.5 \
    --memory=128m \
    --pids-limit=64 \
    --read-only \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --tmpfs /tmp:size=16M,noexec,nosuid,nodev \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -p "127.0.0.1:${SYSLOG_HOST_PORT}:5140/udp" \
    -v "$TMP_DIR/syslog:/syslog" \
    "$PY_IMAGE" python3 -u -c '
import pathlib, socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 5140))
pathlib.Path("/syslog/ready").write_text("ok\n", encoding="utf-8")
with pathlib.Path("/syslog/messages.log").open("ab", buffering=0) as out:
    while True:
        data, _ = sock.recvfrom(8192)
        out.write(data.rstrip(b"\r\n") + b"\n")
' >/dev/null

ready_wait=0
while [ ! -f "$TMP_DIR/syslog/ready" ]; do
    ready_wait=$((ready_wait + 1))
    if [ "$ready_wait" -gt 15 ]; then
        printf 'Error: ephemeral RFC 5424 syslog collector did not become ready.\n' >&2
        exit 1
    fi
    sleep 1
done

HOSTGRID_SYSLOG_ADDRESS="udp://127.0.0.1:${SYSLOG_HOST_PORT}"
HOSTGRID_E2E_SYSLOG_SIEM_URL="udp://${SYSLOG_CONTAINER}:5140"
export HOSTGRID_SYSLOG_ADDRESS HOSTGRID_E2E_SYSLOG_SIEM_URL

# Build services sequentially to prevent OOM/CPU spikes (QA-DOCKER-LOOP-01)
docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" build db-migrate
docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" build server
docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" build web
docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" build relay

# Create compose networks/containers first and attach $SYSLOG_CONTAINER to $E2E_NET BEFORE
# starting server so bootstrap WORM SIEM events resolve DNS and are never dropped.
E2E_NET="${PROJECT_NAME}_e2e_edge"
docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" -f "$SYSLOG_COMPOSE_FILE" up --no-start
docker network connect "$E2E_NET" "$SYSLOG_CONTAINER"

docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" -f "$SYSLOG_COMPOSE_FILE" up -d --wait --wait-timeout 60

# Verify non-root execution inside built containers (QA-DOCKER-LOCK-01)
for svc in server web relay; do
    uid=$(docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" exec -T "$svc" id -u | tr -d '[:space:]')
    if [ "$uid" = "0" ] || [ -z "$uid" ]; then
        printf 'Error: service %s is running as uid=%s (expected non-root).\n' "$svc" "$uid" >&2
        exit 1
    fi
done

# Verify REQ-002 runtime least-privilege PostgreSQL role (`hostgrid_app`)
DB_ROLE_CHECK_PY=$(printf 'import asyncio, os\nfrom sqlalchemy import text\nfrom app.db.base import create_engine_and_sessionmaker\nasync def main():\n    engine, _ = create_engine_and_sessionmaker(os.environ["DATABASE_URL"])\n    try:\n        async with engine.connect() as conn:\n            print((await conn.execute(text("SELECT current_user"))).scalar_one())\n    finally:\n        await engine.dispose()\nasyncio.run(main())\n')
DB_RUNTIME_USER=$(docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" exec -T server /opt/venv/bin/python3 -c "$DB_ROLE_CHECK_PY" | tr -d '[:space:]')
if [ "$DB_RUNTIME_USER" != "hostgrid_app" ]; then
    printf 'Error: server runtime DB current_user is %s (expected hostgrid_app per REQ-002).\n' "$DB_RUNTIME_USER" >&2
    exit 1
fi

SERVER_IMAGE=$(docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" images -q server | head -n 1)

# Phase A: Security probes, admin login via Web->mTLS->Server->PG17, signed bundle registration, enrollment token
docker run --rm \
    --name "${PROJECT_NAME}-probe-a" \
    --restart=no \
    --init \
    --cpus=1 \
    --memory=512m \
    --pids-limit=128 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$E2E_NET" \
    -e HOME=/tmp \
    -e "E2E_ADMIN_PASS=$HOSTGRID_E2E_ADMIN_PASSWORD" \
    -v "$PKI_DIR/agent:/certs:ro" \
    -v "$LYNIS_OUT:/lynis-out:ro" \
    -v "$TMP_DIR/state:/state" \
    "$SERVER_IMAGE" /opt/venv/bin/python3 -c '
import os, ssl, pathlib, httpx

# 1. Unauthenticated /api/v1/hosts via web proxy must return 401
r_unauth = httpx.get("http://web:8080/api/v1/hosts", timeout=10.0)
assert r_unauth.status_code == 401, f"expected 401, got {r_unauth.status_code}"

# 2. Relay without mTLS client certificate must fail TLS handshake
ctx_no_client = ssl.create_default_context(cafile="/certs/ca.pem")
ctx_no_client.minimum_version = ssl.TLSVersion.TLSv1_3
try:
    httpx.get("https://relay:8443/healthz", verify=ctx_no_client, timeout=5.0)
    raise AssertionError("relay accepted connection without client mTLS certificate")
except httpx.TransportError:
    pass

# 3. Relay allow-list must reject non-agent endpoint /api/v1/users with 403 even with valid mTLS
ctx_mtls = ssl.create_default_context(cafile="/certs/ca.pem")
ctx_mtls.minimum_version = ssl.TLSVersion.TLSv1_3
ctx_mtls.load_cert_chain(certfile="/certs/agent-client.crt", keyfile="/certs/agent-client.key")
r_allow = httpx.get("https://relay:8443/api/v1/users", verify=ctx_mtls, timeout=10.0)
assert r_allow.status_code == 403, f"expected 403 from relay allow-list, got {r_allow.status_code}"

# 4. Admin login via web -> mTLS -> server -> PostgreSQL 17
r_login = httpx.post(
    "http://web:8080/api/v1/auth/login",
    json={"username": "e2e_admin", "password": os.environ["E2E_ADMIN_PASS"]},
    timeout=10.0,
)
assert r_login.status_code == 200, r_login.text
jwt_tok = r_login.json()["access_token"]
hdr = {"Authorization": f"Bearer {jwt_tok}"}
pathlib.Path("/state/admin_jwt").write_text(jwt_tok, encoding="utf-8")

# 5. Register Ed25519-signed Lynis portable bundle
tar_bytes = pathlib.Path("/lynis-out/lynis-3.1.4-portable.tar.gz").read_bytes()
sig_b64 = pathlib.Path("/lynis-out/lynis-3.1.4-portable.manifest.sig").read_text(encoding="utf-8").strip()
r_bundle = httpx.post(
    "http://web:8080/api/v1/bundles/register",
    headers=hdr,
    data={"tool_name": "lynis", "version": "3.1.4", "arch": "noarch", "signature_b64": sig_b64},
    files={"file": ("lynis-3.1.4-portable.tar.gz", tar_bytes, "application/gzip")},
    timeout=15.0,
)
assert r_bundle.status_code == 201, r_bundle.text

# 6. Issue single-use enrollment token
r_tok = httpx.post(
    "http://web:8080/api/v1/enrollments/tokens",
    headers=hdr,
    json={"label": "e2e-dmz-agent", "environment": "dmz", "ttl_minutes": 30},
    timeout=10.0,
)
assert r_tok.status_code == 201, r_tok.text
pathlib.Path("/state/enroll_token").write_text(r_tok.json()["enrollment_token"], encoding="utf-8")
print("Phase A passed: 401/mTLS/403/login/bundle/token OK")
'

ENROLL_TOKEN=$(cat "$TMP_DIR/state/enroll_token")

# Phase B: Real hostgrid-agent static binary -> Relay DMZ mTLS -> Control Plane mTLS -> PostgreSQL 17
docker run --rm \
    --name "${PROJECT_NAME}-agent" \
    --hostname hostgrid-e2e-agent \
    --restart=no \
    --init \
    --cpus=1 \
    --memory=512m \
    --pids-limit=128 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$E2E_NET" \
    -e HOME=/tmp \
    -e "ENROLL_TOKEN=$ENROLL_TOKEN" \
    -v "$AGENT_BIN:/usr/local/bin/hostgrid-agent:ro" \
    -v "$PKI_DIR/agent:/etc/hostgrid/certs:ro" \
    -v "$TMP_DIR/agent-cfg:/etc/hostgrid" \
    --tmpfs "/opt/hostgrid/tools:rw,exec,nosuid,nodev,size=64m,uid=$(id -u),gid=$(id -g),mode=0700" \
    "$ALPINE_IMAGE" sh -c '\
        set -eu; \
        /usr/local/bin/hostgrid-agent enroll \
            --server https://relay:8443 \
            --mode relay \
            --env dmz \
            --token "$ENROLL_TOKEN" \
            --ca-cert /etc/hostgrid/certs/ca.pem \
            --client-cert /etc/hostgrid/certs/agent-client.crt \
            --client-key /etc/hostgrid/certs/agent-client.key \
            --config /etc/hostgrid/agent.json; \
        /usr/local/bin/hostgrid-agent scan --config /etc/hostgrid/agent.json; \
        sed -n "s/.*\"agent_credential\":[[:space:]]*\"\([^\"]*\)\".*/\1/p" /etc/hostgrid/agent.json > /etc/hostgrid/old_cred.txt; \
        /usr/local/bin/hostgrid-agent rotate-credential --config /etc/hostgrid/agent.json; \
        /usr/local/bin/hostgrid-agent scan --config /etc/hostgrid/agent.json'

# Phase C: Verify Relay cache MISS->HIT, fleet posture, 2 snapshots, and WORM chain integrity
docker run --rm \
    --name "${PROJECT_NAME}-probe-c" \
    --restart=no \
    --init \
    --cpus=1 \
    --memory=512m \
    --pids-limit=128 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$E2E_NET" \
    -e HOME=/tmp \
    -v "$PKI_DIR/agent:/certs:ro" \
    -v "$TMP_DIR/state:/state:ro" \
    -v "$TMP_DIR/agent-cfg:/agent-cfg:ro" \
    "$SERVER_IMAGE" /opt/venv/bin/python3 -c '
import json, pathlib, ssl, httpx

jwt_tok = pathlib.Path("/state/admin_jwt").read_text(encoding="utf-8").strip()
agent_cfg = json.loads(pathlib.Path("/agent-cfg/agent.json").read_text(encoding="utf-8"))
host_id = agent_cfg["host_id"]
agent_cred = agent_cfg["agent_credential"]
old_cred = pathlib.Path("/agent-cfg/old_cred.txt").read_text(encoding="utf-8").strip()
assert old_cred and old_cred != agent_cred, "agent credential did not rotate"

ctx_mtls = ssl.create_default_context(cafile="/certs/ca.pem")
ctx_mtls.minimum_version = ssl.TLSVersion.TLSv1_3
ctx_mtls.load_cert_chain(certfile="/certs/agent-client.crt", keyfile="/certs/agent-client.key")

r_stale = httpx.get("https://relay:8443/api/v1/bundles/lynis/3.1.4/manifest", headers={"Authorization": f"Bearer {old_cred}"}, verify=ctx_mtls, timeout=10.0)
assert r_stale.status_code == 401, f"expected 401 for rotated-out credential, got {r_stale.status_code}"

agent_hdr = {"Authorization": f"Bearer {agent_cred}"}
r_miss = httpx.get("https://relay:8443/api/v1/bundles/lynis/3.1.4/manifest", headers=agent_hdr, verify=ctx_mtls, timeout=10.0)
assert r_miss.status_code == 200, r_miss.text
assert r_miss.headers.get("X-HostGrid-Relay-Cache") == "MISS", r_miss.headers

r_hit = httpx.get("https://relay:8443/api/v1/bundles/lynis/3.1.4/manifest", headers=agent_hdr, verify=ctx_mtls, timeout=10.0)
assert r_hit.status_code == 200, r_hit.text
assert r_hit.headers.get("X-HostGrid-Relay-Cache") == "HIT", r_hit.headers

admin_hdr = {"Authorization": f"Bearer {jwt_tok}"}
r_hosts = httpx.get("http://web:8080/api/v1/hosts", headers=admin_hdr, timeout=10.0)
assert r_hosts.status_code == 200, r_hosts.text
hosts_data = r_hosts.json()
assert hosts_data["total"] >= 1
host_item = next(h for h in hosts_data["items"] if h["id"] == host_id)
assert host_item["connectivity_mode"] == "relay"
assert host_item["last_hardening_index"] == 78
assert host_item["last_lynis_version"] == "3.1.4"

r_snaps = httpx.get(f"http://web:8080/api/v1/hosts/{host_id}/snapshots", headers=admin_hdr, timeout=10.0)
assert r_snaps.status_code == 200, r_snaps.text
assert r_snaps.json()["total"] == 2

r_eol = httpx.get("http://web:8080/api/v1/eol?os_family=debian", headers=admin_hdr, timeout=10.0)
assert r_eol.status_code == 200, r_eol.text
assert r_eol.json()["total"] >= 1

r_mcp = httpx.post(
    "http://web:8080/api/v1/mcp",
    headers=admin_hdr,
    json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_hosts", "arguments": {"limit": 10}}},
    timeout=10.0,
)
assert r_mcp.status_code == 200, r_mcp.text
assert r_mcp.json()["result"]["structuredContent"]["total"] >= 1

r_worm = httpx.get("http://web:8080/api/v1/audit/verify", headers=admin_hdr, timeout=10.0)
assert r_worm.status_code == 200, r_worm.text
worm = r_worm.json()
assert worm["valid"] is True
assert worm["checked_records"] >= 5
checked = worm["checked_records"]
print(f"Phase C passed: Relay MISS->HIT, host={host_id}, snapshots=2, WORM records={checked}")
'

# Phase D1: Create governed PatchPlan (DRY_RUN_READY) + separate approver user (Maker-Checker)
E2E_APPROVER_PASS=$(rand_hex 20)
export E2E_APPROVER_PASS
docker run --rm \
    --name "${PROJECT_NAME}-probe-d1" \
    --restart=no \
    --init \
    --cpus=1 \
    --memory=512m \
    --pids-limit=128 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$E2E_NET" \
    -e HOME=/tmp \
    -e "E2E_APPROVER_PASS=$E2E_APPROVER_PASS" \
    -v "$TMP_DIR/state:/state" \
    -v "$TMP_DIR/agent-cfg:/agent-cfg:ro" \
    "$SERVER_IMAGE" /opt/venv/bin/python3 -c '
import json, os, pathlib, httpx

jwt_tok = pathlib.Path("/state/admin_jwt").read_text(encoding="utf-8").strip()
host_id = json.loads(pathlib.Path("/agent-cfg/agent.json").read_text(encoding="utf-8"))["host_id"]
admin_hdr = {"Authorization": f"Bearer {jwt_tok}"}

r_user = httpx.post(
    "http://web:8080/api/v1/users",
    headers=admin_hdr,
    json={
        "username": "e2e_approver",
        "email": "e2e-approver@hostgrid.local",
        "password": os.environ["E2E_APPROVER_PASS"],
        "role": "approver",
    },
    timeout=10.0,
)
assert r_user.status_code == 201, r_user.text

r_plan = httpx.post(
    "http://web:8080/api/v1/patching/plans",
    headers=admin_hdr,
    json={
        "title": "E2E Governed BusyBox Patch Plan",
        "target_host_ids": [host_id],
        "packages": ["busybox"],
        "canary_percent": 100,
        "max_wave_percent": 100,
        "safe_mode_enabled": True,
        "max_failed_hosts": 0,
        "rollback_on_unreachable": True,
    },
    timeout=10.0,
)
assert r_plan.status_code == 201, r_plan.text
plan = r_plan.json()
assert plan["status"] == "DRY_RUN_READY", plan
plan_id = plan["id"]
pathlib.Path("/state/patch_plan_id").write_text(plan_id, encoding="utf-8")
print(f"Phase D1 passed: PatchPlan {plan_id} created in DRY_RUN_READY")
'

# Non-root offline-safe apk wrapper delegating policy/info checks to real /sbin/apk
cat > "$TMP_DIR/e2e-pm/apk" <<'EOF'
#!/bin/sh
set -eu
if [ "${1:-}" = "policy" ]; then
    exec /sbin/apk "$@"
fi
if [ "${1:-}" = "upgrade" ] && [ "${2:-}" = "--simulate" ]; then
    pkg="${4:-busybox}"
    /sbin/apk info -e "$pkg" >/dev/null 2>&1
    ver=$(/sbin/apk info -v "$pkg" 2>/dev/null | awk '{print $1; exit}')
    ver="${ver:-1.0}"
    printf 'Upgrading %s (%s -> %s)\n' "$pkg" "$ver" "$ver"
    exit 0
fi
if [ "${1:-}" = "upgrade" ]; then
    pkg="${3:-busybox}"
    /sbin/apk info -e "$pkg" >/dev/null 2>&1
    printf '%s\n' "$*" >> /etc/hostgrid/apk-apply.log
    exit 0
fi
exec /sbin/apk "$@"
EOF
chmod 0755 "$TMP_DIR/e2e-pm/apk"

# Simulate live SysVinit critical daemon (sshd) so Safe Mode health verification exercises real /etc/init.d/sshd status
cat > "$TMP_DIR/e2e-init/sshd" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "status" ]; then
    printf 'sshd is running\n'
    exit 0
fi
exit 0
EOF
chmod 0755 "$TMP_DIR/e2e-init/sshd"

# Phase D2: Real hostgrid-agent patch pulls dry_run job via Relay mTLS and reports it
docker run --rm \
    --name "${PROJECT_NAME}-agent-dryrun" \
    --hostname hostgrid-e2e-agent \
    --restart=no \
    --init \
    --cpus=1 \
    --memory=512m \
    --pids-limit=128 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$E2E_NET" \
    -e HOME=/tmp \
    -e "PATH=/tmp/e2e-pm:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    -v "$AGENT_BIN:/usr/local/bin/hostgrid-agent:ro" \
    -v "$PKI_DIR/agent:/etc/hostgrid/certs:ro" \
    -v "$TMP_DIR/agent-cfg:/etc/hostgrid" \
    -v "$TMP_DIR/e2e-pm:/tmp/e2e-pm:ro" \
    "$ALPINE_IMAGE" /usr/local/bin/hostgrid-agent patch --config /etc/hostgrid/agent.json

# Phase D3: Verify PENDING_APPROVAL, Maker self-approval blocked (403), Approver approves, Admin starts canary
docker run --rm \
    --name "${PROJECT_NAME}-probe-d3" \
    --restart=no \
    --init \
    --cpus=1 \
    --memory=512m \
    --pids-limit=128 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$E2E_NET" \
    -e HOME=/tmp \
    -e "E2E_APPROVER_PASS=$E2E_APPROVER_PASS" \
    -v "$TMP_DIR/state:/state:ro" \
    "$SERVER_IMAGE" /opt/venv/bin/python3 -c '
import os, pathlib, httpx

admin_jwt = pathlib.Path("/state/admin_jwt").read_text(encoding="utf-8").strip()
plan_id = pathlib.Path("/state/patch_plan_id").read_text(encoding="utf-8").strip()
admin_hdr = {"Authorization": f"Bearer {admin_jwt}"}

r_get = httpx.get(f"http://web:8080/api/v1/patching/plans/{plan_id}", headers=admin_hdr, timeout=10.0)
assert r_get.status_code == 200, r_get.text
assert r_get.json()["status"] == "PENDING_APPROVAL", r_get.json()

# Maker cannot self-approve
r_self = httpx.post(
    f"http://web:8080/api/v1/patching/plans/{plan_id}/decision",
    headers=admin_hdr,
    json={"decision": "approved", "rationale": "Self-approval must fail"},
    timeout=10.0,
)
assert r_self.status_code == 403, f"expected 403 Maker-Checker violation, got {r_self.status_code}"

# Independent approver approves
r_app_login = httpx.post(
    "http://web:8080/api/v1/auth/login",
    json={"username": "e2e_approver", "password": os.environ["E2E_APPROVER_PASS"]},
    timeout=10.0,
)
assert r_app_login.status_code == 200, r_app_login.text
app_token = r_app_login.json()["access_token"]
app_hdr = {"Authorization": f"Bearer {app_token}"}

r_approve = httpx.post(
    f"http://web:8080/api/v1/patching/plans/{plan_id}/decision",
    headers=app_hdr,
    json={"decision": "approved", "rationale": "Approved after real agent dry-run"},
    timeout=10.0,
)
assert r_approve.status_code == 200, r_approve.text
assert r_approve.json()["status"] == "APPROVED", r_approve.json()

r_exec = httpx.post(
    f"http://web:8080/api/v1/patching/plans/{plan_id}/execute",
    headers=admin_hdr,
    timeout=10.0,
)
assert r_exec.status_code == 200, r_exec.text
assert r_exec.json()["status"] == "CANARY_WAVE", r_exec.json()
print("Phase D3 passed: Maker-Checker 403 enforced, Approver APPROVED -> CANARY_WAVE")
'

# Phase D4: Verify read-only default blocks apply, then --allow-mutation completes canary + writes rollback cache
docker run --rm \
    --name "${PROJECT_NAME}-agent-apply" \
    --hostname hostgrid-e2e-agent \
    --restart=no \
    --init \
    --cpus=1 \
    --memory=512m \
    --pids-limit=128 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$E2E_NET" \
    -e HOME=/tmp \
    -e "PATH=/tmp/e2e-pm:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    -v "$AGENT_BIN:/usr/local/bin/hostgrid-agent:ro" \
    -v "$PKI_DIR/agent:/etc/hostgrid/certs:ro" \
    -v "$TMP_DIR/agent-cfg:/etc/hostgrid" \
    -v "$TMP_DIR/rollback:/var/lib/hostgrid/rollback" \
    -v "$TMP_DIR/e2e-pm:/tmp/e2e-pm:ro" \
    -v "$TMP_DIR/e2e-init:/etc/init.d:ro" \
    "$ALPINE_IMAGE" sh -c '\
        set -eu; \
        /usr/local/bin/hostgrid-agent patch --config /etc/hostgrid/agent.json; \
        if [ -f /etc/hostgrid/apk-apply.log ]; then \
            echo "ERROR: read-only agent executed package mutation without --allow-mutation" >&2; \
            exit 1; \
        fi; \
        /usr/local/bin/hostgrid-agent patch --config /etc/hostgrid/agent.json --allow-mutation'

# Phase D5: Verify COMPLETED status, rollback manifest, apk args, WORM chain, and REAL RFC 5424 Syslog delivery
docker run --rm \
    --name "${PROJECT_NAME}-probe-d5" \
    --restart=no \
    --init \
    --cpus=1 \
    --memory=512m \
    --pids-limit=128 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$E2E_NET" \
    -e HOME=/tmp \
    -v "$TMP_DIR/state:/state:ro" \
    -v "$TMP_DIR/agent-cfg:/agent-cfg:ro" \
    -v "$TMP_DIR/rollback:/rollback:ro" \
    -v "$TMP_DIR/syslog:/syslog:ro" \
    "$SERVER_IMAGE" /opt/venv/bin/python3 -c '
import json, pathlib, time, httpx

admin_jwt = pathlib.Path("/state/admin_jwt").read_text(encoding="utf-8").strip()
plan_id = pathlib.Path("/state/patch_plan_id").read_text(encoding="utf-8").strip()
admin_hdr = {"Authorization": f"Bearer {admin_jwt}"}

r_plan = httpx.get(f"http://web:8080/api/v1/patching/plans/{plan_id}", headers=admin_hdr, timeout=10.0)
assert r_plan.status_code == 200, r_plan.text
plan = r_plan.json()
assert plan["status"] == "COMPLETED", f"expected COMPLETED after agent apply, got {plan}"
outcomes = plan.get("dry_run_report", {}).get("outcomes", [])
assert outcomes and outcomes[0]["planned_changes_count"] >= 1, plan

apply_log = pathlib.Path("/agent-cfg/apk-apply.log").read_text(encoding="utf-8")
assert "upgrade -- busybox" in apply_log, f"unexpected apk apply log: {apply_log!r}"

rb_manifest = json.loads(pathlib.Path(f"/rollback/{plan_id}/manifest.json").read_text(encoding="utf-8"))
assert rb_manifest["package_manager"] == "apk", rb_manifest
assert "busybox" in rb_manifest["package_versions"], rb_manifest

r_worm = httpx.get("http://web:8080/api/v1/audit/verify", headers=admin_hdr, timeout=10.0)
assert r_worm.status_code == 200, r_worm.text
worm = r_worm.json()
assert worm["valid"] is True, worm
assert worm["checked_records"] >= 10, worm

# Wait briefly for any queued UDP syslog datagrams to flush to disk
time.sleep(0.5)
syslog_text = pathlib.Path("/syslog/messages.log").read_text(encoding="utf-8", errors="replace")
assert "hostgrid/" in syslog_text, (
    f"Expected RFC 5424 Docker compose syslog overlay logs (tag hostgrid/...), got:\n{syslog_text[:500]}"
)
assert "hostgrid-server" in syslog_text, (
    f"Expected RFC 5424 server SIEM sink events (hostgrid-server), got:\n{syslog_text[:500]}"
)
assert "patch_plan." in syslog_text, (
    f"Expected patch_plan.* WORM audit event in RFC 5424 SIEM syslog, got:\n{syslog_text[:500]}"
)
line_count = len([ln for ln in syslog_text.splitlines() if ln.strip()])
worm_count = worm["checked_records"]
print(
    f"Phase D5 passed: plan={plan_id} COMPLETED, rollback cache verified, "
    f"WORM={worm_count} valid, RFC 5424 syslog lines={line_count}"
)
'

printf '[PASS] HostGrid E2E full-stack TLS 1.3 + mTLS + Relay + PostgreSQL 17 + Patching + RFC 5424 Syslog verified.\n'
