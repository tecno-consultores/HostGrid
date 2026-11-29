#!/bin/sh
# Full-stack Docker E2E integration test over TLS 1.3 + mTLS + DMZ Relay + PostgreSQL 17 + hostgrid-agent.

set -eu

export COMPOSE_PARALLEL_LIMIT=1

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
COMPOSE_FILE="$ROOT_DIR/deploy/docker-compose.integration.yml"
PROJECT_NAME="hostgrid-e2e-$$"
ALPINE_IMAGE="${ALPINE_IMAGE:-alpine:3.21}"
PY_IMAGE="${PY_IMAGE:-python:3.12-slim}"

# Keep ephemeral E2E workspace under ROOT_DIR so paths match identically inside containerized make.
TMP_DIR="$ROOT_DIR/.tmp-e2e-$$"
mkdir -p "$TMP_DIR"
chmod 0700 "$TMP_DIR"

cleanup() {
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
    if command -v make >/dev/null 2>&1; then
        make -C "$ROOT_DIR" build-agent
    else
        "$ROOT_DIR/scripts/make-in-docker.sh" build-agent
    fi
fi

PKI_DIR="$TMP_DIR/pki"
docker run --rm --restart=no --init --network none --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -v "$ROOT_DIR:$ROOT_DIR" \
    -w "$ROOT_DIR" \
    "$PY_IMAGE" sh "$ROOT_DIR/deploy/generate-pki.sh" \
    --out-dir "$PKI_DIR" --container-readable --force >/dev/null

HOSTGRID_E2E_PG_PASSWORD=$(rand_hex 32)
HOSTGRID_E2E_JWT_SECRET=$(rand_hex 32)
HOSTGRID_E2E_ADMIN_PASSWORD=$(rand_hex 24)
HOSTGRID_E2E_VAULT_KEYRING_JSON=$(docker run --rm --restart=no --network none --security-opt=no-new-privileges:true -u "$(id -u):$(id -g)" "$PY_IMAGE" python3 -c 'import base64, json, secrets; print(json.dumps({"k1": base64.b64encode(secrets.token_bytes(32)).decode("ascii")}))')
HOSTGRID_E2E_ED25519_PUB_B64=$(cat "$PKI_DIR/ed25519/bundle-signing.pub.b64")
HOSTGRID_E2E_ED25519_PRIV_B64=$(cat "$PKI_DIR/ed25519/bundle-signing.priv.b64")
export HOSTGRID_E2E_PG_PASSWORD HOSTGRID_E2E_JWT_SECRET HOSTGRID_E2E_ADMIN_PASSWORD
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

docker run --rm --restart=no --init --network none --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -v "$ROOT_DIR:$ROOT_DIR" \
    -w "$ROOT_DIR" \
    "$PY_IMAGE" sh "$ROOT_DIR/tools-packaging/build_lynis_bundle.sh" \
    --source-dir "$LYNIS_SRC" \
    --version 3.1.4 \
    --out-dir "$LYNIS_OUT" \
    --privkey "$PKI_DIR/ed25519/bundle-signing.key" >/dev/null

# Build services sequentially to prevent OOM/CPU spikes (QA-DOCKER-LOOP-01)
docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" build server
docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" build web
docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" build relay

docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" up -d --wait --wait-timeout 60

# Verify non-root execution inside built containers (QA-DOCKER-LOCK-01)
for svc in server web relay; do
    uid=$(docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" exec -T "$svc" id -u | tr -d '[:space:]')
    if [ "$uid" = "0" ] || [ -z "$uid" ]; then
        printf 'Error: service %s is running as uid=%s (expected non-root).\n' "$svc" "$uid" >&2
        exit 1
    fi
done

E2E_NET="${PROJECT_NAME}_e2e_edge"
SERVER_IMAGE=$(docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" images -q server | head -n 1)

# Phase A: Security probes, admin login via Web->mTLS->Server->PG17, signed bundle registration, enrollment token
docker run --rm \
    --name "${PROJECT_NAME}-probe-a" \
    --restart=no \
    --init \
    --cpus=1 \
    --memory=512m \
    --pids-limit=128 \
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

printf '[PASS] HostGrid E2E full-stack TLS 1.3 + mTLS + Relay + PostgreSQL 17 verified.\n'
