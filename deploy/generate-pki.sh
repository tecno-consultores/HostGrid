#!/bin/sh
# HostGrid TLS 1.3 / mTLS PKI and Ed25519 Bundle Keypair Generator.
# Generates an isolated internal Root CA, mTLS leaf certificates for Control Plane,
# Web Nginx proxy, DMZ Relay, and Agents, plus Ed25519 signing keys for portable bundles.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
OUT_DIR="$SCRIPT_DIR/certs"
LEAF_DAYS=825
CA_DAYS=3650
SERVER_EXTRA_SAN=""
RELAY_EXTRA_SAN=""
CONTAINER_READABLE=0
CHOWN_UIDS=0
FORCE=0

usage() {
    cat <<'EOF'
Usage: generate-pki.sh [options]

Options:
  --out-dir <dir>        Output directory (default: deploy/certs)
  --days <n>             Leaf certificate validity in days (default: 825)
  --server-san <csv>     Extra SAN entries for server cert (e.g. DNS:cp.internal,IP:10.0.0.10)
  --relay-san <csv>      Extra SAN entries for relay cert (e.g. DNS:relay.dmz,IP:10.1.0.10)
  --container-readable   Set 0755/0644 on service subdirs/keys for rootless Docker bind mounts
                         while keeping root out-dir 0700 and ca/ + ed25519/ strict 0700/0600
  --chown-uids           Chown service dirs to container UIDs (requires root: server/relay=10001, web=101)
  --force                Overwrite existing CA/keys in output directory
  -h, --help             Show this help message
EOF
}

is_positive_int() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        0*)
            stripped=$(printf '%s' "$1" | sed 's/^0*//')
            [ -n "$stripped" ]
            return $?
            ;;
        *) return 0 ;;
    esac
}

validate_san_csv() {
    if [ -z "$1" ]; then
        return 0
    fi
    case "$1" in
        *[!A-Za-z0-9.,:_-]*)
            printf 'Error: invalid character in SAN list: %s\n' "$1" >&2
            exit 2
            ;;
    esac
}

require_opt_arg() {
    if [ "$1" -lt 2 ] || [ -z "${3:-}" ]; then
        printf 'Error: missing value for %s.\n' "$2" >&2
        exit 2
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --out-dir)
            require_opt_arg "$#" "$1" "${2:-}"
            OUT_DIR="$2"
            shift 2
            ;;
        --days)
            require_opt_arg "$#" "$1" "${2:-}"
            LEAF_DAYS="$2"
            shift 2
            ;;
        --server-san)
            require_opt_arg "$#" "$1" "${2:-}"
            SERVER_EXTRA_SAN="$2"
            shift 2
            ;;
        --relay-san)
            require_opt_arg "$#" "$1" "${2:-}"
            RELAY_EXTRA_SAN="$2"
            shift 2
            ;;
        --container-readable)
            CONTAINER_READABLE=1
            shift
            ;;
        --chown-uids)
            CHOWN_UIDS=1
            shift
            ;;
        --force)
            FORCE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Error: unknown argument %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -z "$OUT_DIR" ]; then
    printf 'Error: --out-dir cannot be empty.\n' >&2
    exit 2
fi

if ! is_positive_int "$LEAF_DAYS"; then
    printf 'Error: --days must be a positive integer.\n' >&2
    exit 2
fi

if [ "$CHOWN_UIDS" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
    printf 'Error: --chown-uids requires root privileges.\n' >&2
    exit 1
fi

validate_san_csv "$SERVER_EXTRA_SAN"
validate_san_csv "$RELAY_EXTRA_SAN"

if [ -e "$OUT_DIR/ca/ca.key" ] && [ "$FORCE" -ne 1 ]; then
    printf 'Error: %s/ca/ca.key already exists. Pass --force to overwrite.\n' "$OUT_DIR" >&2
    exit 1
fi

TMP_DIR=$(mktemp -d)
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"

for sub in ca ed25519 server web relay agent; do
    mkdir -p "$OUT_DIR/$sub"
    chmod 0700 "$OUT_DIR/$sub"
done

# 1. Internal Root CA (ECDSA P-256)
CA_KEY="$OUT_DIR/ca/ca.key"
CA_CRT="$OUT_DIR/ca/ca.crt"
CA_SRL="$TMP_DIR/ca.srl"

openssl ecparam -name prime256v1 -genkey -noout -out "$CA_KEY"
chmod 0600 "$CA_KEY"

cat > "$TMP_DIR/ca.ext" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = HostGrid Internal Root CA
O = HostGrid

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
EOF

openssl req -new -x509 -sha256 -days "$CA_DAYS" \
    -key "$CA_KEY" -out "$CA_CRT" -config "$TMP_DIR/ca.ext"
chmod 0644 "$CA_CRT"

issue_leaf() {
    role_dir="$1"
    name="$2"
    cn="$3"
    eku="$4"
    san="$5"

    key_path="$OUT_DIR/$role_dir/$name.key"
    crt_path="$OUT_DIR/$role_dir/$name.crt"
    csr_path="$TMP_DIR/$role_dir-$name.csr"
    ext_path="$TMP_DIR/$role_dir-$name.ext"

    openssl ecparam -name prime256v1 -genkey -noout -out "$key_path"
    chmod 0600 "$key_path"

    openssl req -new -sha256 -key "$key_path" -subj "/O=HostGrid/CN=$cn" -out "$csr_path"

    {
        printf 'basicConstraints = CA:FALSE\n'
        printf 'subjectKeyIdentifier = hash\n'
        printf 'authorityKeyIdentifier = keyid,issuer\n'
        printf 'keyUsage = critical, digitalSignature\n'
        printf 'extendedKeyUsage = %s\n' "$eku"
        if [ -n "$san" ]; then
            printf 'subjectAltName = %s\n' "$san"
        fi
    } > "$ext_path"

    openssl x509 -req -sha256 -days "$LEAF_DAYS" \
        -in "$csr_path" -CA "$CA_CRT" -CAkey "$CA_KEY" \
        -CAserial "$CA_SRL" -CAcreateserial \
        -extfile "$ext_path" -out "$crt_path" >/dev/null 2>&1
    chmod 0644 "$crt_path"
}

SERVER_SAN="DNS:server,DNS:localhost,IP:127.0.0.1"
if [ -n "$SERVER_EXTRA_SAN" ]; then
    SERVER_SAN="$SERVER_SAN,$SERVER_EXTRA_SAN"
fi

RELAY_SAN="DNS:relay,DNS:localhost,IP:127.0.0.1"
if [ -n "$RELAY_EXTRA_SAN" ]; then
    RELAY_SAN="$RELAY_SAN,$RELAY_EXTRA_SAN"
fi

# 2. Control Plane certificates
cp "$CA_CRT" "$OUT_DIR/server/ca.pem"
chmod 0644 "$OUT_DIR/server/ca.pem"
issue_leaf "server" "server" "server" "serverAuth" "$SERVER_SAN"
issue_leaf "server" "health-client" "hostgrid-server-health" "clientAuth" ""

# 3. Web Nginx mTLS client certificate
cp "$CA_CRT" "$OUT_DIR/web/ca.pem"
chmod 0644 "$OUT_DIR/web/ca.pem"
issue_leaf "web" "web-client" "hostgrid-web-proxy" "clientAuth" ""

# 4. DMZ Relay server + mTLS client + healthcheck certificates
cp "$CA_CRT" "$OUT_DIR/relay/ca.pem"
chmod 0644 "$OUT_DIR/relay/ca.pem"
issue_leaf "relay" "relay" "relay" "serverAuth" "$RELAY_SAN"
issue_leaf "relay" "relay-client" "hostgrid-relay-upstream" "clientAuth" ""
issue_leaf "relay" "health-client" "hostgrid-relay-health" "clientAuth" ""

# 5. Agent mTLS client certificate
cp "$CA_CRT" "$OUT_DIR/agent/ca.pem"
chmod 0644 "$OUT_DIR/agent/ca.pem"
issue_leaf "agent" "agent-client" "hostgrid-agent" "clientAuth" ""

# 6. Ed25519 keypair for portable tool bundle signing
ED_PRIV_PEM="$OUT_DIR/ed25519/bundle-signing.key"
ED_PUB_PEM="$OUT_DIR/ed25519/bundle-signing.pub"
ED_PRIV_B64="$OUT_DIR/ed25519/bundle-signing.priv.b64"
ED_PUB_B64="$OUT_DIR/ed25519/bundle-signing.pub.b64"

openssl genpkey -algorithm ED25519 -out "$ED_PRIV_PEM"
chmod 0600 "$ED_PRIV_PEM"
openssl pkey -in "$ED_PRIV_PEM" -pubout -out "$ED_PUB_PEM"
chmod 0644 "$ED_PUB_PEM"

# Raw 32-byte seed (last 32 bytes of 48-byte PKCS#8 DER) and 32-byte pubkey (last 32 bytes of 44-byte SPKI DER).
openssl pkey -in "$ED_PRIV_PEM" -outform DER | tail -c 32 | base64 | tr -d '\n' > "$ED_PRIV_B64"
chmod 0600 "$ED_PRIV_B64"
openssl pkey -in "$ED_PRIV_PEM" -pubout -outform DER | tail -c 32 | base64 | tr -d '\n' > "$ED_PUB_B64"
chmod 0644 "$ED_PUB_B64"

if [ "$CONTAINER_READABLE" -eq 1 ]; then
    for svc in server web relay agent; do
        chmod 0755 "$OUT_DIR/$svc"
        chmod 0644 "$OUT_DIR/$svc/"*.key
    done
fi

if [ "$CHOWN_UIDS" -eq 1 ]; then
    chown -R 10001:10001 "$OUT_DIR/server" "$OUT_DIR/relay"
    chown -R 101:101 "$OUT_DIR/web"
    for svc in server web relay; do
        chmod 0750 "$OUT_DIR/$svc"
        chmod 0600 "$OUT_DIR/$svc/"*.key
    done
fi

PUBKEY_B64=$(cat "$ED_PUB_B64")
printf 'Generated HostGrid PKI and Ed25519 keys in %s\n' "$OUT_DIR"
printf '  CA cert:    %s\n' "$CA_CRT"
printf '  Server dir: %s/server\n' "$OUT_DIR"
printf '  Web dir:    %s/web\n' "$OUT_DIR"
printf '  Relay dir:  %s/relay\n' "$OUT_DIR"
printf '  Agent dir:  %s/agent\n' "$OUT_DIR"
printf '  Ed25519 dir:%s/ed25519\n' "$OUT_DIR"
printf '  HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64=%s\n' "$PUBKEY_B64"
