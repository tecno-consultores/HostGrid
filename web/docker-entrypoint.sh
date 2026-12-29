#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu

render_only=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --render-only)
      render_only=1
      shift
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

upstream="${HOSTGRID_WEB_UPSTREAM_URL:-http://server:8000}"
upstream="${upstream%/}"
ca="${HOSTGRID_WEB_UPSTREAM_CA:-}"
client_cert="${HOSTGRID_WEB_UPSTREAM_CLIENT_CERT:-}"
client_key="${HOSTGRID_WEB_UPSTREAM_CLIENT_KEY:-}"
conf_out="${HOSTGRID_NGINX_CONF_OUT:-/tmp/nginx-default.conf}"
headers_out="${HOSTGRID_NGINX_HEADERS_OUT:-/tmp/nginx-security-headers.conf}"
default_ca_bundle="${HOSTGRID_WEB_DEFAULT_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"

validate_safe_value() {
  case "$1" in
    *[!A-Za-z0-9._:/-]*)
      echo "ERROR: Invalid character in $2." >&2
      exit 2
      ;;
  esac
}

validate_safe_value "$upstream" "HOSTGRID_WEB_UPSTREAM_URL"
validate_safe_value "$conf_out" "HOSTGRID_NGINX_CONF_OUT"
validate_safe_value "$headers_out" "HOSTGRID_NGINX_HEADERS_OUT"
validate_safe_value "$default_ca_bundle" "HOSTGRID_WEB_DEFAULT_CA_BUNDLE"

case "$upstream" in
  http://*|https://*) ;;
  *)
    echo "ERROR: HOSTGRID_WEB_UPSTREAM_URL must start with http:// or https://." >&2
    exit 2
    ;;
esac

if [ -n "$client_cert" ] && [ -z "$client_key" ]; then
  echo "ERROR: HOSTGRID_WEB_UPSTREAM_CLIENT_CERT requires HOSTGRID_WEB_UPSTREAM_CLIENT_KEY." >&2
  exit 2
fi
if [ -z "$client_cert" ] && [ -n "$client_key" ]; then
  echo "ERROR: HOSTGRID_WEB_UPSTREAM_CLIENT_KEY requires HOSTGRID_WEB_UPSTREAM_CLIENT_CERT." >&2
  exit 2
fi

if [ -n "$ca" ]; then
  validate_safe_value "$ca" "HOSTGRID_WEB_UPSTREAM_CA"
fi
if [ -n "$client_cert" ]; then
  validate_safe_value "$client_cert" "HOSTGRID_WEB_UPSTREAM_CLIENT_CERT"
  validate_safe_value "$client_key" "HOSTGRID_WEB_UPSTREAM_CLIENT_KEY"
fi

is_https=0
case "$upstream" in
  https://*) is_https=1 ;;
esac

if [ "$is_https" -eq 0 ] && { [ -n "$ca" ] || [ -n "$client_cert" ]; }; then
  echo "ERROR: HOSTGRID_WEB_UPSTREAM_CA/CLIENT_CERT require an https:// HOSTGRID_WEB_UPSTREAM_URL." >&2
  exit 2
fi

cat <<'EOF' > "$headers_out"
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'" always;
EOF

write_ssl_directives() {
  if [ "$is_https" -eq 1 ]; then
    trusted_ca="${ca:-$default_ca_bundle}"
    printf '        proxy_ssl_server_name on;\n'
    printf '        proxy_ssl_protocols TLSv1.3;\n'
    printf '        proxy_ssl_verify on;\n'
    printf '        proxy_ssl_verify_depth 2;\n'
    printf '        proxy_ssl_trusted_certificate %s;\n' "$trusted_ca"
    if [ -n "$client_cert" ]; then
      printf '        proxy_ssl_certificate %s;\n' "$client_cert"
      printf '        proxy_ssl_certificate_key %s;\n' "$client_key"
    fi
  fi
}

write_proxy_block() {
  target_url="$1"
  printf '        proxy_pass %s;\n' "$target_url"
  cat <<'EOF'
        proxy_http_version 1.1;
        proxy_connect_timeout 5s;
        proxy_send_timeout 180s;
        proxy_read_timeout 180s;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
EOF
  write_ssl_directives
}

{
  cat <<'EOF'
client_body_temp_path /tmp/client_temp;
proxy_temp_path /tmp/proxy_temp;
fastcgi_temp_path /tmp/fastcgi_temp;
uwsgi_temp_path /tmp/uwsgi_temp;
scgi_temp_path /tmp/scgi_temp;

limit_req_zone $binary_remote_addr zone=hostgrid_auth:10m rate=10r/m;

server {
    listen 8080;
    server_name _;
    server_tokens off;

    root /usr/share/nginx/html;
    index index.html;

    client_max_body_size 55m;

    location = /api/v1/auth/login {
        limit_req zone=hostgrid_auth burst=10 nodelay;
        limit_req_status 429;
EOF
  write_proxy_block "$upstream"
  cat <<'EOF'
    }

    location = /api/v1/auth/mfa/verify {
        limit_req zone=hostgrid_auth burst=10 nodelay;
        limit_req_status 429;
EOF
  write_proxy_block "$upstream"
  cat <<'EOF'
    }

    location = /api/v1/enrollments/register {
        limit_req zone=hostgrid_auth burst=10 nodelay;
        limit_req_status 429;
EOF
  write_proxy_block "$upstream"
  cat <<'EOF'
    }

    location /api/ {
EOF
  write_proxy_block "$upstream"
  cat <<'EOF'
    }

    location = /healthz {
EOF
  write_proxy_block "$upstream/healthz"
  cat <<'EOF'
    }

    location = /index.html {
EOF
  printf '        include %s;\n' "$headers_out"
  cat <<'EOF'
        add_header Cache-Control "no-cache" always;
    }

    location /assets/ {
EOF
  printf '        include %s;\n' "$headers_out"
  cat <<'EOF'
        add_header Cache-Control "public, max-age=31536000, immutable" always;
        try_files $uri =404;
    }

    location / {
EOF
  printf '        include %s;\n' "$headers_out"
  cat <<'EOF'
        try_files $uri $uri/ /index.html;
    }
}
EOF
} > "$conf_out"

if [ "$render_only" -eq 1 ]; then
  exit 0
fi

exec nginx -g "daemon off;"
