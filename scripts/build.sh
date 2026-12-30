#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Compilación Multi-Arquitectura (amd64, arm64), escaneo Trivy image y publicación en Docker Hub para HostGrid.

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]]; then
  echo -e "\e[00;31mERROR: NO debe ejecutarse como root.\e[00m" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${HOSTGRID_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
cd "${REPO_ROOT}" || exit 1

DOCKER_NAMESPACE="${DOCKER_NAMESPACE:-sinfallas}"
PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"
VERSION="$(awk -F'"' '/^version =/{print $2; exit}' "${REPO_ROOT}/server/pyproject.toml")"
VERSION="${VERSION:-0.3.2}"
BINFMT_IMAGE="${BINFMT_IMAGE:-tonistiigi/binfmt:qemu-v9.2.2@sha256:1b804311fe87047a4c96d38b4b3ef6f62fca8cd125265917a9e3dc3c996c39e6}"
TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb}"
BUILDER_NAME="hostgrid-builder"
SKIP_VALIDATION=false
CHECK_VERSION_ONLY=false
DO_PUSH=false
TMP_SCAN_DIR=""

for arg in "$@"; do
  case "$arg" in
    --skip-validation)
      SKIP_VALIDATION=true
      ;;
    --check-version-only)
      CHECK_VERSION_ONLY=true
      ;;
    --push)
      DO_PUSH=true
      ;;
    --dry-run)
      DO_PUSH=false
      ;;
    -h | --help)
      echo "Uso: ./scripts/build.sh [VERSION] [--push] [--dry-run] [--skip-validation] [--check-version-only]"
      echo "  Por defecto compila layouts OCI, ejecuta smoke tests y escanea con Trivy sin publicar."
      echo "  Añade --push para publicar explícitamente en Docker Hub tras superar Trivy."
      echo "Variables: DOCKER_NAMESPACE=${DOCKER_NAMESPACE} PLATFORMS=${PLATFORMS}"
      echo "Ejemplo: ./scripts/build.sh ${VERSION} --push"
      exit 0
      ;;
    -*)
      echo "❌ ERROR: Opción no reconocida en build.sh: ${arg}" >&2
      exit 2
      ;;
    *)
      VERSION="$arg"
      ;;
  esac
done

validate_version_coherence() {
  local expected="$1"
  local py_ver web_ver make_ver env_ver
  py_ver="$(awk -F'"' '/^version =/{print $2; exit}' "${REPO_ROOT}/server/pyproject.toml")"
  web_ver="$(awk -F'"' '/"version"[[:space:]]*:/{print $4; exit}' "${REPO_ROOT}/web/package.json")"
  make_ver="$(awk -F'\\?=' '/^VERSION[[:space:]]*\?=/{gsub(/[[:space:]]/, "", $2); print $2; exit}' "${REPO_ROOT}/Makefile")"
  env_ver="$(awk -F'=' '/^[[:space:]]*HOSTGRID_IMAGE_TAG=/{print $2; exit}' "${REPO_ROOT}/deploy/.env.example" | tr -d "\"'[:space:]")"

  local mismatch=0
  local pair label val idx
  for pair in \
    "server/pyproject.toml:${py_ver}" \
    "web/package.json:${web_ver}" \
    "Makefile:${make_ver}" \
    "deploy/.env.example:${env_ver}"; do
    label="${pair%%:*}"
    val="${pair#*:}"
    if [ "${val}" != "${expected}" ]; then
      echo "❌ [Versión] Incoherencia en ${label}: encontrado ${val}, esperado ${expected}." >&2
      mismatch=1
    fi
  done

  local img_kind
  local -a compose_vers=()
  for img_kind in server web relay; do
    mapfile -t compose_vers < <(sed -nE "s|.*${DOCKER_NAMESPACE}/hostgrid-${img_kind}:\\\$\\{HOSTGRID_IMAGE_TAG:-([^}]+)\\}.*|\\1|p" "${REPO_ROOT}/deploy/docker-compose.yml")
    if [ "${#compose_vers[@]}" -eq 0 ]; then
      echo "❌ [Versión] No se encontró ${DOCKER_NAMESPACE}/hostgrid-${img_kind} en deploy/docker-compose.yml." >&2
      mismatch=1
    else
      idx=0
      for val in "${compose_vers[@]}"; do
        idx=$((idx + 1))
        if [ "${val}" != "${expected}" ]; then
          echo "❌ [Versión] Incoherencia en deploy/docker-compose.yml(${img_kind}#${idx}): encontrado ${val}, esperado ${expected}." >&2
          mismatch=1
        fi
      done
    fi
  done

  local df
  local -a df_vers=()
  for df in server/Dockerfile web/Dockerfile relay/Dockerfile; do
    mapfile -t df_vers < <(sed -nE 's/^[[:space:]]*ARG[[:space:]]+VERSION="?([^"[:space:]]+)"?.*$/\1/p' "${REPO_ROOT}/${df}")
    if [ "${#df_vers[@]}" -eq 0 ]; then
      echo "❌ [Versión] No se encontró ARG VERSION en ${df}." >&2
      mismatch=1
    else
      idx=0
      for val in "${df_vers[@]}"; do
        idx=$((idx + 1))
        if [ "${val}" != "${expected}" ]; then
          echo "❌ [Versión] Incoherencia en ${df}(#${idx}): encontrado ${val}, esperado ${expected}." >&2
          mismatch=1
        fi
      done
    fi
  done

  if [ "${mismatch}" -ne 0 ]; then
    exit 1
  fi
  echo "✔ Coherencia de versión ${expected} verificada en pyproject.toml, package.json, Makefile, deploy/.env.example, deploy/docker-compose.yml y Dockerfiles."
}

validate_version_coherence "${VERSION}"
if [ "${CHECK_VERSION_ONLY}" = true ]; then
  exit 0
fi

# shellcheck disable=SC2317,SC2329
cleanup() {
  docker buildx prune -af --builder="${BUILDER_NAME}" >/dev/null 2>&1 || true
  docker buildx rm "${BUILDER_NAME}" >/dev/null 2>&1 || true
  docker image rm \
    "${DOCKER_NAMESPACE}/hostgrid-server:${VERSION}-scan" \
    "${DOCKER_NAMESPACE}/hostgrid-web:${VERSION}-scan" \
    "${DOCKER_NAMESPACE}/hostgrid-relay:${VERSION}-scan" >/dev/null 2>&1 || true
  if [ -n "${TMP_SCAN_DIR}" ] && [ -d "${TMP_SCAN_DIR}" ]; then
    rm -rf "${TMP_SCAN_DIR}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

CURRENT_DATE="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
SERVER_IMG="${DOCKER_NAMESPACE}/hostgrid-server"
WEB_IMG="${DOCKER_NAMESPACE}/hostgrid-web"
RELAY_IMG="${DOCKER_NAMESPACE}/hostgrid-relay"

echo "=============================================================================="
echo "  📦 Publicación Multi-Arquitectura HostGrid ${VERSION} (${PLATFORMS})"
echo "  🐳 Destino: ${SERVER_IMG}, ${WEB_IMG}, ${RELAY_IMG}"
echo "=============================================================================="

if [ "${SKIP_VALIDATION}" = false ]; then
  echo -e "\n[Paso 0] Validación previa (secretos, sintaxis Compose y shell)..."
  "${SCRIPT_DIR}/verificar-secretos.sh"
  make -C "${REPO_ROOT}" validate-compose lint-shell
  echo "✔ Validación previa superada."
else
  echo -e "\n[AVISO] Se ha omitido la validación previa (--skip-validation)."
fi

echo -e "\n[Paso 1/5] Preparando emuladores multi-arquitectura (binfmt + buildx)..."
docker run --privileged --rm "${BINFMT_IMAGE}" --install all >/dev/null
docker buildx rm "${BUILDER_NAME}" 2>/dev/null || true
docker buildx create --name "${BUILDER_NAME}" --driver docker-container --bootstrap --use >/dev/null

echo -e "\n[Paso 2/5] Construyendo layouts OCI multi-arquitectura (${PLATFORMS})..."
TMP_SCAN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hostgrid_build_trivy.XXXXXX")"
IFS=',' read -r -a TARGET_PLATFORMS <<< "${PLATFORMS}"

for plat in "${TARGET_PLATFORMS[@]}"; do
  plat_slug="${plat//\//-}"
  docker buildx build \
    --platform "${plat}" \
    --build-arg BUILD_DATE="${CURRENT_DATE}" \
    --build-arg VERSION="${VERSION}" \
    --output "type=oci,tar=false,dest=${TMP_SCAN_DIR}/server-${plat_slug}" \
    --builder="${BUILDER_NAME}" \
    -f server/Dockerfile server

  docker buildx build \
    --platform "${plat}" \
    --build-arg BUILD_DATE="${CURRENT_DATE}" \
    --build-arg VERSION="${VERSION}" \
    --output "type=oci,tar=false,dest=${TMP_SCAN_DIR}/web-${plat_slug}" \
    --builder="${BUILDER_NAME}" \
    -f web/Dockerfile web

  docker buildx build \
    --platform "${plat}" \
    --build-arg BUILD_DATE="${CURRENT_DATE}" \
    --build-arg VERSION="${VERSION}" \
    --output "type=oci,tar=false,dest=${TMP_SCAN_DIR}/relay-${plat_slug}" \
    --builder="${BUILDER_NAME}" \
    -f relay/Dockerfile relay
done

HOST_ARCH="$(uname -m)"
case "${HOST_ARCH}" in
  x86_64 | amd64) DOCKER_HOST_PLATFORM="linux/amd64" ;;
  aarch64 | arm64) DOCKER_HOST_PLATFORM="linux/arm64" ;;
  *) DOCKER_HOST_PLATFORM="linux/amd64" ;;
esac

echo -e "\n[Paso 3/5] Smoke tests no-root (${DOCKER_HOST_PLATFORM}) y escaneo Trivy en TODAS las arquitecturas (${PLATFORMS})..."
docker buildx build \
  --platform "${DOCKER_HOST_PLATFORM}" \
  --build-arg BUILD_DATE="${CURRENT_DATE}" \
  --build-arg VERSION="${VERSION}" \
  --load \
  -t "${SERVER_IMG}:${VERSION}-scan" \
  --builder="${BUILDER_NAME}" \
  -f server/Dockerfile server

docker buildx build \
  --platform "${DOCKER_HOST_PLATFORM}" \
  --build-arg BUILD_DATE="${CURRENT_DATE}" \
  --build-arg VERSION="${VERSION}" \
  --load \
  -t "${WEB_IMG}:${VERSION}-scan" \
  --builder="${BUILDER_NAME}" \
  -f web/Dockerfile web

docker buildx build \
  --platform "${DOCKER_HOST_PLATFORM}" \
  --build-arg BUILD_DATE="${CURRENT_DATE}" \
  --build-arg VERSION="${VERSION}" \
  --load \
  -t "${RELAY_IMG}:${VERSION}-scan" \
  --builder="${BUILDER_NAME}" \
  -f relay/Dockerfile relay

docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
  "${SERVER_IMG}:${VERSION}-scan" sh -c 'set -eu; test "$(id -u)" = "10001"; python3 -c "import app.main; print(\"server smoke ok\")"'

docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
  --entrypoint sh "${WEB_IMG}:${VERSION}-scan" -c 'set -eu; test "$(id -u)" = "101"; test -f /usr/share/nginx/html/index.html; echo "web smoke ok"'

docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
  --entrypoint sh "${RELAY_IMG}:${VERSION}-scan" -c 'set -eu; test "$(id -u)" = "10001"; /usr/local/bin/hostgrid-relay version'

TRIVY_CACHE_HOST_DIR="${QA11X_TRIVY_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/qa-11x-trivy}"
mkdir -p "${TRIVY_CACHE_HOST_DIR}"
TRIVY_DB_REPOS="public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2,mirror.gcr.io/aquasec/trivy-db:2"

for oci_dir in "${TMP_SCAN_DIR}"/*/; do
  [ -d "${oci_dir}" ] || continue
  oci_name="$(basename "${oci_dir%/}")"
  echo "  -> Trivy image (OCI): ${oci_name}"
  docker run --rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" -e HOME=/tmp -e TRIVY_CACHE_DIR=/tmp/trivy-cache \
    -v "${REPO_ROOT}:/app:ro" \
    -v "${TMP_SCAN_DIR}:/img-scan:ro" \
    -v "${TRIVY_CACHE_HOST_DIR}:/tmp/trivy-cache" \
    -w /app \
    "${TRIVY_IMAGE}" image --input "/img-scan/${oci_name}" --config .trivy.yaml --quiet --scanners vuln --db-repository "${TRIVY_DB_REPOS}" --timeout 10m --severity HIGH,CRITICAL --exit-code 1
done
echo "✔ Trivy image superado con 0 vulnerabilidades HIGH/CRITICAL en todas las arquitecturas (${PLATFORMS})."

if [ "${DO_PUSH}" != true ]; then
  echo "✔ Compilación OCI, smoke tests y escaneo Trivy superados (sin publicar; pasa --push para publicar en Docker Hub)."
  exit 0
fi

echo -e "\n[Paso 4/5] Publicando ${SERVER_IMG}:${VERSION} y :latest..."
docker buildx build \
  --platform "${PLATFORMS}" \
  --build-arg BUILD_DATE="${CURRENT_DATE}" \
  --build-arg VERSION="${VERSION}" \
  --push \
  -t "${SERVER_IMG}:${VERSION}" \
  -t "${SERVER_IMG}:latest" \
  --builder="${BUILDER_NAME}" \
  -f server/Dockerfile server

echo -e "\n[Paso 5/5] Publicando ${WEB_IMG}:${VERSION} y ${RELAY_IMG}:${VERSION} (+ :latest)..."
docker buildx build \
  --platform "${PLATFORMS}" \
  --build-arg BUILD_DATE="${CURRENT_DATE}" \
  --build-arg VERSION="${VERSION}" \
  --push \
  -t "${WEB_IMG}:${VERSION}" \
  -t "${WEB_IMG}:latest" \
  --builder="${BUILDER_NAME}" \
  -f web/Dockerfile web

docker buildx build \
  --platform "${PLATFORMS}" \
  --build-arg BUILD_DATE="${CURRENT_DATE}" \
  --build-arg VERSION="${VERSION}" \
  --push \
  -t "${RELAY_IMG}:${VERSION}" \
  -t "${RELAY_IMG}:latest" \
  --builder="${BUILDER_NAME}" \
  -f relay/Dockerfile relay

echo "=============================================================================="
echo -e "\e[32m  🎉 Publicación exitosa de HostGrid ${VERSION} en Docker Hub (${PLATFORMS}) \e[0m"
echo "  - ${SERVER_IMG}:${VERSION} (+ :latest)"
echo "  - ${WEB_IMG}:${VERSION} (+ :latest)"
echo "  - ${RELAY_IMG}:${VERSION} (+ :latest)"
echo "=============================================================================="
exit 0
