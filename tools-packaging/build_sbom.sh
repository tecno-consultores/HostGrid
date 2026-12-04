#!/bin/sh
# HostGrid CycloneDX 1.5 SBOM Generator with optional Ed25519 signature (POSIX sh).

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
VERSION="0.2.0"
OUT_DIR="$ROOT_DIR/dist/sbom"
PRIVKEY=""

usage() {
    cat <<'EOF'
Usage: build_sbom.sh [options]

Options:
  --version <ver>    Release version string (default: 0.2.0)
  --out-dir <dir>    Output directory for SBOM and SHA256SUMS (default: dist/sbom)
  --privkey <pem>    Optional Ed25519 PEM private key to sign hostgrid-sbom.cdx.json
  -h, --help         Show this help message
EOF
}

require_opt_arg() {
    if [ "$1" -lt 2 ] || [ -z "${3:-}" ]; then
        printf 'Error: missing value for %s.\n' "$2" >&2
        exit 2
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            require_opt_arg "$#" "$1" "${2:-}"
            VERSION="$2"
            shift 2
            ;;
        --out-dir)
            require_opt_arg "$#" "$1" "${2:-}"
            OUT_DIR="$2"
            shift 2
            ;;
        --privkey)
            require_opt_arg "$#" "$1" "${2:-}"
            PRIVKEY="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

case "$VERSION" in
    ''|*[!a-zA-Z0-9._-]*)
        printf 'Invalid version string: %s\n' "$VERSION" >&2
        exit 2
        ;;
esac

if [ -n "$PRIVKEY" ] && [ ! -r "$PRIVKEY" ]; then
    printf 'Private key not readable: %s\n' "$PRIVKEY" >&2
    exit 2
fi

mkdir -p "$OUT_DIR"
SBOM_FILE="$OUT_DIR/hostgrid-sbom.cdx.json"
SIG_FILE="$SBOM_FILE.sig"

python3 - "$ROOT_DIR" "$VERSION" "$SBOM_FILE" <<'PYEOF'
import base64
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import sys
import tomllib
from uuid import uuid4

root_dir = Path(sys.argv[1])
version = sys.argv[2]
sbom_path = Path(sys.argv[3])

components: list[dict[str, object]] = []
seen_refs: set[str] = set()


def add_component(comp: dict[str, object]) -> None:
    ref = str(comp.get("bom-ref", ""))
    if not ref or ref in seen_refs:
        return
    seen_refs.add(ref)
    components.append(comp)


def parse_go_sum(sum_path: Path) -> dict[tuple[str, str], str]:
    hashes: dict[tuple[str, str], str] = {}
    if not sum_path.is_file():
        return hashes
    for raw_line in sum_path.read_text(encoding="utf-8").splitlines():
        parts = raw_line.strip().split()
        if len(parts) != 3 or parts[1].endswith("/go.mod") or not parts[2].startswith("h1:"):
            continue
        try:
            digest = base64.b64decode(parts[2].removeprefix("h1:"), validate=True).hex()
            hashes[(parts[0], parts[1])] = digest
        except Exception:
            continue
    return hashes


def parse_go_mod(mod_path: Path, service_name: str) -> None:
    if not mod_path.is_file():
        return
    sum_hashes = parse_go_sum(mod_path.with_name("go.sum"))
    module_name = ""
    in_require = False
    for raw_line in mod_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("module "):
            module_name = line.split(None, 1)[1].strip()
        elif line == "require (":
            in_require = True
        elif line == ")" and in_require:
            in_require = False
        elif line.startswith("require "):
            parts = line.removeprefix("require ").strip().split()
            if len(parts) >= 2:
                comp: dict[str, object] = {
                    "type": "library",
                    "bom-ref": f"pkg:golang/{parts[0]}@{parts[1]}",
                    "name": parts[0],
                    "version": parts[1],
                    "purl": f"pkg:golang/{parts[0]}@{parts[1]}",
                    "scope": "required",
                }
                if (parts[0], parts[1]) in sum_hashes:
                    comp["hashes"] = [{"alg": "SHA-256", "content": sum_hashes[(parts[0], parts[1])]}]
                add_component(comp)
        elif in_require:
            parts = line.split()
            if len(parts) >= 2:
                comp = {
                    "type": "library",
                    "bom-ref": f"pkg:golang/{parts[0]}@{parts[1]}",
                    "name": parts[0],
                    "version": parts[1],
                    "purl": f"pkg:golang/{parts[0]}@{parts[1]}",
                    "scope": "required",
                }
                if (parts[0], parts[1]) in sum_hashes:
                    comp["hashes"] = [{"alg": "SHA-256", "content": sum_hashes[(parts[0], parts[1])]}]
                add_component(comp)
    if module_name:
        add_component({
            "type": "application",
            "bom-ref": f"pkg:golang/{module_name}@v{version}",
            "name": service_name,
            "version": version,
            "purl": f"pkg:golang/{module_name}@v{version}",
            "licenses": [{"license": {"id": "GPL-3.0-only"}}],
            "scope": "required",
        })


def _extract_uv_package_sha256(pkg: dict[str, object]) -> list[dict[str, str]]:
    sdist = pkg.get("sdist")
    if isinstance(sdist, dict):
        raw_hash = str(sdist.get("hash", ""))
        if raw_hash.startswith("sha256:"):
            return [{"alg": "SHA-256", "content": raw_hash.removeprefix("sha256:")}]
    wheels = pkg.get("wheels")
    if isinstance(wheels, list):
        for wheel in wheels:
            if isinstance(wheel, dict):
                raw_hash = str(wheel.get("hash", ""))
                if raw_hash.startswith("sha256:"):
                    return [{"alg": "SHA-256", "content": raw_hash.removeprefix("sha256:")}]
    return []


def parse_python_lock(pyproject_path: Path, uv_lock_path: Path) -> None:
    if not pyproject_path.is_file():
        return
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data.get("project", {})
    proj_name = str(project.get("name", "hostgrid-server"))
    add_component({
        "type": "application",
        "bom-ref": f"pkg:pypi/{proj_name}@{version}",
        "name": proj_name,
        "version": version,
        "purl": f"pkg:pypi/{proj_name}@{version}",
        "licenses": [{"license": {"id": "GPL-3.0-only"}}],
        "scope": "required",
    })
    if not uv_lock_path.is_file():
        return
    lock_data = tomllib.loads(uv_lock_path.read_text(encoding="utf-8"))
    for pkg in lock_data.get("package", []):
        if not isinstance(pkg, dict):
            continue
        pkg_name = str(pkg.get("name", "")).strip().lower()
        pkg_ver = str(pkg.get("version", "")).strip()
        if not pkg_name or not pkg_ver or pkg_name == proj_name.lower():
            continue
        entry: dict[str, object] = {
            "type": "library",
            "bom-ref": f"pkg:pypi/{pkg_name}@{pkg_ver}",
            "name": pkg_name,
            "version": pkg_ver,
            "purl": f"pkg:pypi/{pkg_name}@{pkg_ver}",
            "scope": "required",
        }
        hashes = _extract_uv_package_sha256(pkg)
        if hashes:
            entry["hashes"] = hashes
        add_component(entry)


def _npm_integrity_hash(integrity: str) -> list[dict[str, str]]:
    if not integrity.startswith("sha512-"):
        return []
    try:
        digest = base64.b64decode(integrity.removeprefix("sha512-"), validate=True)
        return [{"alg": "SHA-512", "content": digest.hex()}]
    except Exception:
        return []


def parse_npm_lock(lock_path: Path) -> None:
    if not lock_path.is_file():
        return
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    add_component({
        "type": "application",
        "bom-ref": f"pkg:npm/hostgrid-web@{version}",
        "name": str(data.get("name", "hostgrid-web")),
        "version": version,
        "purl": f"pkg:npm/hostgrid-web@{version}",
        "licenses": [{"license": {"id": "GPL-3.0-only"}}],
        "scope": "required",
    })
    packages = data.get("packages", {})
    if not isinstance(packages, dict):
        return
    for pkg_key, meta in packages.items():
        if not pkg_key or not isinstance(meta, dict):
            continue
        if "node_modules/" not in pkg_key:
            continue
        pkg_name = pkg_key.rsplit("node_modules/", 1)[-1]
        pkg_ver = str(meta.get("version", "")).strip()
        if not pkg_name or not pkg_ver:
            continue
        encoded_name = pkg_name.replace("@", "%40", 1) if pkg_name.startswith("@") else pkg_name
        entry: dict[str, object] = {
            "type": "library",
            "bom-ref": f"pkg:npm/{pkg_name}@{pkg_ver}",
            "name": pkg_name,
            "version": pkg_ver,
            "purl": f"pkg:npm/{encoded_name}@{pkg_ver}",
            "scope": "optional" if meta.get("dev") else "required",
        }
        hashes = _npm_integrity_hash(str(meta.get("integrity", "")))
        if hashes:
            entry["hashes"] = hashes
        lic = str(meta.get("license", "")).strip()
        if lic:
            entry["licenses"] = [{"license": {"id": lic}}]
        add_component(entry)


parse_go_mod(root_dir / "agent" / "go.mod", "hostgrid-agent")
parse_go_mod(root_dir / "relay" / "go.mod", "hostgrid-relay")
parse_python_lock(root_dir / "server" / "pyproject.toml", root_dir / "server" / "uv.lock")
parse_npm_lock(root_dir / "web" / "package-lock.json")

components.sort(key=lambda item: str(item.get("bom-ref", "")))

sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": f"urn:uuid:{uuid4()}",
    "version": 1,
    "metadata": {
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "hostgrid-sbom-generator",
                    "version": version,
                }
            ]
        },
        "component": {
            "type": "application",
            "bom-ref": f"pkg:generic/hostgrid@{version}",
            "name": "HostGrid",
            "version": version,
            "licenses": [{"license": {"id": "GPL-3.0-only"}}],
        },
    },
    "components": components,
}

sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
digest = hashlib.sha256(sbom_path.read_bytes()).hexdigest()
print(f"SBOM CycloneDX 1.5 generado: {sbom_path} ({len(components)} componentes, sha256={digest[:16]}...)")
PYEOF

rm -f "$SIG_FILE"
if [ -n "$PRIVKEY" ]; then
    if ! command -v openssl >/dev/null 2>&1; then
        printf 'Error: openssl binary is required to sign SBOM with %s.\n' "$PRIVKEY" >&2
        exit 1
    fi
    openssl pkeyutl -sign -inkey "$PRIVKEY" -rawin -in "$SBOM_FILE" | base64 | tr -d '\n' > "$SIG_FILE"
    printf '\n' >> "$SIG_FILE"
fi

(
    cd "$OUT_DIR"
    if [ -f "hostgrid-sbom.cdx.json.sig" ]; then
        sha256sum hostgrid-sbom.cdx.json hostgrid-sbom.cdx.json.sig > SHA256SUMS
    else
        sha256sum hostgrid-sbom.cdx.json > SHA256SUMS
    fi
)
