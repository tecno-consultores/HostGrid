#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# HostGrid Plan B Agentless Collector (Pure POSIX /bin/sh — zero external runtime deps).
# Supports Linux 2.6.x+, Debian/Ubuntu/RHEL/SUSE/Alpine/BusyBox, FreeBSD/OpenBSD, and Solaris.
# Usage: ssh -T root@legacy-host < agentless/collect_posix.sh > host.json
# Ingest via: POST /api/v1/snapshots/import-agentless

set -eu

ROOT="${HOSTGRID_ROOT_DIR:-}"
if [ "$ROOT" = "/" ]; then
    ROOT=""
fi
DISABLE_BIN="${HOSTGRID_DISABLE_HOST_BINARIES:-0}"

# Pure POSIX awk JSON string escaper (zero GNU sed extensions or gsub ambiguity).
json_escape() {
    printf '%s' "$1" \
        | tr -d '\000-\010\013\014\015\016-\037\177' \
        | awk '
            BEGIN { RS = "\n"; ORS = "" }
            {
                if (NR > 1) printf "\\n"
                n = length($0)
                for (i = 1; i <= n; i++) {
                    c = substr($0, i, 1)
                    if (c == "\\") printf "\\\\"
                    else if (c == "\"") printf "\\\""
                    else if (c == "\t") printf "\\t"
                    else if (c == "\r") printf ""
                    else printf "%s", c
                }
            }
        '
}

compute_sha256() {
    raw_in="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s' "$raw_in" | sha256sum | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        printf '%s' "$raw_in" | shasum -a 256 | awk '{print tolower($1)}'
    elif command -v sha256 >/dev/null 2>&1; then
        printf '%s' "$raw_in" | sha256 -q 2>/dev/null | awk '{print tolower($1)}'
    elif command -v digest >/dev/null 2>&1; then
        printf '%s' "$raw_in" | digest -a sha256 | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        printf '%s' "$raw_in" | openssl dgst -sha256 | awk '{print tolower($NF)}'
    else
        printf 'hostgrid: error: no SHA-256 utility found (sha256sum/shasum/sha256/digest/openssl)\n' >&2
        exit 1
    fi
}

detect_hostname() {
    if [ -n "${HOSTGRID_HOSTNAME:-}" ]; then
        printf '%s' "$HOSTGRID_HOSTNAME"
    elif [ -r "$ROOT/proc/sys/kernel/hostname" ] && [ -s "$ROOT/proc/sys/kernel/hostname" ]; then
        tr -d ' \r\n' < "$ROOT/proc/sys/kernel/hostname"
    elif command -v hostname >/dev/null 2>&1; then
        hostname 2>/dev/null | tr -d '\r\n' || printf 'unknown-host'
    else
        uname -n 2>/dev/null | tr -d '\r\n' || printf 'unknown-host'
    fi
}

detect_arch() {
    raw_arch=$(uname -m 2>/dev/null || printf 'x86_64')
    case "$raw_arch" in
        x86_64|amd64) printf 'amd64' ;;
        aarch64|arm64) printf 'arm64' ;;
        i386|i486|i586|i686) printf '386' ;;
        *) printf 'amd64' ;;
    esac
}

detect_os() {
    OS_FAMILY="other"
    OS_NAME="Unknown Unix"
    OS_VERSION="unknown"
    if [ -r "$ROOT/etc/os-release" ] && [ -s "$ROOT/etc/os-release" ]; then
        raw_id=$(awk -F= '/^ID=/{gsub(/["\047]/,"",$2); print tolower($2); exit}' "$ROOT/etc/os-release")
        raw_id_like=$(awk -F= '/^ID_LIKE=/{gsub(/["\047]/,"",$2); print tolower($2); exit}' "$ROOT/etc/os-release")
        raw_name=$(awk -F= '/^NAME=/{gsub(/["\047]/,"",$2); print $2; exit}' "$ROOT/etc/os-release")
        raw_ver=$(awk -F= '/^VERSION_ID=/{gsub(/["\047]/,"",$2); print $2; exit}' "$ROOT/etc/os-release")
        case "$raw_id" in
            debian|ubuntu|centos|rhel|alpine) OS_FAMILY="$raw_id" ;;
            sles|opensuse*) OS_FAMILY="suse" ;;
            rocky|almalinux|ol|fedora) OS_FAMILY="rhel" ;;
            *)
                case "$raw_id_like" in
                    *ubuntu*) OS_FAMILY="ubuntu" ;;
                    *debian*) OS_FAMILY="debian" ;;
                    *rhel*|*centos*|*fedora*) OS_FAMILY="rhel" ;;
                    *suse*) OS_FAMILY="suse" ;;
                    *) OS_FAMILY="other" ;;
                esac
                ;;
        esac
        if [ -n "$raw_name" ]; then
            OS_NAME="$raw_name"
        fi
        if [ -n "$raw_ver" ]; then
            OS_VERSION="$raw_ver"
        fi
    elif [ -r "$ROOT/etc/debian_version" ] && [ -s "$ROOT/etc/debian_version" ]; then
        OS_FAMILY="debian"
        OS_NAME="Debian GNU/Linux"
        OS_VERSION=$(cut -d. -f1 "$ROOT/etc/debian_version" | tr -d ' \r\n')
    elif [ -r "$ROOT/etc/redhat-release" ] && [ -s "$ROOT/etc/redhat-release" ]; then
        OS_NAME=$(tr -d '\r\n' < "$ROOT/etc/redhat-release")
        case "$(printf '%s' "$OS_NAME" | tr '[:upper:]' '[:lower:]')" in
            *centos*) OS_FAMILY="centos" ;;
            *) OS_FAMILY="rhel" ;;
        esac
        OS_VERSION=$(printf '%s' "$OS_NAME" | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]/){print $i; exit}}')
        if [ -z "$OS_VERSION" ]; then
            OS_VERSION="unknown"
        fi
    elif [ -r "$ROOT/etc/alpine-release" ] && [ -s "$ROOT/etc/alpine-release" ]; then
        OS_FAMILY="alpine"
        OS_NAME="Alpine Linux"
        OS_VERSION=$(tr -d ' \r\n' < "$ROOT/etc/alpine-release")
    else
        sys_name=$(uname -s 2>/dev/null || printf 'Linux')
        OS_NAME="$sys_name"
        OS_VERSION=$(uname -r 2>/dev/null | awk -F- '{print $1}' || printf 'unknown')
    fi
}

detect_init() {
    if [ -d "$ROOT/run/systemd/system" ]; then
        printf 'systemd'
    elif [ -d "$ROOT/run/openrc" ]; then
        printf 'openrc'
    elif [ -x "$ROOT/sbin/initctl" ]; then
        printf 'upstart'
    elif [ -d "$ROOT/etc/init.d" ] || [ -d "$ROOT/etc/rc.d" ]; then
        printf 'sysvinit'
    else
        printf 'unknown'
    fi
}

emit_dpkg_awk() {
    cat <<'EOF'
BEGIN { pkg=""; ver=""; src=""; arch="unknown"; inst=0 }
/^Package:/ { pkg=$2 }
/^Status:/ { inst=(NF >= 4 && $4 == "installed") ? 1 : 0 }
/^Source:/ { src=$2 }
/^Version:/ { ver=$2 }
/^Architecture:/ { arch=$2 }
function flush_pkg(    ep, v) {
    if (inst && pkg != "" && ver != "") {
        if (src == "") src=pkg
        ep=""
        v=ver
        if (match(v, /^[0-9]+:/)) {
            ep=substr(v, 1, RLENGTH-1)
            v=substr(v, RLENGTH+1)
        }
        printf "%s|%s|%s|%s|%s\n", pkg, src, ep, v, arch
    }
    pkg=""; ver=""; src=""; arch="unknown"; inst=0
}
/^$/ { flush_pkg() }
END { flush_pkg() }
EOF
}

emit_apk_awk() {
    cat <<'EOF'
BEGIN { pkg=""; ver=""; src=""; arch="unknown" }
/^P:/ { pkg=substr($0,3) }
/^V:/ { ver=substr($0,3) }
/^A:/ { arch=substr($0,3) }
/^o:/ { src=substr($0,3) }
function flush_apk() {
    if (pkg != "" && ver != "") {
        if (src == "") src=pkg
        printf "%s|%s|%s|%s\n", pkg, src, ver, arch
    }
    pkg=""; ver=""; src=""; arch="unknown"
}
/^$/ { flush_apk() }
END { flush_apk() }
EOF
}

emit_pkginfo_awk() {
    cat <<'EOF'
function field_val(line,    idx, v) {
    idx = index(line, ":")
    v = substr(line, idx + 1)
    sub(/^[[:space:]]+/, "", v)
    sub(/[[:space:]]+$/, "", v)
    return v
}
/^[[:space:]]*(PKGINST|VERSION|ARCH):/ {
    val = field_val($0)
    if ($0 ~ /^[[:space:]]*PKGINST:/) pkg = val
    else if ($0 ~ /^[[:space:]]*VERSION:/) ver = val
    else if ($0 ~ /^[[:space:]]*ARCH:/) arch = val
}
/^[[:space:]]*$/ {
    if (pkg != "" && ver != "") printf "%s|%s|%s\n", pkg, ver, (arch==""?"unknown":arch)
    pkg=""; ver=""; arch=""
}
END { if (pkg != "" && ver != "") printf "%s|%s|%s\n", pkg, ver, (arch==""?"unknown":arch) }
EOF
}

emit_packages() {
    printf '['
    if [ -r "$ROOT/var/lib/dpkg/status" ]; then
        dpkg_awk=$(emit_dpkg_awk)
        awk "$dpkg_awk" "$ROOT/var/lib/dpkg/status" | {
            first_dpkg=1
            while IFS='|' read -r p_name p_src p_epoch p_ver p_arch; do
                [ "$first_dpkg" -eq 0 ] && printf ','
                first_dpkg=0
                printf '{"package_manager":"dpkg","name":"%s","source_package":"%s","epoch":"%s","version":"%s","release":"","arch":"%s"}' \
                    "$(json_escape "$p_name")" "$(json_escape "$p_src")" "$(json_escape "$p_epoch")" "$(json_escape "$p_ver")" "$(json_escape "$p_arch")"
            done
        }
    elif [ -r "$ROOT/lib/apk/db/installed" ]; then
        apk_awk=$(emit_apk_awk)
        awk "$apk_awk" "$ROOT/lib/apk/db/installed" | {
            first_apk=1
            while IFS='|' read -r p_name p_src p_ver p_arch; do
                [ "$first_apk" -eq 0 ] && printf ','
                first_apk=0
                printf '{"package_manager":"apk","name":"%s","source_package":"%s","epoch":"","version":"%s","release":"","arch":"%s"}' \
                    "$(json_escape "$p_name")" "$(json_escape "$p_src")" "$(json_escape "$p_ver")" "$(json_escape "$p_arch")"
            done
        }
    elif [ "$DISABLE_BIN" != "1" ] && command -v rpm >/dev/null 2>&1; then
        rpm -qa --qf '%{NAME}|%{SOURCERPM}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}\n' 2>/dev/null | {
            first_rpm=1
            while IFS='|' read -r p_name p_srpm p_epoch p_ver p_rel p_arch; do
                [ "$p_name" = "gpg-pubkey" ] && continue
                [ -z "$p_name" ] && continue
                [ "$p_epoch" = "(none)" ] && p_epoch=""
                [ "$p_arch" = "(none)" ] && p_arch="unknown"
                if [ -z "$p_srpm" ] || [ "$p_srpm" = "(none)" ]; then
                    p_src="$p_name"
                else
                    p_src=$(printf '%s' "$p_srpm" | sed 's/\.src\.rpm$//' | awk -F- '{if(NF>=3){for(i=1;i<=NF-2;i++){printf "%s%s",(i>1?"-":""),$i}}else{print $0}}')
                fi
                [ "$first_rpm" -eq 0 ] && printf ','
                first_rpm=0
                printf '{"package_manager":"rpm","name":"%s","source_package":"%s","epoch":"%s","version":"%s","release":"%s","arch":"%s"}' \
                    "$(json_escape "$p_name")" "$(json_escape "$p_src")" "$(json_escape "$p_epoch")" "$(json_escape "$p_ver")" "$(json_escape "$p_rel")" "$(json_escape "$p_arch")"
            done
        }
    elif [ "$DISABLE_BIN" != "1" ] && command -v pkg >/dev/null 2>&1; then
        pkg query '%n|%v|%q' 2>/dev/null | {
            first_bsd=1
            while IFS='|' read -r p_name p_ver p_arch; do
                [ -z "$p_name" ] && continue
                [ -z "$p_arch" ] && p_arch="unknown"
                [ "$first_bsd" -eq 0 ] && printf ','
                first_bsd=0
                printf '{"package_manager":"pkg","name":"%s","source_package":"%s","epoch":"","version":"%s","release":"","arch":"%s"}' \
                    "$(json_escape "$p_name")" "$(json_escape "$p_name")" "$(json_escape "$p_ver")" "$(json_escape "$p_arch")"
            done
        }
    elif [ "$DISABLE_BIN" != "1" ] && command -v pkginfo >/dev/null 2>&1; then
        pkginfo_awk=$(emit_pkginfo_awk)
        pkginfo -l 2>/dev/null | awk "$pkginfo_awk" | {
            first_sol=1
            while IFS='|' read -r p_name p_ver p_arch; do
                [ "$first_sol" -eq 0 ] && printf ','
                first_sol=0
                printf '{"package_manager":"pkginfo","name":"%s","source_package":"%s","epoch":"","version":"%s","release":"","arch":"%s"}' \
                    "$(json_escape "$p_name")" "$(json_escape "$p_name")" "$(json_escape "$p_ver")" "$(json_escape "$p_arch")"
            done
        }
    fi
    printf ']'
}

emit_proc_net_file() {
    proc_file="$1"
    proto_name="$2"
    state_hex="$3"
    [ -r "$proc_file" ] || return 0
    awk -v proto="$proto_name" -v want_st="$state_hex" '
        function hex2dec(h,    i, c, v, n) {
            h = toupper(h)
            n = 0
            for (i = 1; i <= length(h); i++) {
                c = substr(h, i, 1)
                v = index("0123456789ABCDEF", c) - 1
                if (v < 0) return -1
                n = n * 16 + v
            }
            return n
        }
        function decode_ip(hexip,    o1, o2, o3, o4, w, base, seg, out) {
            if (length(hexip) == 8) {
                o1 = hex2dec(substr(hexip, 7, 2))
                o2 = hex2dec(substr(hexip, 5, 2))
                o3 = hex2dec(substr(hexip, 3, 2))
                o4 = hex2dec(substr(hexip, 1, 2))
                if (o1 < 0 || o2 < 0 || o3 < 0 || o4 < 0) return ""
                return sprintf("%d.%d.%d.%d", o1, o2, o3, o4)
            }
            if (length(hexip) == 32) {
                if (hexip == "00000000000000000000000000000000") return "::"
                if (hexip == "00000000000000000000000001000000") return "::1"
                out = ""
                for (w = 0; w < 4; w++) {
                    base = w * 8 + 1
                    seg = substr(hexip, base+6, 2) substr(hexip, base+4, 2) ":" substr(hexip, base+2, 2) substr(hexip, base, 2)
                    out = (w == 0 ? seg : out ":" seg)
                }
                return tolower(out)
            }
            return ""
        }
        NR > 1 && $4 == want_st {
            split($2, parts, ":")
            ip = decode_ip(parts[1])
            port = hex2dec(parts[2])
            if (ip != "" && port >= 0 && port <= 65535) {
                printf "%s\t%s\t%d\t\n", proto, ip, port
            }
        }
    ' "$proc_file"
}

emit_socket_rows_json() {
    first_sock=1
    while IFS='	' read -r s_proto s_addr s_port s_proc; do
        [ -z "$s_proto" ] && continue
        case "$s_port" in
            *[!0-9]*|"") continue ;;
        esac
        [ "$first_sock" -eq 0 ] && printf ','
        first_sock=0
        printf '{"proto":"%s","local_addr":"%s","port":%s,"process":"%s"}' \
            "$(json_escape "$s_proto")" "$(json_escape "$s_addr")" "$s_port" "$(json_escape "$s_proc")"
    done
}

emit_sockets() {
    printf '['
    if [ "$DISABLE_BIN" != "1" ] && command -v ss >/dev/null 2>&1; then
        ss -tulnp 2>/dev/null | awk '
            ($1 ~ /^(tcp|tcp6)$/ && $2 == "LISTEN") || ($1 ~ /^(udp|udp6)$/ && $2 == "UNCONN") {
                proc=""
                if (match($0, /\(\("[^"]+"/)) proc=substr($0, RSTART+3, RLENGTH-4)
                ep=$5
                n=split(ep, p, ":")
                port=p[n]
                sub(/:[^:]*$/, "", ep)
                sub(/%.*$/, "", ep)
                gsub(/\[/, "", ep)
                gsub(/\]/, "", ep)
                if (ep == "*" || ep == "") ep="0.0.0.0"
                print $1 "\t" ep "\t" port "\t" proc
            }
        ' | emit_socket_rows_json
    elif [ "$DISABLE_BIN" != "1" ] && command -v netstat >/dev/null 2>&1; then
        # Try GNU Linux netstat -tulnp first; fall back to BSD/Solaris netstat -an.
        if ns_out=$(netstat -tulnp 2>/dev/null); then
            printf '%s\n' "$ns_out" | awk '
                ($1 ~ /^(tcp|tcp6)$/ && $6 == "LISTEN") || ($1 ~ /^(udp|udp6)$/ && $6 != "ESTABLISHED") {
                    proc=""
                    for (i=6; i<=NF; i++) {
                        if ($i ~ /^[0-9]+\//) {
                            proc=$i; sub(/^[0-9]+\//, "", proc); sub(/:$/, "", proc); break
                        }
                    }
                    ep=$4
                    n=split(ep, p, ":")
                    port=p[n]
                    sub(/:[^:]*$/, "", ep)
                    sub(/%.*$/, "", ep)
                    gsub(/\[/, "", ep)
                    gsub(/\]/, "", ep)
                    if (ep == "*" || ep == "") ep="0.0.0.0"
                    print $1 "\t" ep "\t" port "\t" proc
                }
            ' | emit_socket_rows_json
        else
            netstat -an 2>/dev/null | awk '
                (/LISTEN/ && ($1 ~ /^(tcp|tcp4|tcp6)/)) || (($1 ~ /^(udp|udp4|udp6)/) && ($5 == "*.*" || $5 == "0.0.0.0:*" || $5 == ":::*" || $5 == "[::]:*")) {
                    base = ($1 ~ /^udp/) ? "udp" : "tcp"
                    proto = ($1 ~ /6/) ? base "6" : base
                    ep = $4
                    if (match(ep, /\.[0-9]+$/)) {
                        port = substr(ep, RSTART + 1)
                        ep = substr(ep, 1, RSTART - 1)
                    } else if (match(ep, /:[0-9]+$/)) {
                        port = substr(ep, RSTART + 1)
                        ep = substr(ep, 1, RSTART - 1)
                    } else {
                        next
                    }
                    sub(/%.*$/, "", ep)
                    gsub(/\[/, "", ep)
                    gsub(/\]/, "", ep)
                    if (ep == "*" || ep == "") ep = (proto ~ /6$/ ? "::" : "0.0.0.0")
                    print proto "\t" ep "\t" port "\t"
                }
            ' | emit_socket_rows_json
        fi
    else
        {
            emit_proc_net_file "$ROOT/proc/net/tcp" "tcp" "0A"
            emit_proc_net_file "$ROOT/proc/net/tcp6" "tcp6" "0A"
            emit_proc_net_file "$ROOT/proc/net/udp" "udp" "07"
            emit_proc_net_file "$ROOT/proc/net/udp6" "udp6" "07"
        } | emit_socket_rows_json
    fi
    printf ']'
}

probe_init_script_state() {
    entry_path="$1"
    svc_name="$2"
    if [ "$DISABLE_BIN" != "1" ] && [ -x "$entry_path" ]; then
        if "$entry_path" status >/dev/null 2>&1; then
            printf 'running'
            return 0
        fi
        printf 'stopped'
        return 0
    fi
    if [ -d "$ROOT/proc" ]; then
        for comm_file in "$ROOT"/proc/[0-9]*/comm; do
            [ -r "$comm_file" ] || continue
            comm_val=$(tr -d '\r\n' < "$comm_file" 2>/dev/null || true)
            if [ "$comm_val" = "$svc_name" ]; then
                printf 'running'
                return 0
            fi
        done
    fi
    printf 'stopped'
}

emit_services() {
    init_sys="$1"
    printf '['
    if [ "$DISABLE_BIN" != "1" ] && [ "$init_sys" = "systemd" ] && command -v systemctl >/dev/null 2>&1; then
        systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '
            {
                if ($1 ~ /\.service$/ && NF >= 4) {
                    print $1 "\t" $4
                } else if ($2 ~ /\.service$/ && NF >= 5) {
                    print $2 "\t" $5
                }
            }
        ' | {
            first_sc=1
            while IFS='	' read -r svc_unit svc_state; do
                svc_name=$(printf '%s' "$svc_unit" | sed 's/\.service$//')
                [ -z "$svc_name" ] && continue
                [ "$first_sc" -eq 0 ] && printf ','
                first_sc=0
                printf '{"name":"%s","state":"%s","init_system":"systemd"}' \
                    "$(json_escape "$svc_name")" "$(json_escape "$svc_state")"
            done
        }
    elif [ -d "$ROOT/etc/init.d" ]; then
        first_init=1
        for entry in "$ROOT"/etc/init.d/*; do
            [ -f "$entry" ] || continue
            svc_name=$(basename "$entry")
            case "$svc_name" in
                README|halt|reboot|rc|rcS|rc.local|single|sendsigs|killprocs|umountfs|umountnfs.sh|umountroot|functions|skeleton|bootlogs|bootmisc.sh|checkfs.sh|checkroot.sh|mountall.sh|mountkernfs.sh|*.dpkg-*|*.rpmsave|*.rpmnew)
                    continue
                    ;;
            esac
            svc_state=$(probe_init_script_state "$entry" "$svc_name")
            [ "$first_init" -eq 0 ] && printf ','
            first_init=0
            printf '{"name":"%s","state":"%s","init_system":"%s"}' \
                "$(json_escape "$svc_name")" "$(json_escape "$svc_state")" "$(json_escape "$init_sys")"
        done
    fi
    printf ']'
}

extract_ssh_directive_from_file() {
    awk -v key="$1" '{sub(/\r$/, ""); sub(/#.*$/, ""); gsub(/=/, " "); if (NF == 0) next; kw = tolower($1); if (kw == "match") exit; if (kw == tolower(key) && NF >= 2) { print $2; exit }}' "$2" 2>/dev/null || true
}

extract_ssh_directive() {
    directive="$1"
    # Check sshd_config.d/*.conf first (OpenSSH drop-in precedence), then main sshd_config.
    if [ -d "$ROOT/etc/ssh/sshd_config.d" ]; then
        for conf in "$ROOT"/etc/ssh/sshd_config.d/*.conf; do
            [ -r "$conf" ] || continue
            found=$(extract_ssh_directive_from_file "$directive" "$conf")
            if [ -n "$found" ]; then
                printf '%s' "$found"
                return 0
            fi
        done
    fi
    if [ -r "$ROOT/etc/ssh/sshd_config" ]; then
        extract_ssh_directive_from_file "$directive" "$ROOT/etc/ssh/sshd_config"
    fi
}

emit_sysctl() {
    first=1
    printf '{'
    for key in \
        net.ipv4.ip_forward \
        kernel.kptr_restrict \
        kernel.randomize_va_space \
        net.ipv4.conf.all.accept_redirects \
        net.ipv4.conf.all.send_redirects \
        net.ipv4.conf.all.rp_filter \
        net.ipv4.tcp_syncookies \
        fs.suid_dumpable \
        fs.protected_symlinks \
        fs.protected_hardlinks; do
        rel=$(printf '%s' "$key" | tr '.' '/')
        if [ -r "$ROOT/proc/sys/$rel" ]; then
            val=$(tr -d ' \r\n' < "$ROOT/proc/sys/$rel")
            [ "$first" -eq 0 ] && printf ','
            first=0
            printf '"%s":"%s"' "$key" "$(json_escape "$val")"
        fi
    done
    root_login=$(extract_ssh_directive "PermitRootLogin")
    if [ -n "$root_login" ]; then
        [ "$first" -eq 0 ] && printf ','
        first=0
        printf '"ssh.PermitRootLogin":"%s"' "$(json_escape "$root_login")"
    fi
    pass_auth=$(extract_ssh_directive "PasswordAuthentication")
    if [ -n "$pass_auth" ]; then
        [ "$first" -eq 0 ] && printf ','
        first=0
        printf '"ssh.PasswordAuthentication":"%s"' "$(json_escape "$pass_auth")"
    fi
    printf '}'
}

emit_deb822_sources_awk() {
    cat <<'EOF'
BEGIN { disabled = 0; active = ""; n_uris = 0 }
function flush_stanza(    i) {
    if (!disabled) {
        for (i = 1; i <= n_uris; i++) print uris[i]
    }
    disabled = 0; active = ""; n_uris = 0
}
function add_uris(raw,    m, i, toks) {
    m = split(raw, toks, /[[:space:]]+/)
    for (i = 1; i <= m; i++) {
        if (toks[i] != "" && toks[i] != ".") {
            n_uris++
            uris[n_uris] = toks[i]
        }
    }
}
function set_enabled(raw,    v) {
    v = tolower(raw)
    sub(/^[[:space:]]+/, "", v)
    sub(/[[:space:]]+$/, "", v)
    if (v == "no" || v == "false" || v == "0" || v == "off" || v == "disable" || v == "without") {
        disabled = 1
    } else if (v == "yes" || v == "true" || v == "1" || v == "on" || v == "enable" || v == "with") {
        disabled = 0
    }
}
{
    line = $0
    if (NR == 1) sub(/^\357\273\277/, "", line)
    sub(/\r$/, "", line)
    if (line ~ /^[[:space:]]*$/) {
        flush_stanza()
        next
    }
    if (line ~ /^[[:space:]]*#/) next
    if (line ~ /^[ \t]/) {
        val = line
        sub(/^[[:space:]]+/, "", val)
        sub(/[[:space:]]+$/, "", val)
        if (active == "uris") add_uris(val)
        else if (active == "enabled") set_enabled(val)
        next
    }
    active = ""
    colon = index(line, ":")
    if (colon == 0) next
    key = tolower(substr(line, 1, colon - 1))
    sub(/^[[:space:]]+/, "", key)
    sub(/[[:space:]]+$/, "", key)
    val = substr(line, colon + 1)
    sub(/^[[:space:]]+/, "", val)
    sub(/[[:space:]]+$/, "", val)
    if (key == "uris") {
        active = "uris"
        add_uris(val)
    } else if (key == "enabled") {
        active = "enabled"
        set_enabled(val)
    }
}
END { flush_stanza() }
EOF
}

emit_ini_repo_awk() {
    cat <<'EOF'
BEGIN { disabled = 0; n_urls = 0 }
function flush_ini(    i) {
    if (!disabled) {
        for (i = 1; i <= n_urls; i++) print urls[i]
    }
    disabled = 0; n_urls = 0
}
{
    line = $0
    if (NR == 1) sub(/^\357\273\277/, "", line)
    sub(/\r$/, "", line)
    sub(/^[[:space:]]+/, "", line)
    sub(/[[:space:]]+$/, "", line)
    if (line == "" || line ~ /^[#;]/) next
    if (line ~ /^\[.*\]$/) {
        flush_ini()
        next
    }
    eq = index(line, "=")
    if (eq == 0) next
    key = tolower(substr(line, 1, eq - 1))
    sub(/[[:space:]]+$/, "", key)
    val = substr(line, eq + 1)
    sub(/^[[:space:]]+/, "", val)
    if (key == "enabled") {
        lval = tolower(val)
        disabled = (lval == "0" || lval == "false" || lval == "no" || lval == "off") ? 1 : 0
    } else if ((key == "baseurl" || key == "mirrorlist" || key == "metalink") && val != "") {
        n_urls++
        urls[n_urls] = key "=" val
    }
}
END { flush_ini() }
EOF
}

emit_repo_sources() {
    printf '['
    {
        if [ -r "$ROOT/etc/apt/sources.list" ]; then
            awk '!/^[[:space:]]*($|#)/ {print $0}' "$ROOT/etc/apt/sources.list"
        fi
        if [ -d "$ROOT/etc/apt/sources.list.d" ]; then
            for f in "$ROOT"/etc/apt/sources.list.d/*.list; do
                [ -r "$f" ] || continue
                awk '!/^[[:space:]]*($|#)/ {print $0}' "$f"
            done
            deb822_awk=$(emit_deb822_sources_awk)
            for f in "$ROOT"/etc/apt/sources.list.d/*.sources; do
                [ -r "$f" ] || continue
                awk "$deb822_awk" "$f"
            done
        fi
        ini_awk=$(emit_ini_repo_awk)
        for repodir in "$ROOT/etc/yum.repos.d" "$ROOT/etc/zypp/repos.d"; do
            [ -d "$repodir" ] || continue
            for f in "$repodir"/*.repo; do
                [ -r "$f" ] || continue
                awk "$ini_awk" "$f"
            done
        done
        if [ -r "$ROOT/etc/apk/repositories" ]; then
            awk '!/^[[:space:]]*($|#)/ {print $0}' "$ROOT/etc/apk/repositories"
        fi
    } | {
        first_repo=1
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            [ "$first_repo" -eq 0 ] && printf ','
            first_repo=0
            printf '"%s"' "$(json_escape "$line")"
        done
    }
    printf ']'
}

emit_capabilities() {
    init_sys="$1"
    net_bin="none"; net_st="not_supported_on_os"; net_fb="false"
    if [ "$DISABLE_BIN" != "1" ] && command -v ss >/dev/null 2>&1; then
        net_bin="ss"; net_st="supported"
    elif [ "$DISABLE_BIN" != "1" ] && command -v netstat >/dev/null 2>&1; then
        net_bin="netstat"; net_st="supported"; net_fb="true"
    elif [ -r "$ROOT/proc/net/tcp" ]; then
        net_bin="/proc/net/tcp"; net_st="supported"; net_fb="true"
    fi

    fw_bin=""; fw_st="not_supported_on_os"; fw_fb="false"
    if [ "$DISABLE_BIN" != "1" ] && command -v nft >/dev/null 2>&1; then
        fw_bin="nft"; fw_st="supported"
    elif [ "$DISABLE_BIN" != "1" ] && command -v iptables >/dev/null 2>&1; then
        fw_bin="iptables"; fw_st="supported"; fw_fb="true"
    fi

    sd_bin=""; sd_st="not_supported_on_os"
    if [ "$DISABLE_BIN" != "1" ] && [ "$init_sys" = "systemd" ] && command -v systemctl >/dev/null 2>&1; then
        sd_bin="systemctl"; sd_st="supported"
    fi

    mac_bin=""; mac_st="not_supported_on_os"
    if [ "$DISABLE_BIN" != "1" ] && command -v aa-status >/dev/null 2>&1; then
        mac_bin="aa-status"; mac_st="supported"
    elif [ "$DISABLE_BIN" != "1" ] && command -v getenforce >/dev/null 2>&1; then
        mac_bin="getenforce"; mac_st="supported"
    fi

    pm_bin=""; pm_st="not_supported_on_os"
    if [ -r "$ROOT/var/lib/dpkg/status" ]; then
        pm_bin="/var/lib/dpkg/status"; pm_st="supported"
    elif [ -r "$ROOT/lib/apk/db/installed" ]; then
        pm_bin="/lib/apk/db/installed"; pm_st="supported"
    elif [ "$DISABLE_BIN" != "1" ] && command -v rpm >/dev/null 2>&1; then
        pm_bin="rpm"; pm_st="supported"
    elif [ "$DISABLE_BIN" != "1" ] && command -v pkg >/dev/null 2>&1; then
        pm_bin="pkg"; pm_st="supported"
    elif [ "$DISABLE_BIN" != "1" ] && command -v pkginfo >/dev/null 2>&1; then
        pm_bin="pkginfo"; pm_st="supported"
    fi

    printf '{"network_inspector":{"status":"%s","binary":"%s","fallback_used":%s},"firewall_inspector":{"status":"%s","binary":"%s","fallback_used":%s},"systemd_security":{"status":"%s","binary":"%s","fallback_used":false},"mac_framework":{"status":"%s","binary":"%s","fallback_used":false},"package_manager":{"status":"%s","binary":"%s","fallback_used":false}}' \
        "$net_st" "$net_bin" "$net_fb" \
        "$fw_st" "$fw_bin" "$fw_fb" \
        "$sd_st" "$sd_bin" \
        "$mac_st" "$mac_bin" \
        "$pm_st" "$pm_bin"
}

HOSTNAME_VAL=$(detect_hostname)
ARCH_VAL=$(detect_arch)
KERNEL_VAL=$(uname -r 2>/dev/null || printf 'unknown')
INIT_VAL=$(detect_init)
detect_os

RAW_MID=""
if [ -s "$ROOT/etc/machine-id" ] && [ -r "$ROOT/etc/machine-id" ]; then
    RAW_MID=$(tr -d ' \r\n' < "$ROOT/etc/machine-id")
fi
if [ -z "$RAW_MID" ] && [ -s "$ROOT/var/lib/dbus/machine-id" ] && [ -r "$ROOT/var/lib/dbus/machine-id" ]; then
    RAW_MID=$(tr -d ' \r\n' < "$ROOT/var/lib/dbus/machine-id")
fi
if [ -z "$RAW_MID" ]; then
    RAW_MID="hostgrid-fallback:$HOSTNAME_VAL"
fi
MACHINE_HASH=$(compute_sha256 "$RAW_MID")
COLLECTED_AT=$(date -u +"%Y-%m-%dT%H:%M:%S.000Z" 2>/dev/null || printf '1970-01-01T00:00:00.000Z')

printf '{"hostname":"%s","machine_id_hash":"%s","environment":"prod","collected_at":"%s","agent_version":"agentless-posix-2.0","connectivity_mode":"agentless","probe":{"os_family":"%s","os_name":"%s","os_version":"%s","kernel_version":"%s","arch":"%s","init_system":"%s","capabilities":' \
    "$(json_escape "$HOSTNAME_VAL")" \
    "$MACHINE_HASH" \
    "$COLLECTED_AT" \
    "$(json_escape "$OS_FAMILY")" \
    "$(json_escape "$OS_NAME")" \
    "$(json_escape "$OS_VERSION")" \
    "$(json_escape "$KERNEL_VAL")" \
    "$ARCH_VAL" \
    "$INIT_VAL"
emit_capabilities "$INIT_VAL"
printf '},"packages":'
emit_packages
printf ',"network":{"listening_sockets":'
emit_sockets
printf '},"services":'
emit_services "$INIT_VAL"
printf ',"sysctl":'
emit_sysctl
printf ',"repos":{"access_ok":null,"configured_sources":'
emit_repo_sources
printf ',"check_detail":"agentless_readonly"},"lynis":{"executed":false,"report_dat":""}}\n'
