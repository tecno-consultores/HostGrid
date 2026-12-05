"""Native host network, sysctl, and service posture analyzers."""

from __future__ import annotations

from app.schemas.snapshot import ListeningSocket, NetworkPayload, ServiceItem
from app.services.normalizer.scoring import NormalizedFinding, compute_fingerprint

WILDCARD_ADDRS: frozenset[str] = frozenset({"0.0.0.0", "::", "*", "[::]"})  # noqa: S104
LOOPBACK_ADDRS: frozenset[str] = frozenset({"127.0.0.1", "::1", "[::1]"})

UNENCRYPTED_PORTS: dict[int, str] = {
    21: "FTP sin cifrado",
    23: "Telnet sin cifrado",
    513: "rlogin sin cifrado",
    514: "rsh sin cifrado",
}

SENSITIVE_WILDCARD_PORTS: dict[int, str] = {
    2375: "Docker daemon TCP sin TLS",
    3306: "MySQL/MariaDB expuesto en todas las interfaces",
    5432: "PostgreSQL expuesto en todas las interfaces",
    6379: "Redis/KeyDB expuesto en todas las interfaces",
    9200: "Elasticsearch expuesto en todas las interfaces",
    27017: "MongoDB expuesto en todas las interfaces",
}

INSECURE_SYSCTL_CHECKS: tuple[tuple[str, frozenset[str], str, str, str], ...] = (
    (
        "net.ipv4.ip_forward",
        frozenset({"1"}),
        "medium",
        "IPv4 packet forwarding habilitado",
        "Deshabilitar net.ipv4.ip_forward=0 si el host no actúa como router o nodo contenedor.",
    ),
    (
        "kernel.kptr_restrict",
        frozenset({"0"}),
        "medium",
        "Punteros del kernel expuestos (kernel.kptr_restrict=0)",
        "Configurar kernel.kptr_restrict=2 en /etc/sysctl.d/99-hardening.conf.",
    ),
    (
        "kernel.randomize_va_space",
        frozenset({"0"}),
        "high",
        "ASLR deshabilitado en kernel (kernel.randomize_va_space=0)",
        "Habilitar ASLR completo configurando kernel.randomize_va_space=2.",
    ),
    (
        "net.ipv4.conf.all.accept_redirects",
        frozenset({"1"}),
        "medium",
        "ICMP redirects entrantes permitidos (net.ipv4.conf.all.accept_redirects=1)",
        "Configurar net.ipv4.conf.all.accept_redirects=0 para mitigar desvío de rutas ICMP.",
    ),
    (
        "net.ipv4.conf.all.send_redirects",
        frozenset({"1"}),
        "low",
        "ICMP redirects salientes permitidos (net.ipv4.conf.all.send_redirects=1)",
        "Configurar net.ipv4.conf.all.send_redirects=0 en hosts que no enrutan tráfico.",
    ),
    (
        "net.ipv4.conf.all.rp_filter",
        frozenset({"0"}),
        "medium",
        "Reverse Path Filtering deshabilitado (net.ipv4.conf.all.rp_filter=0)",
        "Configurar net.ipv4.conf.all.rp_filter=1 para mitigar spoofing IP.",
    ),
    (
        "net.ipv4.tcp_syncookies",
        frozenset({"0"}),
        "high",
        "Protección TCP SYN cookies deshabilitada (net.ipv4.tcp_syncookies=0)",
        "Habilitar net.ipv4.tcp_syncookies=1 para mitigar inundaciones SYN.",
    ),
    (
        "fs.suid_dumpable",
        frozenset({"1", "2"}),
        "medium",
        "Core dumps habilitados para binarios SUID (fs.suid_dumpable!=0)",
        "Configurar fs.suid_dumpable=0 para evitar fuga de secretos en volcados de memoria.",
    ),
    (
        "fs.protected_symlinks",
        frozenset({"0"}),
        "medium",
        "Protección de symlinks deshabilitada (fs.protected_symlinks=0)",
        "Configurar fs.protected_symlinks=1 para mitigar ataques TOCTOU en /tmp.",
    ),
    (
        "fs.protected_hardlinks",
        frozenset({"0"}),
        "medium",
        "Protección de hardlinks deshabilitada (fs.protected_hardlinks=0)",
        "Configurar fs.protected_hardlinks=1 para impedir enlaces duros a archivos ajenos.",
    ),
)

INSECURE_SSH_CHECKS: tuple[tuple[str, str, frozenset[str], str, str, str], ...] = (
    (
        "ssh.PermitRootLogin",
        "SSH_PERMIT_ROOT_LOGIN",
        frozenset({"yes"}),
        "high",
        "SSH permite acceso directo como root (PermitRootLogin yes)",
        "Configurar PermitRootLogin no en /etc/ssh/sshd_config y recargar sshd.",
    ),
    (
        "ssh.PasswordAuthentication",
        "SSH_PASSWORD_AUTHENTICATION",
        frozenset({"yes"}),
        "medium",
        "SSH permite autenticación por contraseña (PasswordAuthentication yes)",
        "Deshabilitar PasswordAuthentication no y exigir llaves públicas o MFA/certificados SSH.",
    ),
)

INSECURE_SERVICES: dict[str, tuple[str, str]] = {
    "telnetd": ("Demonio Telnet sin cifrado activo", "high"),
    "telnet": ("Servicio Telnet sin cifrado activo", "high"),
    "vsftpd": ("Servidor FTP heredado activo (vsftpd)", "medium"),
    "rshd": ("Demonio rsh sin cifrado activo", "high"),
    "rsh": ("Servicio rsh sin cifrado activo", "high"),
    "tftpd": ("Servidor TFTP sin autenticación activo", "medium"),
    "tftp": ("Servicio TFTP sin autenticación activo", "medium"),
    "rlogind": ("Demonio rlogin sin cifrado activo", "high"),
    "rexecd": ("Demonio rexec sin cifrado activo", "high"),
}

_ACTIVE_SERVICE_STATES = frozenset({"running", "active", "enabled", "started"})


def is_wildcard_address(addr: str) -> bool:
    """Return True if bind address listens on all interfaces."""
    return addr.strip().lower() in WILDCARD_ADDRS


def is_loopback_address(addr: str) -> bool:
    """Return True if bind address is restricted to local loopback."""
    return addr.strip().lower() in LOOPBACK_ADDRS


def _analyze_single_socket(sock: ListeningSocket) -> NormalizedFinding | None:
    target = f"{sock.local_addr}:{sock.port}"
    wildcard = is_wildcard_address(sock.local_addr)
    loopback = is_loopback_address(sock.local_addr)

    if sock.port in UNENCRYPTED_PORTS:
        label = UNENCRYPTED_PORTS[sock.port]
        return NormalizedFinding(
            fingerprint=compute_fingerprint("native_net", "network", "UNENCRYPTED_BIND", target),
            rule_id="UNENCRYPTED_BIND",
            source_tool="native_net",
            category="network",
            base_severity="high",
            confidence="high",
            title=f"Puerto sin cifrado escuchando: {label} ({target})",
            description=f"El proceso '{sock.process or 'desconocido'}' escucha en {target}.",
            evidence=sock.model_dump(),
            remediation=f"Deshabilitar {label} y migrar a alternativa cifrada (SSH/TLS).",
            reference_ids=["CWE-319"],
            exposed_wildcard=wildcard,
            loopback_only=loopback,
            exposed_ports=[target] if wildcard else [],
        )

    if wildcard and sock.port in SENSITIVE_WILDCARD_PORTS:
        label = SENSITIVE_WILDCARD_PORTS[sock.port]
        return NormalizedFinding(
            fingerprint=compute_fingerprint("native_net", "network", "SENSITIVE_WILDCARD", target),
            rule_id="SENSITIVE_WILDCARD",
            source_tool="native_net",
            category="network",
            base_severity="high",
            confidence="high",
            title=f"Servicio sensible expuesto en wildcard: {label} ({target})",
            description=f"Servicio '{sock.process or 'desconocido'}' enlazado a {target}.",
            evidence=sock.model_dump(),
            remediation="Restringir el enlace a 127.0.0.1 o red privada dedicada con firewall.",
            reference_ids=["CWE-284"],
            exposed_wildcard=True,
            exposed_ports=[target],
        )
    return None


def analyze_network(network: NetworkPayload) -> list[NormalizedFinding]:
    """Analyze listening sockets collected by native network probe."""
    findings: list[NormalizedFinding] = []
    for sock in network.listening_sockets:
        item = _analyze_single_socket(sock)
        if item is not None:
            findings.append(item)
    return findings


def _analyze_ssh_directives(sysctl: dict[str, str]) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for key, rule_id, bad_vals, severity, title, remediation in INSECURE_SSH_CHECKS:
        raw = sysctl.get(key)
        if raw is None or raw.strip().lower() not in bad_vals:
            continue
        findings.append(
            NormalizedFinding(
                fingerprint=compute_fingerprint("native_ssh", "hardening", rule_id, key),
                rule_id=rule_id,
                source_tool="native_ssh",
                category="hardening",
                base_severity=severity,
                confidence="high",
                title=title,
                description=f"Directiva SSH {key}={raw.strip()} expone acceso administrativo.",
                evidence={"directive": key, "value": raw.strip()},
                remediation=remediation,
                reference_ids=["CIS-SSH", f"SSH:{key}"],
            )
        )
    return findings


def analyze_sysctl(sysctl: dict[str, str]) -> list[NormalizedFinding]:
    """Analyze collected kernel sysctl posture parameters and SSH directives."""
    findings: list[NormalizedFinding] = []
    for key, bad_vals, severity, title, remediation in INSECURE_SYSCTL_CHECKS:
        current = sysctl.get(key)
        if current is None or current.strip() not in bad_vals:
            continue
        rule_id = f"SYSCTL_{key.upper().replace('.', '_')}"
        findings.append(
            NormalizedFinding(
                fingerprint=compute_fingerprint("native_sysctl", "hardening", rule_id, key),
                rule_id=rule_id,
                source_tool="native_sysctl",
                category="hardening",
                base_severity=severity,
                confidence="high",
                title=title,
                description=f"Parámetro sysctl {key}={current.strip()} reduce el endurecimiento.",
                evidence={"parameter": key, "value": current.strip()},
                remediation=remediation,
                reference_ids=[f"SYSCTL:{key}"],
            )
        )
    findings.extend(_analyze_ssh_directives(sysctl))
    return findings


def _normalize_service_key(name: str) -> str:
    cleaned = name.strip().lower()
    for suffix in (".service", ".socket", ".daemon"):
        if cleaned.endswith(suffix):
            return cleaned[: -len(suffix)]
    return cleaned


def analyze_services(services: list[ServiceItem]) -> list[NormalizedFinding]:
    """Detect active legacy insecure system daemons from init service inventory."""
    findings: list[NormalizedFinding] = []
    for svc in services:
        if svc.state.strip().lower() not in _ACTIVE_SERVICE_STATES:
            continue
        svc_key = _normalize_service_key(svc.name)
        meta = INSECURE_SERVICES.get(svc_key)
        if meta is None:
            continue
        title, severity = meta
        rule_id = f"INSECURE_SERVICE_{svc_key.upper()}"
        findings.append(
            NormalizedFinding(
                fingerprint=compute_fingerprint("native_systemd", "hardening", rule_id, svc_key),
                rule_id=rule_id,
                source_tool="native_systemd",
                category="hardening",
                base_severity=severity,
                confidence="high",
                title=f"{title} ({svc.name})",
                description=(
                    f"El servicio heredado inseguro '{svc.name}' figura '{svc.state}' "
                    f"bajo {svc.init_system}."
                ),
                evidence=svc.model_dump(),
                remediation=f"Detener y deshabilitar '{svc.name}' y migrar a protocolos cifrados.",
                reference_ids=["CWE-319"],
            )
        )
    return findings
