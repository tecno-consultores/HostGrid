# SPDX-License-Identifier: GPL-3.0-only
"""Canonical OS advisory ecosystem key resolution (acyclic leaf shared by parsers and matcher)."""

from __future__ import annotations

from app.services.eol.detector import normalize_os_version_key

ECOSYSTEM_FAMILY_ALIASES: dict[str, str] = {
    "redhat": "rhel",
    "red hat": "rhel",
    "sles": "suse",
    "opensuse": "suse",
}

ECOSYSTEM_PREFIX: dict[str, str] = {
    "debian": "Debian",
    "ubuntu": "Ubuntu",
    "rhel": "RedHat",
    "centos": "CentOS",
    "alpine": "Alpine",
    "suse": "SUSE",
    "rocky": "Rocky",
    "almalinux": "AlmaLinux",
}


def resolve_ecosystem(os_family: str, os_version: str) -> str:
    """Build canonical advisory ecosystem key such as Debian:12, Ubuntu:22.04, or RedHat:9."""
    raw_family = os_family.strip().lower()
    family = ECOSYSTEM_FAMILY_ALIASES.get(raw_family, raw_family)
    prefix = ECOSYSTEM_PREFIX.get(family, family.title())
    version = normalize_os_version_key(family, os_version)
    return f"{prefix}:{version}"
