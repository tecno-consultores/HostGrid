# SPDX-License-Identifier: GPL-3.0-only
"""Property-based invariant tests (Hypothesis, QA-11X L14) for pure security/domain engines."""

from __future__ import annotations

import ipaddress
import re
from uuid import UUID

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.core.rate_limit import SlidingWindowRateLimiter, _sanitize_ip_candidate
from app.core.syslog_sink import SyslogSiemSink
from app.schemas.common import sanitize_multiline, sanitize_single_line
from app.services.cve.versioning import compare_distro_versions, is_version_vulnerable
from app.services.normalizer.scoring import (
    NormalizedFinding,
    ScoringContext,
    compute_fingerprint,
    score_finding,
)
from app.services.patching.governance import build_canary_waves, should_trigger_rollback
from app.services.patching.models import CanaryPolicy, SafeModeThreshold, WaveHealthReport

_VERSION_SEG = st.from_regex(r"[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3})?(-[0-9]{1,2})?", fullmatch=True)
_CTRL_SINGLE = st.sampled_from([chr(c) for c in (*range(0x00, 0x20), 0x7F)])
_CTRL_MULTI_BAD = st.sampled_from(
    [chr(c) for c in (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F)]
)
_PRINTABLE_TEXT = st.text(
    alphabet=st.characters(min_codepoint=0x20, max_codepoint=0x024F, exclude_characters="\x7f"),
    max_size=64,
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


@settings(max_examples=40, deadline=None)
@given(a=_VERSION_SEG, b=_VERSION_SEG)
def test_versioning_reflexivity_antisymmetry_and_fixed_boundary(a: str, b: str) -> None:
    """compare_distro_versions is reflexive/antisymmetric and fixed version is non-vulnerable."""
    assert compare_distro_versions(a, a) == 0
    assert compare_distro_versions(a, b) == -compare_distro_versions(b, a)
    assert is_version_vulnerable(a, None) is True
    assert is_version_vulnerable(a, a) is False
    assert is_version_vulnerable(a, f"<{b}") == (compare_distro_versions(a, b) < 0)


@settings(max_examples=40, deadline=None)
@given(
    e1=st.integers(min_value=0, max_value=10),
    e2=st.integers(min_value=0, max_value=10),
    base=_VERSION_SEG,
)
def test_versioning_epoch_and_tilde_ordering(e1: int, e2: int, base: str) -> None:
    """Higher epoch always wins and tilde prerelease always sorts before release."""
    v1 = f"{e1}:{base}"
    v2 = f"{e2}:{base}"
    expected = 0 if e1 == e2 else (-1 if e1 < e2 else 1)
    assert compare_distro_versions(v1, v2) == expected
    assert compare_distro_versions(f"{base}~rc1", base) == -1


@settings(max_examples=40, deadline=None)
@given(
    count=st.integers(min_value=1, max_value=40),
    canary_pct=st.integers(min_value=1, max_value=100),
    extra_pct=st.integers(min_value=0, max_value=100),
)
def test_governance_canary_waves_partition_order_and_uniqueness(
    count: int,
    canary_pct: int,
    extra_pct: int,
) -> None:
    """build_canary_waves partitions all hosts exactly once in order with wave 1 canary."""
    max_pct = min(100, canary_pct + extra_pct)
    host_ids = [UUID(int=i + 1) for i in range(count)]
    waves = build_canary_waves(
        host_ids,
        CanaryPolicy(canary_percent=canary_pct, max_wave_percent=max_pct),
    )
    assert waves[0].is_canary is True
    assert all(not w.is_canary for w in waves[1:])
    assert [w.wave_number for w in waves] == list(range(1, len(waves) + 1))
    flattened = [hid for w in waves for hid in w.host_ids]
    assert flattened == host_ids


@settings(max_examples=40, deadline=None)
@given(
    healthy=st.integers(min_value=0, max_value=50),
    failed=st.integers(min_value=0, max_value=50),
    unreachable=st.integers(min_value=0, max_value=50),
    max_failed=st.integers(min_value=0, max_value=20),
    enabled=st.booleans(),
    rollback_unreach=st.booleans(),
)
def test_governance_safe_mode_rollback_invariants(
    healthy: int,
    failed: int,
    unreachable: int,
    max_failed: int,
    enabled: bool,
    rollback_unreach: bool,
) -> None:
    """should_trigger_rollback respects disabled bypass and exact failure/unreachable thresholds."""
    report = WaveHealthReport(
        healthy_hosts=healthy, failed_hosts=failed, unreachable_hosts=unreachable
    )
    threshold = SafeModeThreshold(
        enabled=enabled,
        max_failed_hosts=max_failed,
        rollback_on_unreachable=rollback_unreach,
    )
    expected = enabled and (failed > max_failed or (rollback_unreach and unreachable > 0))
    assert should_trigger_rollback(report, threshold) is expected


@settings(max_examples=40, deadline=None)
@given(
    base_sev=st.sampled_from(["critical", "high", "medium", "low", "info"]),
    exposed=st.booleans(),
    loopback=st.booleans(),
    rule_id=_PRINTABLE_TEXT,
    target_key=_PRINTABLE_TEXT,
)
def test_scoring_bounds_monotonicity_and_fingerprint_determinism(
    base_sev: str,
    exposed: bool,
    loopback: bool,
    rule_id: str,
    target_key: str,
) -> None:
    """Contextual scores always clamp to [0, 100] and EOL/prod modifiers never decrease risk."""
    fp1 = compute_fingerprint("cve_engine", "cve", rule_id, target_key)
    fp2 = compute_fingerprint("cve_engine", "cve", rule_id, target_key)
    assert fp1 == fp2 and _HEX64_RE.match(fp1) is not None

    finding = NormalizedFinding(
        fingerprint=fp1,
        rule_id=rule_id or "R1",
        source_tool="cve_engine",
        category="cve",
        base_severity=base_sev,
        confidence="high",
        title="t",
        description="d",
        evidence={},
        remediation="r",
        exposed_wildcard=exposed,
        loopback_only=(loopback and not exposed),
    )
    s_dev = score_finding(finding, ScoringContext(is_eol=False, environment="dev"))
    s_prod = score_finding(finding, ScoringContext(is_eol=False, environment="prod"))
    s_eol = score_finding(finding, ScoringContext(is_eol=True, environment="dev"))
    assert 0.0 <= s_dev.contextual_score <= 100.0
    assert 0.0 <= s_prod.contextual_score <= 100.0
    assert 0.0 <= s_eol.contextual_score <= 100.0
    assert s_prod.contextual_score >= s_dev.contextual_score
    assert s_eol.contextual_score >= s_dev.contextual_score


@settings(max_examples=40, deadline=None)
@given(
    max_req=st.integers(min_value=1, max_value=15),
    burst=st.integers(min_value=1, max_value=25),
    ipv4_int=st.integers(min_value=0, max_value=(2**32) - 1),
)
def test_rate_limit_budget_and_ipv4_mapped_unwrapping(
    max_req: int,
    burst: int,
    ipv4_int: int,
) -> None:
    """SlidingWindowRateLimiter admits exact budget and ::ffff: IPv4 unwraps canonically."""
    now = [1000.0]
    limiter = SlidingWindowRateLimiter(
        max_requests=max_req, window_seconds=60, clock=lambda: now[0]
    )
    outcomes = [limiter.check("bucket-1") for _ in range(burst)]
    allowed = [ok for ok, _ in outcomes if ok]
    blocked = [retry for ok, retry in outcomes if not ok]
    assert len(allowed) == min(max_req, burst)
    assert all(r >= 1 for r in blocked)
    now[0] += 61.0
    assert limiter.check("bucket-1") == (True, 0)

    v4 = str(ipaddress.IPv4Address(ipv4_int))
    assert _sanitize_ip_candidate(f"::ffff:{v4}") == v4


@settings(max_examples=40, deadline=None)
@given(
    prefix=_PRINTABLE_TEXT,
    suffix=_PRINTABLE_TEXT,
    bad_single=_CTRL_SINGLE,
    bad_multi=_CTRL_MULTI_BAD,
)
def test_schema_sanitizers_idempotence_and_control_char_rejection(
    prefix: str,
    suffix: str,
    bad_single: str,
    bad_multi: str,
) -> None:
    """Single-line and multiline sanitizers are NFKC-idempotent and always reject controls."""
    cleaned_s = sanitize_single_line(prefix)
    assert sanitize_single_line(cleaned_s) == cleaned_s
    cleaned_m = sanitize_multiline(f"{prefix}\n\t{suffix}")
    assert sanitize_multiline(cleaned_m) == cleaned_m

    with pytest.raises(ValueError, match="Control characters"):
        sanitize_single_line(f"{prefix}{bad_single}{suffix}")
    with pytest.raises(ValueError, match="Disallowed control"):
        sanitize_multiline(f"{prefix}{bad_multi}{suffix}")


@settings(max_examples=40, deadline=None)
@given(
    severity=st.integers(min_value=-10, max_value=20),
    facility=st.integers(min_value=-5, max_value=40),
    msgid=st.text(max_size=48),
    message=st.text(max_size=5000),
)
def test_syslog_format_rfc5424_utf8_size_and_single_line_invariants(
    severity: int,
    facility: int,
    msgid: str,
    message: str,
) -> None:
    """format_rfc5424 always emits <= 4096 bytes of valid single-line UTF-8 RFC 5424."""
    sink = SyslogSiemSink()
    out = sink.format_rfc5424(severity=severity, msgid=msgid, message=message, facility=facility)
    assert len(out) <= 4096
    decoded = out.decode("utf-8")
    assert "\n" not in decoded and "\r" not in decoded
    assert decoded.startswith("<") and ">1 " in decoded
