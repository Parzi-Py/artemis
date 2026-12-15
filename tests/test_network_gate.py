"""Tests for ScopeGuard, NetworkGate, and cadence profiles."""

from __future__ import annotations

import ipaddress

import pytest
from hypothesis import given, strategies as st

from artemis.network_gate import NetworkGate, ScopeGuard, ScopeViolationError, load_profile


def test_load_builtin_profiles() -> None:
    passive = load_profile("passive")
    assert passive.allow_active is False
    low_rate = load_profile("low-rate")
    assert low_rate.nmap_timing == "-T2"
    standard = load_profile("standard")
    assert standard.concurrency >= 5


def test_scope_guard_cidr_and_exclusions() -> None:
    guard = ScopeGuard(authorized=["10.0.0.0/24"], excluded=["10.0.0.50"])
    assert guard.is_ip_allowed("10.0.0.10") is True
    assert guard.is_ip_allowed("10.0.0.50") is False
    assert guard.is_ip_allowed("192.168.1.1") is False


def test_scope_guard_ipv6_and_case_idn() -> None:
    guard = ScopeGuard(
        authorized=["2001:db8::/32", "EXAMPLE.COM"],
        excluded=["2001:db8::1", "admin.example.com"],
    )
    assert guard.is_ip_allowed("2001:db8::2") is True
    assert guard.is_ip_allowed("2001:db8::1") is False
    assert guard.validate_target("example.com", resolve_dns=False) == []
    with pytest.raises(ScopeViolationError):
        guard.validate_target("ADMIN.EXAMPLE.COM", resolve_dns=False)


def test_scope_guard_blocks_disallowed_scheme() -> None:
    guard = ScopeGuard(authorized=["example.com"])
    with pytest.raises(ScopeViolationError):
        guard.validate_url("file:///etc/passwd", resolve_dns=False)


@pytest.mark.asyncio
async def test_network_gate_blocks_active_under_passive_profile() -> None:
    guard = ScopeGuard(authorized=["127.0.0.1"])
    gate = NetworkGate(scope=guard, profile=load_profile("passive"), resolve_dns=False)
    with pytest.raises(ScopeViolationError):
        await gate.http_get("http://127.0.0.1/")


@given(st.ip_addresses(v=4))
def test_hypothesis_excluded_ip_always_blocked(addr: ipaddress.IPv4Address) -> None:
    guard = ScopeGuard(authorized=["0.0.0.0/0"], excluded=[str(addr)])
    assert guard.is_ip_allowed(str(addr)) is False
