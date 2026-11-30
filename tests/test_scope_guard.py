from __future__ import annotations

import json

import pytest

from src.audit_ledger import AuditLedger
from src.scope_guard import (
    LabModeRequiredError, ScopeConfig, ScopeConfigError, ScopeGuard, ScopeViolationError,
)
from tests.conftest import SCOPE_FILE


def _types(ledger):
    return [e["event_type"] for e in ledger.read_entries()]


@pytest.mark.parametrize("target", [
    "127.0.0.1", "localhost", "LOCALHOST", "localhost.", "10.10.0.1", "10.10.0.254",
    "10.10.0.0/24", "10.10.0.128/25", "10.10.0.5/32", "127.0.0.1/32", "::ffff:10.10.0.9", " 10.10.0.7 ",
])
def test_in_scope_targets_are_allowed(guard, target):
    assert guard.is_in_scope(target) is True
    assert guard.check(target)


@pytest.mark.parametrize("target", [
    "8.8.8.8", "1.1.1.1", "10.10.1.1", "10.9.0.1", "192.168.1.10", "172.16.0.1", "203.0.113.5",
    "10.10.0.0/16", "10.0.0.0/8", "0.0.0.0/0", "10.10.0.5/24",       # wider than scope / host bits set
    "example.com", "evil.localhost.example.com", "127.0.0.1.evil.com", "lab-server", "localhost..",
    "http://127.0.0.1", "127.0.0.1:22", "127.0.0.1 ; rm -rf /", "*", "0x7f.0.0.1", "2130706433",
    "::1", "fe80::1", "", "   ", "-", "a" * 300,
])
def test_out_of_scope_targets_fail_closed(guard, target):
    assert guard.is_in_scope(target) is False
    with pytest.raises(ScopeViolationError):
        guard.check(target)


def test_non_string_target_fails_closed(guard):
    with pytest.raises(ScopeViolationError):
        guard.check(None)  # type: ignore[arg-type]
    with pytest.raises(ScopeViolationError):
        guard.check(12345)  # type: ignore[arg-type]


def test_violation_is_typed_and_carries_details(guard):
    with pytest.raises(ScopeViolationError) as info:
        guard.check("8.8.8.8")
    assert info.value.target == "8.8.8.8"
    assert "allowed network" in info.value.reason


def test_violation_writes_tamper_evident_audit_entry(guard, ledger):
    with pytest.raises(ScopeViolationError):
        guard.check("8.8.8.8")
    entries = ledger.read_entries()
    assert [e["event_type"] for e in entries] == ["scope_violation"]
    assert entries[0]["payload"]["target"] == "8.8.8.8"
    assert entries[0]["run_id"] == "test-run"
    assert ledger.verify_chain().valid


def test_allowed_check_is_audited_and_is_in_scope_is_not(guard, ledger):
    assert guard.is_in_scope("127.0.0.1")
    assert _types(ledger) == []
    guard.check("127.0.0.1")
    assert _types(ledger) == ["scope_check_passed"]


def test_hostname_is_normalized_and_never_resolved(guard):
    assert guard.check("LocalHost.") == "localhost"


def test_audit_failure_does_not_mask_violation():
    class BrokenLedger:
        def append(self, *a, **k):
            raise OSError("disk full")

    g = ScopeGuard(ScopeConfig.from_file(SCOPE_FILE), ledger=BrokenLedger(), run_id="r")  # type: ignore[arg-type]
    with pytest.raises(ScopeViolationError):
        g.check("8.8.8.8")
    with pytest.raises(OSError, match="disk full"):
        g.check("127.0.0.1")


# ------------------------------------------------------------------ lab mode
def test_lab_mode_required(guard, ledger):
    with pytest.raises(LabModeRequiredError):
        guard.require_lab_mode(False)
    assert _types(ledger) == ["lab_mode_missing"]


@pytest.mark.parametrize("value", [None, 0, 1, "true", "yes"])
def test_lab_mode_must_be_exactly_true(guard, value):
    with pytest.raises(LabModeRequiredError):
        guard.require_lab_mode(value)  # type: ignore[arg-type]


def test_lab_mode_acknowledged(guard):
    guard.require_lab_mode(True)


# ------------------------------------------------------------------- config
def test_default_scope_file_is_loopback_and_private_only():
    cfg = ScopeConfig.from_file(SCOPE_FILE)
    assert "localhost" in cfg.allowed_hosts
    assert {str(n) for n in cfg.allowed_networks} == {"127.0.0.1/32", "10.10.0.0/24"}


def test_custom_lab_scope_loads(tmp_path):
    p = tmp_path / "scope.json"
    p.write_text(json.dumps({"allowed_hosts": ["win10.lab", "dc01"], "allowed_networks": ["192.168.50.0/24", "fd00::/8"]}))
    g = ScopeGuard.from_file(p)
    assert g.is_in_scope("win10.lab") and g.is_in_scope("192.168.50.77") and g.is_in_scope("fd00::5")
    assert not g.is_in_scope("192.168.51.1")


@pytest.mark.parametrize("data,match", [
    ({"allowed_networks": ["8.8.8.0/24"]}, "outside loopback/private"),
    ({"allowed_networks": ["0.0.0.0/0"]}, "outside loopback/private"),
    ({"allowed_networks": ["203.0.113.0/24"]}, "outside loopback/private"),   # documentation range is not lab space
    ({"allowed_networks": ["10.0.0.0/7"]}, "outside loopback/private"),
    ({"allowed_networks": ["not-a-network"]}, "invalid network"),
    ({"allowed_networks": ["10.10.0.5/24"]}, "invalid network"),
    ({"allowed_hosts": ["example.com"]}, "not a lab hostname"),
    ({"allowed_hosts": ["bad host"]}, "invalid hostname"),
    ({"allowed_hosts": ["localhost..."]}, "invalid hostname"),
    ({"allowed_hosts": [123]}, "must be strings"),
    ({"allowed_hosts": [], "allowed_networks": []}, "allows nothing"),
    ({}, "allows nothing"),
    ({"allowed_hosts": ["localhost"], "extra": 1}, "unknown scope config key"),
    ({"allowed_hosts": "localhost"}, "must be lists"),
])
def test_unsafe_or_malformed_config_is_rejected(tmp_path, data, match):
    p = tmp_path / "scope.json"
    p.write_text(json.dumps(data))
    with pytest.raises(ScopeConfigError, match=match):
        ScopeConfig.from_file(p)


def test_missing_and_corrupt_config_files(tmp_path):
    with pytest.raises(ScopeConfigError, match="not found"):
        ScopeConfig.from_file(tmp_path / "nope.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ScopeConfigError):
        ScopeConfig.from_file(bad)
    bad.write_bytes(b"\xff")
    with pytest.raises(ScopeConfigError):
        ScopeConfig.from_file(bad)
    arr = tmp_path / "arr.json"
    arr.write_text("[]")
    with pytest.raises(ScopeConfigError, match="JSON object"):
        ScopeConfig.from_file(arr)
