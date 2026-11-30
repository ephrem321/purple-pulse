from __future__ import annotations

from pathlib import Path

import pytest

from src.audit_ledger import AuditLedger
from src.red_simulator import RedSimulator, load_fixture
from src.scope_guard import ScopeGuard

ROOT = Path(__file__).resolve().parent.parent
SCOPE_FILE = ROOT / "config" / "scope.json"


@pytest.fixture
def ledger(tmp_path):
    return AuditLedger(tmp_path / "audit_ledger.jsonl")


@pytest.fixture
def guard(ledger):
    return ScopeGuard.from_file(SCOPE_FILE, ledger=ledger, run_id="test-run")


@pytest.fixture
def simulator(guard):
    return RedSimulator(guard)


@pytest.fixture
def attack_events():
    return load_fixture(ROOT / "fixtures" / "attack_telemetry.jsonl")


@pytest.fixture
def benign_events():
    return load_fixture(ROOT / "fixtures" / "benign_telemetry.jsonl")
