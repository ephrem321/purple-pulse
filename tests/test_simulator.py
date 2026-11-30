from __future__ import annotations

import base64
import json
import socket
from pathlib import Path

import pytest

from src.red_simulator import (
    SCENARIOS, FixtureError, RedSimulator, ScenarioError, encoded_marker_payload, load_fixture, write_fixture,
)
from src.scope_guard import ScopeViolationError
from tests.conftest import ROOT

EXPECTED_TECHNIQUES = {
    "execution_encoded_powershell": {"T1059.001"},
    "exfil_nonstandard_port": {"T1041"},
    "persistence_run_key": {"T1547.001"},
    "persistence_scheduled_task": {"T1053.005"},
    "defense_evasion_log_clear": {"T1070.001"},
    "ingress_tool_transfer": {"T1105"},
    "full_chain": {"T1059.001", "T1041", "T1547.001", "T1053.005", "T1070.001", "T1105"},
}


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_scenarios_emit_mapped_attack_events(simulator, scenario):
    events = simulator.simulate(scenario, "127.0.0.1")
    assert events
    assert {e.technique_id for e in events} == EXPECTED_TECHNIQUES[scenario]
    assert all(e.label == "attack" and e.tactic and e.scenario == scenario for e in events)
    assert all(e.host == "127.0.0.1" for e in events)
    assert len({e.event_id for e in events}) == len(events)


def test_full_chain_covers_all_event_types_except_none_missing(simulator):
    types = {e.event_type for e in simulator.simulate("full_chain", "127.0.0.1")}
    assert types == {"process_creation", "network_connection", "file_event", "registry_event"}


def test_simulation_is_deterministic_and_seed_sensitive(simulator, guard):
    a = simulator.simulate("full_chain", "127.0.0.1")
    b = RedSimulator(guard).simulate("full_chain", "127.0.0.1")
    assert a == b
    c = RedSimulator(guard, seed=99).simulate("full_chain", "127.0.0.1")
    assert [e.event_id for e in a] != [e.event_id for e in c]


def test_timestamps_are_ordered_utc(simulator):
    stamps = [e.timestamp for e in simulator.simulate("full_chain", "127.0.0.1")]
    assert stamps == sorted(stamps) and all(s.endswith("Z") for s in stamps)


def test_out_of_scope_target_produces_nothing_and_fails_closed(simulator, ledger):
    with pytest.raises(ScopeViolationError):
        simulator.simulate("full_chain", "8.8.8.8")
    with pytest.raises(ScopeViolationError):
        simulator.benign_baseline("example.com")
    with pytest.raises(ScopeViolationError):
        simulator.replay(ROOT / "fixtures" / "attack_telemetry.jsonl", "10.10.9.9")
    assert [e["event_type"] for e in ledger.read_entries()] == ["scope_violation"] * 3


def test_unknown_scenario(simulator):
    with pytest.raises(ScenarioError):
        simulator.simulate("ransomware_deployment", "127.0.0.1")


def test_simulator_opens_no_sockets(simulator, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("simulator must never touch the network")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    assert simulator.simulate("full_chain", "localhost")
    assert simulator.benign_baseline("localhost")


def test_simulated_destinations_use_reserved_documentation_ranges(simulator):
    for e in simulator.simulate("full_chain", "127.0.0.1"):
        if e.dest_ip:
            assert e.dest_ip.startswith("203.0.113.")
    for e in simulator.benign_baseline("127.0.0.1"):
        if e.dest_ip:
            assert e.dest_ip.startswith(("198.51.100.", "10.10.0."))


def test_encoded_payload_is_an_inert_marker():
    decoded = base64.b64decode(encoded_marker_payload()).decode("utf-16-le")
    assert decoded == "Write-Output 'purple-pulse simulation marker'"


def test_benign_baseline_shape(simulator):
    events = simulator.benign_baseline("127.0.0.1", 40)
    assert len(events) == 40 and all(e.label == "benign" and e.technique_id is None for e in events)
    assert {e.event_type for e in events} == {"process_creation", "network_connection", "file_event", "registry_event"}
    with pytest.raises(ValueError):
        simulator.benign_baseline("127.0.0.1", 0)


# ------------------------------------------------------------------ fixtures
def test_replay_matches_fixture_exactly(simulator, attack_events):
    assert simulator.replay(ROOT / "fixtures" / "attack_telemetry.jsonl", "127.0.0.1") == attack_events


def test_committed_fixtures_match_generator(simulator, attack_events, benign_events):
    """If the simulator changes, fixtures must be regenerated (`main.py --lab-mode --write-fixtures fixtures`)."""
    assert simulator.simulate("full_chain", "127.0.0.1") == attack_events
    assert simulator.benign_baseline("127.0.0.1", 40) == benign_events


def test_write_and_load_round_trip(simulator, tmp_path):
    events = simulator.simulate("full_chain", "127.0.0.1")
    path = tmp_path / "nested" / "t.jsonl"
    assert write_fixture(events, path) == len(events)
    assert load_fixture(path) == events


@pytest.mark.parametrize("content,match", [
    ("", "empty"),
    ("{broken\n", "t.jsonl:1"),
    ('{"event_id": "x"}\n', "t.jsonl:1"),
    ('[1, 2]\n', "t.jsonl:1"),
])
def test_malformed_fixtures_fail_loudly(tmp_path, content, match):
    p = tmp_path / "t.jsonl"
    p.write_text(content)
    with pytest.raises(FixtureError, match=match):
        load_fixture(p)


def test_missing_fixture(tmp_path):
    with pytest.raises(FixtureError, match="not found"):
        load_fixture(tmp_path / "missing.jsonl")


def test_fixture_with_unknown_field_rejected(tmp_path, attack_events):
    rec = attack_events[0].to_dict()
    rec["unexpected"] = 1
    p = tmp_path / "t.jsonl"
    p.write_text(json.dumps(rec) + "\n")
    with pytest.raises(FixtureError, match="unknown"):
        load_fixture(p)
