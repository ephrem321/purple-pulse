from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace
from datetime import date

import pytest
import yaml

from src.audit_ledger import AuditLedger
from src.blue_detector import RULES, BlueDetector
from src.engine import PurplePulseEngine, telemetry_digest
from src.red_simulator import RedSimulator, write_fixture
from src.scope_guard import LabModeRequiredError, ScopeGuard, ScopeViolationError
from tests.conftest import ROOT, SCOPE_FILE

ATTACK_FIXTURE = ROOT / "fixtures" / "attack_telemetry.jsonl"
BENIGN_FIXTURE = ROOT / "fixtures" / "benign_telemetry.jsonl"


@pytest.fixture
def engine(guard, ledger):
    return PurplePulseEngine(guard, ledger, "test-run", rule_date=date(2026, 1, 15))


def _types(ledger):
    return [e["event_type"] for e in ledger.read_entries()]


# ---------------------------------------------------------------- full loop
def test_full_chain_closed_loop(engine, ledger, tmp_path):
    out = tmp_path / "out"
    result = engine.run_simulation("127.0.0.1", lab_mode=True, scenario="full_chain", output_dir=out)
    assert result.passed
    assert result.metrics["recall"] == 1.0 and result.metrics["false_positives"] == 0
    assert len(result.sigma_rules) == 7 and result.parity_failures == []
    assert all(ev.valid and ev.false_positives == 0 for ev in result.evaluations)

    assert (out / "telemetry.jsonl").is_file() and (out / "alerts.json").is_file() and (out / "report.json").is_file()
    sigma_files = sorted((out / "sigma").glob("*.yml"))
    assert len(sigma_files) == 7
    for f in sigma_files:
        assert yaml.safe_load(f.read_text())["status"] == "experimental"
    report = json.loads((out / "report.json").read_text())
    assert report["detector"]["recall"] == 1.0

    assert _types(ledger)[0] == "run_started"
    assert {"scope_check_passed", "telemetry_generated", "alerts_generated", "sigma_exported",
            "sigma_validated", "run_completed"} <= set(_types(ledger))
    assert ledger.verify_chain().valid


def test_single_technique_scenario_exports_only_matching_rules(engine):
    result = engine.run_simulation("10.10.0.7", lab_mode=True, scenario="persistence_run_key")
    assert [r["tags"][-1] for r in result.sigma_rules] == ["attack.t1547.001"]
    assert result.evaluations[0].false_positives == 0


def test_replay_is_deterministic(guard, ledger):
    digests = []
    for i in range(2):
        eng = PurplePulseEngine(guard, ledger, f"r{i}", rule_date=date(2026, 1, 15))
        res = eng.run_simulation("localhost", lab_mode=True, replay=ATTACK_FIXTURE)
        digests.append((telemetry_digest(res.events), [a.alert_id for a in res.alerts], [r["id"] for r in res.sigma_rules]))
    assert digests[0] == digests[1]


def test_requires_exactly_one_input_mode(engine):
    with pytest.raises(ValueError):
        engine.run_simulation("127.0.0.1", lab_mode=True)
    with pytest.raises(ValueError):
        engine.run_simulation("127.0.0.1", lab_mode=True, scenario="full_chain", replay=ATTACK_FIXTURE)


# ------------------------------------------------------------ fail closed
def test_out_of_scope_target_halts_run_and_is_audited(engine, ledger, tmp_path):
    out = tmp_path / "out"
    with pytest.raises(ScopeViolationError):
        engine.run_simulation("8.8.8.8", lab_mode=True, scenario="full_chain", output_dir=out)
    assert not out.exists()
    assert _types(ledger) == ["run_started", "scope_violation", "run_aborted"]
    assert ledger.read_entries()[1]["payload"]["target"] == "8.8.8.8"
    assert ledger.verify_chain().valid


def test_missing_lab_mode_halts_before_anything_runs(engine, ledger, tmp_path):
    with pytest.raises(LabModeRequiredError):
        engine.run_simulation("127.0.0.1", lab_mode=False, scenario="full_chain", output_dir=tmp_path / "out")
    assert _types(ledger) == ["lab_mode_missing"]
    assert not (tmp_path / "out").exists()


def test_out_of_scope_replay_and_regression_fail_closed(engine, ledger):
    with pytest.raises(ScopeViolationError):
        engine.run_simulation("203.0.113.5", lab_mode=True, replay=ATTACK_FIXTURE)
    with pytest.raises(ScopeViolationError):
        engine.run_regression("example.com", lab_mode=True)
    assert _types(ledger).count("scope_violation") == 2 and _types(ledger).count("run_aborted") == 2


# --------------------------------------------------------------- regression
def test_regression_passes_on_committed_fixtures(engine, ledger):
    result, failures = engine.run_regression("127.0.0.1", lab_mode=True)
    assert failures == [] and result.passed
    assert "regression_completed" in _types(ledger)
    assert ledger.read_entries()[-2]["payload"]["passed"] is True


def test_regression_fails_when_a_detection_is_missing(guard, ledger):
    degraded = BlueDetector(rules=[r for r in RULES if r.rule_id != "PP-005"])
    eng = PurplePulseEngine(guard, ledger, "r", detector=degraded, rule_date=date(2026, 1, 15))
    _, failures = eng.run_regression("127.0.0.1", lab_mode=True)
    assert any("recall" in f for f in failures)


def test_anomaly_alert_cannot_mask_missing_sigma_rule(guard, ledger, tmp_path):
    detector = BlueDetector(rules=[r for r in RULES if r.rule_id != "PP-001"], anomaly_threshold=50)
    engine = PurplePulseEngine(guard, ledger, "anomaly", detector=detector)
    result, failures = engine.run_regression("127.0.0.1", lab_mode=True, output_dir=tmp_path)
    assert result.metrics["recall"] == 1.0
    assert any("exported Sigma recall" in error for error in failures)
    assert not result.passed
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["passed"] is False and report["regression_failures"] == failures


def test_invalid_export_records_a_regression_failure(guard, ledger):
    broken = replace(RULES[0], detection={"selection": {"Image": "test"}, "condition": "missing"})
    detector = BlueDetector(rules=(broken, *RULES[1:]))
    engine = PurplePulseEngine(guard, ledger, "invalid", detector=detector)
    result, failures = engine.run_regression("127.0.0.1", lab_mode=True)
    assert not result.passed
    assert any("undefined selection" in error for error in failures)
    assert ledger.read_entries()[-1]["payload"]["passed"] is False


def test_clashing_event_ids_in_independent_fixtures(engine, attack_events, benign_events, tmp_path):
    benign = tmp_path / "overlapping-ids.jsonl"
    write_fixture([replace(benign_events[0], event_id=attack_events[0].event_id)], benign)
    result, failures = engine.run_regression("127.0.0.1", lab_mode=True, benign_path=benign)
    assert failures == []
    assert result.metrics["false_positives"] == 0


def test_regression_requires_labeled_ground_truth(engine, attack_events, tmp_path):
    attack = tmp_path / "unlabeled.jsonl"
    write_fixture([replace(e, label="unknown") for e in attack_events], attack)
    with pytest.raises(ValueError, match="labeled 'attack'"):
        engine.run_regression("127.0.0.1", lab_mode=True, attack_path=attack)


def test_regression_fails_on_false_positive(engine, attack_events, benign_events, tmp_path):
    noisy = benign_events + [replace(attack_events[0], label="benign")]
    path = tmp_path / "noisy_benign.jsonl"
    write_fixture(noisy, path)
    _, failures = engine.run_regression("127.0.0.1", lab_mode=True, benign_path=path)
    assert any("false positive" in f for f in failures)
    assert any("matched 1 benign" in f for f in failures)


def test_regression_thresholds_are_configurable(guard, ledger, attack_events, benign_events, tmp_path):
    noisy = tmp_path / "noisy.jsonl"
    write_fixture(benign_events + [replace(attack_events[0], label="benign")], noisy)
    eng = PurplePulseEngine(guard, ledger, "r", rule_date=date(2026, 1, 15))
    _, failures = eng.run_regression("127.0.0.1", lab_mode=True, benign_path=noisy, max_false_positives=5)
    assert failures == []   # one false positive is tolerated when the cap allows it


# ---------------------------------------------------------------------- CLI
def _cli(*args, cwd=ROOT):
    return subprocess.run([sys.executable, "main.py", *args], cwd=cwd, capture_output=True, text=True, timeout=120)


def test_cli_end_to_end_and_ledger_verification(tmp_path):
    out = tmp_path / "o"
    run = _cli("--lab-mode", "--target", "127.0.0.1", "--scenario", "full_chain", "--output-dir", str(out))
    assert run.returncode == 0, run.stderr
    assert "recall 100%" in run.stdout and "VERIFIED" in run.stdout
    ok = _cli("--verify-ledger", "--output-dir", str(out))
    assert ok.returncode == 0 and "ledger OK" in ok.stdout

    ledger = out / "audit_ledger.jsonl"
    lines = ledger.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["payload"] = {"tampered": True}
    lines[1] = json.dumps(rec)
    ledger.write_text("\n".join(lines) + "\n")
    bad = _cli("--verify-ledger", "--output-dir", str(out))
    assert bad.returncode == 1 and "TAMPERING" in bad.stderr


def test_cli_refuses_to_append_to_a_corrupt_ledger(tmp_path):
    ledger = tmp_path / "audit_ledger.jsonl"
    ledger.write_text("broken\n")
    result = _cli("--lab-mode", "--run-regression", "--output-dir", str(tmp_path))
    assert result.returncode == 1
    assert "ledger" in result.stderr.lower() and "Traceback" not in result.stderr
    assert ledger.read_text() == "broken\n"


def test_cli_false_positive_failure_in_json_and_exit_code(attack_events, tmp_path):
    benign = tmp_path / "benign.jsonl"
    write_fixture([replace(attack_events[0], label="benign")], benign)
    result = _cli("--lab-mode", "--run-regression", "--benign-fixture", str(benign),
                  "--output-dir", str(tmp_path / "out"), "--json")
    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert report["passed"] is False
    assert any("false positive" in error for error in report["regression_failures"])


@pytest.mark.parametrize("flag,value", [("--min-recall", "nan"), ("--max-false-positives", "-1")])
def test_cli_invalid_regression_thresholds(flag, value, tmp_path):
    result = _cli("--lab-mode", "--run-regression", flag, value, "--output-dir", str(tmp_path))
    assert result.returncode == 2 and "recall" in result.stderr


def test_cli_out_of_scope_exits_3_and_audits(tmp_path):
    out = tmp_path / "o"
    r = _cli("--lab-mode", "--target", "8.8.8.8", "--scenario", "full_chain", "--output-dir", str(out))
    assert r.returncode == 3 and "failed closed" in r.stderr
    assert not (out / "telemetry.jsonl").exists()
    ledger = AuditLedger(out / "audit_ledger.jsonl")
    assert "scope_violation" in [e["event_type"] for e in ledger.read_entries()] and ledger.verify_chain().valid


def test_cli_requires_lab_mode(tmp_path):
    r = _cli("--target", "127.0.0.1", "--scenario", "full_chain", "--output-dir", str(tmp_path / "o"))
    assert r.returncode == 3 and "--lab-mode" in r.stderr


def test_cli_regression_and_list(tmp_path):
    r = _cli("--lab-mode", "--run-regression", "--output-dir", str(tmp_path / "o"))
    assert r.returncode == 0 and "regression: PASSED" in r.stdout
    listing = _cli("--list-scenarios")
    assert listing.returncode == 0 and "full_chain" in listing.stdout


def test_cli_usage_errors(tmp_path):
    assert _cli("--lab-mode", "--scenario", "full_chain").returncode == 2           # missing --target
    assert _cli("--lab-mode", "--target", "127.0.0.1").returncode == 2              # no action
    assert _cli("--lab-mode", "--scenario", "bogus", "--target", "127.0.0.1").returncode == 2
    missing = _cli("--lab-mode", "--target", "127.0.0.1", "--replay", str(tmp_path / "none.jsonl"),
                   "--output-dir", str(tmp_path / "o"))
    assert missing.returncode == 2 and "not found" in missing.stderr


def test_cli_rejects_unsafe_scope_file(tmp_path):
    bad = tmp_path / "scope.json"
    bad.write_text(json.dumps({"allowed_networks": ["8.8.8.0/24"]}))
    r = _cli("--lab-mode", "--target", "8.8.8.8", "--scenario", "full_chain", "--scope-file", str(bad),
             "--output-dir", str(tmp_path / "o"))
    assert r.returncode == 3 and "cannot be allowlisted" in r.stderr


def test_cli_json_output(tmp_path):
    r = _cli("--lab-mode", "--target", "localhost", "--scenario", "persistence_run_key", "--json",
             "--output-dir", str(tmp_path / "o"))
    assert r.returncode == 0
    assert json.loads(r.stdout)["detector"]["recall"] == 1.0
