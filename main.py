#!/usr/bin/env python3
"""purple-pulse command line interface.

Examples
  python main.py --lab-mode --target 127.0.0.1 --scenario full_chain
  python main.py --lab-mode --target localhost --replay fixtures/attack_telemetry.jsonl
  python main.py --lab-mode --run-regression
  python main.py --verify-ledger
  python main.py --list-scenarios

Exit codes: 0 success | 1 regression/ledger check failed | 2 usage or input error | 3 authorization failure
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import uuid
from datetime import date
from pathlib import Path

from src import __version__
from src.audit_ledger import AuditLedger, LedgerError
from src.engine import (
    DEFAULT_ATTACK_FIXTURE, DEFAULT_BENIGN_FIXTURE, PurplePulseEngine, RunResult, _pct,
)
from src.logging_config import configure_logging
from src.red_simulator import (
    DEFAULT_SEED, FixtureError, RedSimulator, ScenarioError, SCENARIOS, write_fixture,
)
from src.scope_guard import DEFAULT_SCOPE_PATH, ScopeConfigError, ScopeError, ScopeGuard

EXIT_OK, EXIT_CHECK_FAILED, EXIT_USAGE, EXIT_AUTH = 0, 1, 2, 3
logger = logging.getLogger("purple-pulse")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="purple-pulse",
        description="Autonomous Purple-Team & Detection Validation Engine (authorized lab use only).",
        epilog="Only run against systems you are explicitly authorized to test. "
               "Targets must appear in the scope allowlist and --lab-mode must be given.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--target", help="target IP, CIDR or hostname; must be in the scope allowlist")
    p.add_argument("--lab-mode", action="store_true",
                   help="explicit acknowledgment that this run is authorized and confined to an isolated lab")
    p.add_argument("--scope-file", default=str(DEFAULT_SCOPE_PATH), help="scope allowlist JSON (default: config/scope.json)")

    action = p.add_mutually_exclusive_group()
    action.add_argument("--scenario", choices=sorted(SCENARIOS), help="simulate this adversary scenario")
    action.add_argument("--replay", metavar="FIXTURE", help="deterministically replay a JSONL telemetry fixture")
    action.add_argument("--run-regression", action="store_true", help="run the detection regression harness on fixtures")
    action.add_argument("--verify-ledger", action="store_true", help="verify the audit ledger hash chain and exit")
    action.add_argument("--list-scenarios", action="store_true", help="list available scenarios and exit")
    action.add_argument("--write-fixtures", metavar="DIR", help="regenerate attack/benign fixtures into DIR")

    p.add_argument("--seed", type=int, default=DEFAULT_SEED, help="simulator seed (default: %(default)s)")
    p.add_argument("--output-dir", default="output", help="where to write telemetry, alerts, Sigma rules, report")
    p.add_argument("--ledger", help="audit ledger path (default: <output-dir>/audit_ledger.jsonl)")
    p.add_argument("--attack-fixture", default=str(DEFAULT_ATTACK_FIXTURE), help="attack fixture for --run-regression")
    p.add_argument("--benign-fixture", default=str(DEFAULT_BENIGN_FIXTURE), help="benign fixture for validation")
    p.add_argument("--min-recall", type=float, default=1.0, help="regression gate: minimum recall (default: %(default)s)")
    p.add_argument("--max-false-positives", type=int, default=0, help="regression gate (default: %(default)s)")
    p.add_argument("--expected-head", help="with --verify-ledger: anchored head hash to detect tail truncation")
    p.add_argument("--expected-entries", type=int, help="with --verify-ledger: anchored entry count")
    p.add_argument("--run-id", help="override the generated run id")
    p.add_argument("--log-level", default="WARNING", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    p.add_argument("--log-format", default="text", choices=["text", "json"])
    p.add_argument("--json", action="store_true", dest="as_json", help="print the machine-readable report instead of text")
    return p


def _print_result(result: RunResult, ledger_path: Path, failures: list[str] | None = None) -> None:
    m = result.metrics
    print(f"purple-pulse run {result.run_id}")
    print(f"  mode={result.mode} target={result.target}" + (f" scenario={result.scenario}" if result.scenario else ""))
    print(f"  telemetry events: {len(result.events)}   alerts: {len(result.alerts)}")
    print(f"  detector: recall {_pct(m['recall'])} ({m['true_positives']}/{m['attack_events']} attack events)"
          f" | false positives {m['false_positives']}/{m['benign_events']} benign events"
          f" | precision {_pct(m['precision'])}")
    print(f"  sigma rules exported: {len(result.sigma_rules)}")
    levels = {r["id"]: r["level"] for r in result.sigma_rules}
    for ev in result.evaluations:
        status = "OK" if ev.valid and ev.false_positives == 0 else ("INVALID" if not ev.valid else "FP")
        print(f"    [{status:<7}] {levels.get(ev.rule_id, ''):<8} {ev.title:<48} "
              f"hits={ev.attack_hits} tp={ev.true_positives}/{ev.technique_events} fp={ev.false_positives}/{ev.benign_total}")
    for line in result.parity_failures:
        print(f"  PARITY FAILURE: {line}")
    if failures is not None:
        print("  regression: " + ("PASSED" if not failures else "FAILED"))
        for f in failures:
            print(f"    - {f}")
    if result.files:
        print(f"  outputs written to {Path(result.files[0]).parent}/")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(args.log_level, args.log_format)
    try:
        return _run(parser, args)
    except LedgerError as exc:
        print(f"audit ledger error: {exc}", file=sys.stderr)
        return EXIT_CHECK_FAILED
    except OSError as exc:
        print(f"file access error: {exc}", file=sys.stderr)
        return EXIT_USAGE


def _run(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger) if args.ledger else Path(args.output_dir) / "audit_ledger.jsonl"
    ledger = AuditLedger(ledger_path)

    if args.list_scenarios:
        for name in RedSimulator.list_scenarios():
            print(f"{name}: {' -> '.join(SCENARIOS[name])}")
        return EXIT_OK

    if args.verify_ledger:
        res = ledger.verify_chain(expected_head=args.expected_head, expected_entries=args.expected_entries)
        if args.as_json:
            print(json.dumps(res.to_dict(), indent=2))
        elif res.valid:
            print(f"ledger OK: {res.entries} entries verified; head hash {res.head_hash}")
        else:
            print(f"LEDGER TAMPERING DETECTED: {res.error}", file=sys.stderr)
        return EXIT_OK if res.valid else EXIT_CHECK_FAILED

    run_id = args.run_id or str(uuid.uuid4())
    try:
        guard = ScopeGuard.from_file(args.scope_file, ledger=ledger, run_id=run_id)
    except ScopeConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_AUTH

    if args.write_fixtures:
        return _write_fixtures(args, guard)

    if not (args.scenario or args.replay or args.run_regression):
        parser.error("choose an action: --scenario, --replay, --run-regression, --verify-ledger, --list-scenarios or --write-fixtures")
    if args.run_regression and not args.target:
        args.target = "127.0.0.1"  # regression replays local fixtures only; still scope-checked
    if not args.target:
        parser.error("--target is required")

    engine = PurplePulseEngine(guard, ledger, run_id, simulator=RedSimulator(guard, seed=args.seed), rule_date=date.today())
    try:
        if args.run_regression:
            result, failures = engine.run_regression(
                args.target, lab_mode=args.lab_mode, attack_path=args.attack_fixture, benign_path=args.benign_fixture,
                min_recall=args.min_recall, max_false_positives=args.max_false_positives, output_dir=args.output_dir)
        else:
            result = engine.run_simulation(
                args.target, lab_mode=args.lab_mode, scenario=args.scenario, replay=args.replay,
                benign_path=args.benign_fixture, output_dir=args.output_dir)
            failures = None
    except ScopeError as exc:
        print(f"AUTHORIZATION FAILURE (failed closed): {exc}", file=sys.stderr)
        print(f"audit ledger: {ledger_path}", file=sys.stderr)
        return EXIT_AUTH
    except (FixtureError, ScenarioError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if args.as_json:
        print(json.dumps(result.report(), indent=2, sort_keys=True))
    else:
        _print_result(result, ledger_path, failures)
    check = ledger.verify_chain()
    print(f"  ledger: {check.entries} entries, chain {'VERIFIED' if check.valid else 'INVALID'}, head {check.head_hash}",
          file=sys.stderr if args.as_json else sys.stdout)
    if not check.valid:
        return EXIT_CHECK_FAILED
    if failures:
        return EXIT_CHECK_FAILED
    return EXIT_OK if result.passed else EXIT_CHECK_FAILED


def _write_fixtures(args: argparse.Namespace, guard: ScopeGuard) -> int:
    """Regenerate fixtures; requires lab mode and an in-scope target like any other run."""
    try:
        guard.require_lab_mode(args.lab_mode)
        target = args.target or "127.0.0.1"
        sim = RedSimulator(guard, seed=args.seed)
        out = Path(args.write_fixtures)
        n_attack = write_fixture(sim.simulate("full_chain", target), out / "attack_telemetry.jsonl")
        n_benign = write_fixture(sim.benign_baseline(target, 40), out / "benign_telemetry.jsonl")
    except ScopeError as exc:
        print(f"AUTHORIZATION FAILURE (failed closed): {exc}", file=sys.stderr)
        return EXIT_AUTH
    print(f"wrote {n_attack} attack and {n_benign} benign events to {out}/")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
