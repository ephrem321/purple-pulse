"""Closed-loop orchestration: simulate/replay -> detect -> export Sigma -> validate -> audit."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import date as date_cls
from pathlib import Path
from typing import Any, Iterable

from .audit_ledger import AuditLedger, canonical_json
from .blue_detector import BlueDetector
from .models import Alert, TelemetryEvent
from .red_simulator import RedSimulator, load_fixture, write_fixture
from .scope_guard import ScopeError, ScopeGuard
from .sigma_exporter import (
    SIGMA_NAMESPACE, RuleEvaluation, evaluate_rule, generate_rules, load_rule, rule_to_yaml,
)

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ATTACK_FIXTURE = PROJECT_ROOT / "fixtures" / "attack_telemetry.jsonl"
DEFAULT_BENIGN_FIXTURE = PROJECT_ROOT / "fixtures" / "benign_telemetry.jsonl"


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def telemetry_digest(events: Iterable[TelemetryEvent]) -> str:
    """SHA-256 over the canonical form of all events; lets the ledger pin the exact input data."""
    h = hashlib.sha256()
    for e in events:
        h.update(canonical_json(e.to_dict()).encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


def score_detector(
    events: list[TelemetryEvent], alerts: list[Alert], *,
    benign_baseline: Iterable[TelemetryEvent] = (), baseline_alerts: Iterable[Alert] = (),
) -> dict[str, Any]:
    """Event-level detection quality using the simulator's ground-truth labels."""
    alerted = {a.event_id for a in alerts}
    attack = [e for e in events if e.label == "attack"]
    benign = [e for e in events if e.label == "benign"]
    tp = sum(1 for e in attack if e.event_id in alerted)
    false_ids = [e.event_id for e in benign if e.event_id in alerted]
    # Event IDs belong to their input stream; independently replayed fixtures may reuse them.
    baseline_ids = {a.event_id for a in baseline_alerts}
    baseline = [e for e in benign_baseline if e.label == "benign"]
    false_ids.extend(e.event_id for e in baseline if e.event_id in baseline_ids)
    benign.extend(baseline)
    fp = len(false_ids)
    per_tech: dict[str, dict[str, int]] = {}
    for e in attack:
        slot = per_tech.setdefault(e.technique_id or "unmapped", {"events": 0, "detected": 0})
        slot["events"] += 1
        slot["detected"] += int(e.event_id in alerted)
    return {
        "attack_events": len(attack), "benign_events": len(benign),
        "true_positives": tp, "false_negatives": len(attack) - tp,
        "false_positives": fp, "true_negatives": len(benign) - fp,
        "recall": tp / len(attack) if attack else None,
        "precision": tp / (tp + fp) if (tp + fp) else None,
        "false_positive_rate": fp / len(benign) if benign else None,
        "per_technique": per_tech,
        "missed_event_ids": [e.event_id for e in attack if e.event_id not in alerted],
        "false_positive_event_ids": false_ids,
    }


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


@dataclass
class RunResult:
    run_id: str
    target: str
    mode: str
    scenario: str | None
    events: list[TelemetryEvent]
    alerts: list[Alert]
    sigma_rules: list[dict[str, Any]]
    sigma_yaml: dict[str, str]
    evaluations: list[RuleEvaluation]
    metrics: dict[str, Any]
    parity_failures: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    regression_failures: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.regression_failures and not self.parity_failures and all(ev.valid for ev in self.evaluations)

    def report(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id, "target": self.target, "mode": self.mode, "scenario": self.scenario,
            "events": len(self.events), "alerts": len(self.alerts), "passed": self.passed,
            "detector": self.metrics,
            "sigma": [ev.to_dict() for ev in self.evaluations],
            "sigma_parity_failures": self.parity_failures,
            **({"regression_failures": self.regression_failures} if self.mode == "regression" else {}),
        }


class PurplePulseEngine:
    def __init__(
        self,
        guard: ScopeGuard,
        ledger: AuditLedger,
        run_id: str,
        *,
        detector: BlueDetector | None = None,
        simulator: RedSimulator | None = None,
        author: str = "purple-pulse",
        rule_date: date_cls | None = None,
    ) -> None:
        self.guard = guard
        self.ledger = ledger
        self.run_id = run_id
        self.detector = detector or BlueDetector()
        self.simulator = simulator or RedSimulator(guard)
        self.author = author
        self.rule_date = rule_date

    # ----------------------------------------------------------------- helpers
    def _log(self, event_type: str, payload: dict[str, Any]) -> None:
        self.ledger.append(self.run_id, event_type, payload)

    def _abort(self, reason: str, exc: Exception) -> None:
        try:
            self._log("run_aborted", {"reason": reason, "error": str(exc)})
        except Exception:
            logger.exception("failed to audit run abort")

    def _export_and_validate(
        self, alerts: list[Alert], attack: list[TelemetryEvent], benign: list[TelemetryEvent]
    ) -> tuple[list[dict[str, Any]], dict[str, str], list[RuleEvaluation], list[str]]:
        rules = generate_rules(alerts, author=self.author, rule_date=self.rule_date)
        yaml_texts = {r["id"]: rule_to_yaml(r) for r in rules}
        evaluations = [evaluate_rule(load_rule(text), attack, benign) for text in yaml_texts.values()]

        # Parity: every event that fired rule R must also be matched by R's exported Sigma rule.
        matched_by_rule = {ev.rule_id: set(ev.matched_event_ids) for ev in evaluations}
        parity: list[str] = []
        for a in alerts:
            if not a.sigma:
                continue
            rule_id = str(uuid.uuid5(SIGMA_NAMESPACE, a.rule_id))
            if a.event_id not in matched_by_rule.get(rule_id, set()):
                parity.append(f"{a.rule_id}: Sigma rule does not match event {a.event_id} that the detector flagged")
        return rules, yaml_texts, evaluations, parity

    def _write_outputs(self, result: RunResult, output_dir: Path) -> list[str]:
        output_dir.mkdir(parents=True, exist_ok=True)
        files: list[str] = []
        tele = output_dir / "telemetry.jsonl"
        write_fixture(result.events, tele)
        files.append(str(tele))
        alerts_path = output_dir / "alerts.json"
        alerts_path.write_text(json.dumps([a.to_dict() for a in result.alerts], indent=2, sort_keys=True) + "\n", encoding="utf-8")
        files.append(str(alerts_path))
        sigma_dir = output_dir / "sigma"
        sigma_dir.mkdir(exist_ok=True)
        titles = {r["id"]: r["title"] for r in result.sigma_rules}
        for rid, text in result.sigma_yaml.items():
            p = sigma_dir / f"{_slug(titles[rid])}.yml"
            p.write_text(text, encoding="utf-8")
            files.append(str(p))
        report = output_dir / "report.json"
        report.write_text(json.dumps(result.report(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        files.append(str(report))
        return files

    # --------------------------------------------------------------- simulation
    def run_simulation(
        self,
        target: str,
        *,
        lab_mode: bool,
        scenario: str | None = None,
        replay: str | Path | None = None,
        benign_path: str | Path | None = DEFAULT_BENIGN_FIXTURE,
        output_dir: str | Path | None = None,
    ) -> RunResult:
        if (scenario is None) == (replay is None):
            raise ValueError("provide exactly one of scenario or replay")
        self.guard.require_lab_mode(lab_mode)
        mode = "replay" if replay is not None else "simulate"
        self._log("run_started", {"mode": mode, "target": target, "scenario": scenario,
                                  "replay": str(replay) if replay else None, "seed": self.simulator.seed})
        try:
            events = self.simulator.replay(replay, target) if replay is not None else self.simulator.simulate(scenario, target)  # type: ignore[arg-type]
        except ScopeError as exc:
            self._abort("scope_violation", exc)
            raise
        except Exception as exc:
            self._abort("telemetry_error", exc)
            raise
        self._log("telemetry_generated", {"count": len(events), "sha256": telemetry_digest(events), "source": mode})

        alerts = self.detector.analyze(events)
        by_rule: dict[str, int] = {}
        for a in alerts:
            by_rule[a.rule_id] = by_rule.get(a.rule_id, 0) + 1
        self._log("alerts_generated", {"count": len(alerts), "by_rule": by_rule})

        if benign_path is not None:
            benign = load_fixture(benign_path)
        else:
            benign = self.simulator.benign_baseline(target)
        confirmed = [a for a in alerts if next((e.label for e in events if e.event_id == a.event_id), "unknown") != "benign"]
        attack = [e for e in events if e.label != "benign"]
        benign_all = benign + [e for e in events if e.label == "benign"]
        rules, yaml_texts, evaluations, parity = self._export_and_validate(confirmed, attack, benign_all)
        self._log("sigma_exported", {"rules": [{"id": r["id"], "title": r["title"], "level": r["level"]} for r in rules]})
        self._log("sigma_validated", {
            "evaluations": [{"id": ev.rule_id, "valid": ev.valid, "attack_hits": ev.attack_hits,
                             "false_positives": ev.false_positives} for ev in evaluations],
            "parity_failures": parity,
        })

        metrics = score_detector(events, alerts, benign_baseline=benign, baseline_alerts=self.detector.analyze(benign))
        result = RunResult(self.run_id, target, mode, scenario, list(events), alerts, rules, yaml_texts,
                           evaluations, metrics, parity)
        if output_dir is not None:
            result.files = self._write_outputs(result, Path(output_dir))
        self._log("run_completed", {"passed": result.passed, "alerts": len(alerts), "sigma_rules": len(rules),
                                    "files": [Path(f).name for f in result.files]})
        return result

    # --------------------------------------------------------------- regression
    def run_regression(
        self,
        target: str,
        *,
        lab_mode: bool,
        attack_path: str | Path = DEFAULT_ATTACK_FIXTURE,
        benign_path: str | Path = DEFAULT_BENIGN_FIXTURE,
        min_recall: float = 1.0,
        max_false_positives: int = 0,
        output_dir: str | Path | None = None,
    ) -> tuple[RunResult, list[str]]:
        """Replay fixtures through detector + exported Sigma rules and enforce quality gates."""
        self.guard.require_lab_mode(lab_mode)
        if not 0 <= min_recall <= 1 or max_false_positives < 0:
            raise ValueError("minimum recall must be 0..1 and maximum false positives must be nonnegative")
        self._log("run_started", {"mode": "regression", "target": target, "attack": str(attack_path),
                                  "benign": str(benign_path), "min_recall": min_recall,
                                  "max_false_positives": max_false_positives})
        try:
            self.guard.check(target)
            attack = load_fixture(attack_path)
            benign = load_fixture(benign_path)
            for events, label, path in ((attack, "attack", attack_path), (benign, "benign", benign_path)):
                if any(e.label != label for e in events):
                    raise ValueError(f"{path}: regression requires every record in this fixture to be labeled {label!r}")
                if len({e.event_id for e in events}) != len(events):
                    raise ValueError(f"{path}: duplicate event IDs in {label} fixture")
        except ScopeError as exc:
            self._abort("scope_violation", exc)
            raise
        except Exception as exc:
            self._abort("fixture_error", exc)
            raise
        self._log("telemetry_generated", {"count": len(attack) + len(benign), "source": "regression",
                                          "attack_sha256": telemetry_digest(attack), "benign_sha256": telemetry_digest(benign)})

        alerts_attack = self.detector.analyze(attack)
        alerts_benign = self.detector.analyze(benign)
        self._log("alerts_generated", {"attack_alerts": len(alerts_attack), "benign_alerts": len(alerts_benign)})

        rules, yaml_texts, evaluations, parity = self._export_and_validate(alerts_attack, attack, benign)
        self._log("sigma_exported", {"rules": [{"id": r["id"], "title": r["title"], "level": r["level"]} for r in rules]})
        metrics = score_detector(attack, alerts_attack, benign_baseline=benign, baseline_alerts=alerts_benign)

        failures: list[str] = []
        if metrics["recall"] is not None and metrics["recall"] < min_recall:
            failures.append(f"detector recall {_pct(metrics['recall'])} below required {_pct(min_recall)}")
        if metrics["false_positives"] > max_false_positives:
            failures.append(f"detector raised {metrics['false_positives']} false positive(s) on benign baseline (max {max_false_positives})")
        if not rules:
            failures.append("no Sigma rules were generated")
        # An anomaly-only alert can satisfy detector recall even when a behavioral rule disappears.
        # Count each attack event covered by a valid export tagged with its expected technique.
        coverage: dict[str, set[str | None]] = {}
        for evaluation in evaluations:
            for event_id in evaluation.matched_event_ids:
                coverage.setdefault(event_id, set()).add(evaluation.technique_id)
        missed = [
            e.event_id for e in attack
            if e.event_id not in coverage or (e.technique_id and e.technique_id not in coverage[e.event_id])
        ]
        sigma_recall = (len(attack) - len(missed)) / len(attack)
        if sigma_recall < min_recall:
            failures.append(f"exported Sigma recall {_pct(sigma_recall)} below required {_pct(min_recall)}; "
                            f"missed event(s): {', '.join(missed)}")
        for ev in evaluations:
            if not ev.valid:
                failures.append(f"Sigma rule {ev.title!r} failed validation: {ev.validation_errors}")
                continue
            if ev.technique_events and ev.recall < min_recall:
                failures.append(f"Sigma rule {ev.title!r} recall {_pct(ev.recall)} below required {_pct(min_recall)}")
            if ev.false_positives > max_false_positives:
                failures.append(f"Sigma rule {ev.title!r} matched {ev.false_positives} benign event(s)")
        failures.extend(parity)

        result = RunResult(self.run_id, target, "regression", None, attack + benign, alerts_attack + alerts_benign,
                           rules, yaml_texts, evaluations, metrics, parity, regression_failures=failures)
        if output_dir is not None:
            result.files = self._write_outputs(result, Path(output_dir))
        self._log("regression_completed", {"passed": not failures, "failures": failures,
                                           "recall": metrics["recall"], "false_positives": metrics["false_positives"]})
        self._log("run_completed", {"passed": not failures})
        return result, failures
