from __future__ import annotations

import copy
import re
import uuid
from dataclasses import replace
from datetime import date

import pytest
import yaml

from src.blue_detector import BlueDetector
from src.sigma_exporter import (
    REQUIRED_FIELDS, SigmaConditionError, condition_identifiers, evaluate_rule, generate_rules, load_rule,
    parse_condition, rule_matches_event, rule_to_yaml, validate_rule,
)
from tests.helpers import PS, SYSTEM32, make_event, make_rule

DAY = date(2026, 1, 15)


@pytest.fixture
def rules(attack_events):
    return generate_rules(BlueDetector().analyze(attack_events), rule_date=DAY)


# ---------------------------------------------------------------- generation
def test_one_valid_rule_per_detection_rule(rules):
    assert len(rules) == 7
    assert len({r["id"] for r in rules}) == 7
    for r in rules:
        assert validate_rule(r) == [], r["title"]


def test_required_fields_and_formats(rules):
    for r in rules:
        for key in REQUIRED_FIELDS:
            assert r[key], key
        assert r["status"] == "experimental"
        assert r["date"] == "2026-01-15"
        assert uuid.UUID(r["id"]).version == 5
        assert r["level"] in ("informational", "low", "medium", "high", "critical")
        assert "selection" in r["detection"] and isinstance(r["detection"]["condition"], str)
        assert all(t == t.lower() for t in r["tags"])
        assert any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t) for t in r["tags"])


def test_tactic_tags_use_underscores(rules):
    tags = {t for r in rules for t in r["tags"]}
    assert {"attack.defense_evasion", "attack.command_and_control", "attack.t1070.001", "attack.t1547.001"} <= tags


def test_generation_is_deterministic_and_deduplicated(attack_events):
    alerts = BlueDetector().analyze(attack_events)
    assert generate_rules(alerts, rule_date=DAY) == generate_rules(list(reversed(alerts)) + alerts, rule_date=DAY)


def test_level_is_highest_severity_among_alerts(simulator):
    d = BlueDetector()
    ps_med = make_event(image=PS, command_line="powershell.exe -Enc " + "QUJD" * 8)
    ps_high = make_event(image=PS, command_line="powershell.exe -NoP -W Hidden -Enc " + "QUJD" * 8)
    assert generate_rules(d.analyze([ps_med]), rule_date=DAY)[0]["level"] == "medium"
    assert generate_rules(d.analyze([ps_med, ps_high]), rule_date=DAY)[0]["level"] == "high"


def test_anomaly_only_alerts_are_not_exported():
    cmd = "cmd.exe /c powershell -nop -w hidden -noni IEX (x).DownloadString('u')"
    alerts = BlueDetector().analyze_event(make_event(image=f"{SYSTEM32}\\cmd.exe", command_line=cmd, parent_image="WINWORD.EXE"))
    assert alerts and generate_rules(alerts, rule_date=DAY) == []


def test_yaml_round_trip_is_lossless_and_ordered(rules):
    for r in rules:
        text = rule_to_yaml(r)
        assert load_rule(text) == r
        keys = list(yaml.safe_load(text))
        assert keys[:3] == ["title", "id", "status"] and keys[-1] == "level"
        assert validate_rule(load_rule(text)) == []


def test_author_is_configurable(attack_events):
    r = generate_rules(BlueDetector().analyze(attack_events), author="SOC Team", rule_date=DAY)
    assert {x["author"] for x in r} == {"SOC Team"}


# ---------------------------------------------------------------- validation
def _valid():
    return make_rule({"selection": {"Image|endswith": "\\a.exe"}, "condition": "selection"})


def test_valid_rule_passes():
    assert validate_rule(_valid()) == []


@pytest.mark.parametrize("field", REQUIRED_FIELDS)
def test_each_missing_required_field_is_reported(field):
    r = _valid()
    del r[field]
    assert any(field in e for e in validate_rule(r))


@pytest.mark.parametrize("mutate,fragment", [
    (lambda r: r.update(level="severe"), "level"),
    (lambda r: r.update(status="draft"), "status"),
    (lambda r: r.update(id="not-a-uuid"), "UUID"),
    (lambda r: r.update(date="15/01/2026"), "YYYY-MM-DD"),
    (lambda r: r.update(date="2026-13-45"), "calendar"),
    (lambda r: r.update(tags=["attack.T1059.001", "attack.execution"]), "lowercase"),
    (lambda r: r.update(tags=["attack.execution"]), "technique tag"),
    (lambda r: r.update(tags=["attack.t1059.001"]), "tactic tag"),
    (lambda r: r.update(tags=["attack.t1059.001", "attack.world_domination"]), "known ATT&CK tactic"),
    (lambda r: r.update(tags=["attack.t1059.001", "attack.execution", "mitre-t1"]), "valid attack"),
    (lambda r: r.update(tags="attack.execution"), "tags"),
    (lambda r: r.update(logsource={"definition": "x"}), "logsource"),
    (lambda r: r.update(title="x" * 300), "title"),
    (lambda r: r.update(falsepositives="none"), "falsepositives"),
    (lambda r: r["detection"].update(condition="selection and missing"), "undefined"),
    (lambda r: r["detection"].update(extra={"Image": "x"}), "unused"),
    (lambda r: r["detection"].update(condition="selection and"), "invalid condition"),
    (lambda r: r["detection"].update(selection={"Image|regex": "x"}), "modifier"),
    (lambda r: r["detection"].update(selection={}), "empty"),
    (lambda r: r["detection"].update(selection={"Image": ""}), "non-empty"),
    (lambda r: r["detection"].update(selection={"Image": []}), "non-empty"),
    (lambda r: r["detection"].update(selection="Image=x"), "mapping"),
])
def test_validator_catches_problems(mutate, fragment):
    r = _valid()
    mutate(r)
    errors = validate_rule(r)
    assert errors and any(fragment in e for e in errors), errors


def test_validator_requires_selection_block():
    r = _valid()
    r["detection"] = {"filter": {"Image": "x"}, "condition": "filter"}
    assert any("'selection'" in e for e in validate_rule(r))


def test_validator_rejects_non_mapping():
    assert validate_rule("rule") == ["rule must be a mapping"]


def test_unquoted_yaml_date_is_accepted():
    r = load_rule(rule_to_yaml(_valid()).replace("'2026-01-15'", "2026-01-15"))
    assert not isinstance(r["date"], str) and validate_rule(r) == []


# ------------------------------------------------------- matching semantics
def _m(detection, event, category="process_creation"):
    return rule_matches_event(make_rule(detection, category=category), event)


CMD = make_event(image=f"{SYSTEM32}\\cmd.exe", command_line="cmd.exe /C WHOAMI /all", parent_image="C:\\x\\Explorer.EXE")


def test_modifiers_and_case_insensitivity():
    assert _m({"selection": {"CommandLine|contains": "whoami"}, "condition": "selection"}, CMD)
    assert _m({"selection": {"CommandLine|startswith": "CMD.EXE"}, "condition": "selection"}, CMD)
    assert _m({"selection": {"Image|endswith": "\\CMD.EXE"}, "condition": "selection"}, CMD)
    assert _m({"selection": {"ParentImage": "c:\\x\\explorer.exe"}, "condition": "selection"}, CMD)
    assert not _m({"selection": {"CommandLine|contains": "powershell"}, "condition": "selection"}, CMD)


@pytest.mark.parametrize("arguments,expected", [
    ("-en " + "A" * 16, True),
    ("/EncodedCommand\t" + "A" * 16, True),
    ("-enc short", False),
    ("-Encoding UTF8", False),
])
def test_encoded_command_export_agrees_with_detector(rules, arguments, expected):
    rule = next(r for r in rules if "attack.t1059.001" in r["tags"])
    event = make_event(image=PS, command_line=f"powershell.exe {arguments}")
    assert rule_matches_event(rule, event) is expected
    assert any(a.rule_id == "PP-001" for a in BlueDetector().analyze_event(event)) is expected


@pytest.mark.parametrize("path_pattern,expected", [
    ("{}", True), ("C:\\Lab\\{}", True), ("/Lab/{}", True), ("/Lab/other-{}", False), ("{}.bak", False),
])
def test_image_basename_parity(attack_events, path_pattern, expected):
    detector = BlueDetector()
    checked = set()
    for event in attack_events:
        if event.event_type not in {"process_creation", "file_event"}:
            continue
        alert, = detector.analyze_event(event)
        rule, = generate_rules([alert], rule_date=DAY)
        replay = replace(event, image=path_pattern.format(event.process_name.upper()))
        assert rule_matches_event(load_rule(rule_to_yaml(rule)), replay) is expected, alert.rule_id
        assert any(a.rule_id == alert.rule_id for a in detector.analyze_event(replay)) is expected, alert.rule_id
        checked.add(alert.rule_id)
    assert checked == {"PP-001", "PP-004", "PP-005", "PP-006", "PP-007"}


def test_unnamed_registry_value_parity(attack_events):
    detector = BlueDetector()
    event = next(e for e in attack_events if e.event_type == "registry_event")
    rule, = generate_rules(detector.analyze_event(event), rule_date=DAY)
    unnamed = replace(event, registry_value_name="")
    assert not any(a.rule_id == "PP-003" for a in detector.analyze_event(unnamed))
    assert not rule_matches_event(load_rule(rule_to_yaml(rule)), unnamed)


def test_malformed_regex_fails_validation():
    rule = make_rule({"selection": {"CommandLine|re|i": "("}, "condition": "selection"})
    assert any("invalid regular expression" in error for error in validate_rule(rule))


def test_list_values_are_or_and_all_modifier_is_and():
    assert _m({"selection": {"CommandLine|contains": ["nope", "/all"]}, "condition": "selection"}, CMD)
    assert _m({"selection": {"CommandLine|contains|all": ["whoami", "/all"]}, "condition": "selection"}, CMD)
    assert not _m({"selection": {"CommandLine|contains|all": ["whoami", "/zzz"]}, "condition": "selection"}, CMD)


def test_multiple_fields_are_anded_and_missing_fields_do_not_match():
    assert not _m({"selection": {"Image|endswith": "\\cmd.exe", "CommandLine|contains": "zzz"}, "condition": "selection"}, CMD)
    assert not _m({"selection": {"NoSuchField": "x"}, "condition": "selection"}, CMD)


def test_list_of_maps_is_or():
    sel = [{"Image|endswith": "\\nope.exe"}, {"CommandLine|contains": "whoami"}]
    assert _m({"selection": sel, "condition": "selection"}, CMD)


def test_condition_logic():
    det = {"selection": {"CommandLine|contains": "whoami"}, "other": {"CommandLine|contains": "zzz"}}
    for cond, expected in [
        ("selection", True), ("other", False), ("selection and not other", True), ("selection or other", True),
        ("selection and other", False), ("not selection", False), ("(other or selection) and not other", True),
        ("NOT other AND selection", True),
    ]:
        assert _m({**det, "condition": cond}, CMD) is expected, cond


def test_cidr_modifier_for_network_events():
    rule = {"selection": {"DestinationIp|cidr": ["10.10.0.0/24", "fd00::/8"]}, "condition": "selection"}
    mk = lambda ip: make_event("network_connection", dest_ip=ip, dest_port=80)
    assert _m(rule, mk("10.10.0.9"), "network_connection")
    assert not _m(rule, mk("203.0.113.5"), "network_connection")
    assert not _m(rule, mk("evil.example"), "network_connection")   # hostname: no crash, no match
    assert _m(rule, mk("fd00::1"), "network_connection")


def test_logsource_category_must_match_event_type():
    det = {"selection": {"Image|endswith": "\\cmd.exe"}, "condition": "selection"}
    assert not _m(det, CMD, category="network_connection")
    assert not rule_matches_event(make_rule(det, logsource={"category": "process_creation", "product": "linux"}), CMD)


@pytest.mark.parametrize("cond", ["", "selection and", "and selection", "selection selection", "(selection", "selection)",
                                  "1 of selection*", "all of them", "selection | count()", "not", "selection or or x"])
def test_bad_conditions_raise(cond):
    with pytest.raises(SigmaConditionError):
        parse_condition(cond)


def test_condition_identifiers():
    assert condition_identifiers("a and (b or not c)") == {"a", "b", "c"}


# ------------------------------------------------------ fixture-based testing
def test_exported_rules_hit_attacks_with_zero_false_positives(rules, attack_events, benign_events):
    for r in rules:
        ev = evaluate_rule(load_rule(rule_to_yaml(r)), attack_events, benign_events)
        assert ev.valid and ev.false_positives == 0 and ev.benign_total == len(benign_events)
        assert ev.attack_hits >= 1 and ev.recall == 1.0 and ev.precision == 1.0, r["title"]


def test_sigma_rules_reproduce_detector_hits_exactly(rules, attack_events):
    """Every event the detector flagged for rule R must be matched by R's Sigma rule, and vice versa."""
    alerts = BlueDetector().analyze(attack_events)
    for r in rules:
        rid = next(a.rule_id for a in alerts if a.rule_name == r["title"])
        flagged = {a.event_id for a in alerts if a.rule_id == rid}
        matched = {e.event_id for e in attack_events if rule_matches_event(r, e)}
        assert flagged == matched, r["title"]


def test_overly_broad_rule_is_measured_as_noisy(attack_events, benign_events):
    broad = make_rule({"selection": {"Image|endswith": "\\powershell.exe"}, "condition": "selection"})
    ev = evaluate_rule(broad, attack_events, benign_events)
    assert ev.valid and ev.attack_hits >= 1
    assert ev.false_positives >= 3 and ev.precision < 1.0
    assert len(ev.false_positive_event_ids) == ev.false_positives


def test_rule_that_never_fires_has_zero_recall(attack_events, benign_events):
    never = make_rule({"selection": {"Image|endswith": "\\nonexistent.exe"}, "condition": "selection"})
    ev = evaluate_rule(never, attack_events, benign_events)
    assert ev.attack_hits == 0 and ev.false_positives == 0 and ev.recall == 0.0 and ev.technique_events >= 1


def test_invalid_rule_is_not_executed(attack_events, benign_events):
    bad = copy.deepcopy(_valid())
    bad["level"] = "bogus"
    ev = evaluate_rule(bad, attack_events, benign_events)
    assert not ev.valid and ev.attack_hits == 0 and ev.validation_errors
    assert ev.to_dict()["valid"] is False
