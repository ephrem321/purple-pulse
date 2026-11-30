"""Sigma rule generation, schema validation, and fixture-based testing.

* :func:`generate_rules` turns confirmed alerts into Sigma rule dictionaries (one per detection
  rule, deduplicated, with deterministic UUIDv5 ids so reruns are reproducible).
* :func:`validate_rule` checks required fields and structure.
* :func:`evaluate_rule` executes a rule with a small built-in Sigma matcher against attack and
  benign telemetry to count detection hits and false positives.

The matcher implements the subset of Sigma this project emits: field equality plus the
``contains``, ``startswith``, ``endswith``, ``all``, ``cidr`` and ``re`` (optional ``i``) modifiers, list-as-OR values,
and conditions built from ``and`` / ``or`` / ``not`` / parentheses.
"""
from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import date as date_cls, datetime, timezone
from typing import Any, Iterable, Mapping

import yaml

from .models import SEVERITIES, Alert, TelemetryEvent

SIGMA_NAMESPACE = uuid.UUID("b3f1a2d4-5c6e-4f70-8a91-2d3c4b5a6e7f")
VALID_STATUS = ("stable", "test", "experimental", "deprecated", "unsupported")
REQUIRED_FIELDS = ("title", "id", "status", "description", "author", "date", "tags", "logsource", "detection", "level")
SUPPORTED_MODIFIERS = frozenset({"contains", "startswith", "endswith", "all", "cidr", "re", "i"})
ATTACK_TACTICS = frozenset({
    "reconnaissance", "resource_development", "initial_access", "execution", "persistence", "privilege_escalation",
    "defense_evasion", "credential_access", "discovery", "lateral_movement", "collection", "command_and_control",
    "exfiltration", "impact",
})
_TECHNIQUE_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
_OTHER_ATTACK_TAG = re.compile(r"^attack\.([gs]\d{4}|[a-z_]+)$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


class SigmaConditionError(ValueError):
    """Raised for an unparsable or unsupported Sigma condition."""


# ===================================================================== generation
def attack_tags(technique_id: str | None, tactic: str | None) -> list[str]:
    tags: list[str] = []
    if tactic:
        tags.append("attack." + tactic.strip().lower().replace("-", "_").replace(" ", "_"))
    if technique_id:
        tags.append("attack." + technique_id.strip().lower())
    return tags


def generate_rules(
    alerts: Iterable[Alert], *, author: str = "purple-pulse", rule_date: date_cls | None = None
) -> list[dict[str, Any]]:
    """Build one Sigma rule per detection rule that fired. Anomaly-only alerts are skipped."""
    day = (rule_date or datetime.now(timezone.utc).date()).isoformat()
    grouped: dict[str, list[Alert]] = {}
    for alert in alerts:
        if alert.sigma:
            grouped.setdefault(alert.rule_id, []).append(alert)

    rules: list[dict[str, Any]] = []
    for rule_id in sorted(grouped):
        group = grouped[rule_id]
        first = group[0]
        level = max((a.severity for a in group), key=lambda s: _SEV_RANK[s])
        rule: dict[str, Any] = {
            "title": first.rule_name,
            "id": str(uuid.uuid5(SIGMA_NAMESPACE, rule_id)),
            "status": "experimental",
            "description": first.description,
            "author": author,
            "date": day,
            "tags": attack_tags(first.technique_id, first.tactic),
            "logsource": dict(first.sigma["logsource"]),
            "detection": {k: v for k, v in first.sigma["detection"].items()},
            "falsepositives": list(first.false_positives),
            "level": level,
        }
        rules.append(rule)
    return rules


def rule_to_yaml(rule: Mapping[str, Any]) -> str:
    """Serialize a rule to YAML with the conventional key order."""
    return yaml.safe_dump(dict(rule), sort_keys=False, default_flow_style=False, allow_unicode=True, width=100)


def load_rule(text: str) -> dict[str, Any]:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("Sigma YAML must be a mapping")
    return data


# ==================================================================== conditions
_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_*]+")


def _tokenize(condition: str) -> list[str]:
    if not isinstance(condition, str) or not condition.strip():
        raise SigmaConditionError("condition must be a non-empty string")
    if not re.fullmatch(r"[\sA-Za-z0-9_()*]+", condition):
        raise SigmaConditionError("condition contains unsupported characters")
    return _TOKEN_RE.findall(condition)


class _Parser:
    """Recursive descent: or > and > not > atom. Builds a nested-tuple AST."""

    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> Any:
        node = self._or()
        if self._peek() is not None:
            raise SigmaConditionError(f"unexpected token {self._peek()!r}")
        return node

    def _or(self) -> Any:
        node = self._and()
        while (self._peek() or "").lower() == "or":
            self._take()
            node = ("or", node, self._and())
        return node

    def _and(self) -> Any:
        node = self._not()
        while (self._peek() or "").lower() == "and":
            self._take()
            node = ("and", node, self._not())
        return node

    def _not(self) -> Any:
        if (self._peek() or "").lower() == "not":
            self._take()
            return ("not", self._not())
        return self._atom()

    def _atom(self) -> Any:
        tok = self._peek()
        if tok is None:
            raise SigmaConditionError("unexpected end of condition")
        if tok == "(":
            self._take()
            node = self._or()
            if self._peek() != ")":
                raise SigmaConditionError("missing closing parenthesis")
            self._take()
            return node
        if tok == ")" or tok.lower() in {"and", "or", "not"}:
            raise SigmaConditionError(f"unexpected token {tok!r}")
        if "*" in tok or tok.lower() in {"of", "all", "them"}:
            raise SigmaConditionError(f"unsupported condition construct {tok!r}")
        return ("ref", self._take())


def parse_condition(condition: str) -> Any:
    return _Parser(_tokenize(condition)).parse()


def condition_identifiers(condition: str) -> set[str]:
    """Selection names referenced by a condition (raises on syntax errors)."""
    out: set[str] = set()

    def walk(node: Any) -> None:
        if node[0] == "ref":
            out.add(node[1])
        else:
            for child in node[1:]:
                walk(child)

    walk(parse_condition(condition))
    return out


def _eval_ast(node: Any, results: Mapping[str, bool]) -> bool:
    kind = node[0]
    if kind == "ref":
        return results[node[1]]
    if kind == "not":
        return not _eval_ast(node[1], results)
    if kind == "and":
        return _eval_ast(node[1], results) and _eval_ast(node[2], results)
    return _eval_ast(node[1], results) or _eval_ast(node[2], results)


# ================================================================== field mapping
def event_category(event: TelemetryEvent) -> str:
    return "registry_set" if event.event_type == "registry_event" else event.event_type


def event_to_sigma_fields(event: TelemetryEvent) -> dict[str, str]:
    """Map a telemetry event onto Sysmon-style Sigma field names."""
    if event.event_type == "process_creation":
        return {"Image": event.image, "CommandLine": event.command_line, "ParentImage": event.parent_image, "User": event.user}
    if event.event_type == "network_connection":
        return {
            "Image": event.image, "DestinationIp": event.dest_ip, "DestinationPort": str(event.dest_port),
            "Protocol": event.protocol, "Initiated": "true", "User": event.user,
        }
    if event.event_type == "file_event":
        return {"Image": event.image, "TargetFilename": event.file_path, "User": event.user}
    return {"Image": event.image, "TargetObject": event.registry_target, "Details": event.registry_value_data,
            "EventType": "SetValue"}


# ===================================================================== matching
def _norm(value: Any) -> str:
    return str(value).lower() if not isinstance(value, bool) else str(value).lower()


def _value_matches(modifiers: list[str], expected: Any, actual: str) -> bool:
    if "re" in modifiers:
        return re.search(expected, actual, re.IGNORECASE if "i" in modifiers else 0) is not None
    exp, act = _norm(expected), actual.lower()
    if "contains" in modifiers:
        return exp in act
    if "startswith" in modifiers:
        return act.startswith(exp)
    if "endswith" in modifiers:
        return act.endswith(exp)
    if "cidr" in modifiers:
        try:
            ip = ipaddress.ip_address(actual)
            net = ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False
        return ip.version == net.version and ip in net
    return exp == act


def _field_matches(spec: str, expected: Any, fields: Mapping[str, str]) -> bool:
    name, *modifiers = spec.split("|")
    actual = fields.get(name)
    if actual is None:
        return False
    values = expected if isinstance(expected, list) else [expected]
    checks = [_value_matches(modifiers, v, actual) for v in values]
    return all(checks) if "all" in modifiers else any(checks)


def _selection_matches(selection: Any, fields: Mapping[str, str]) -> bool:
    if isinstance(selection, dict):
        return all(_field_matches(k, v, fields) for k, v in selection.items())
    if isinstance(selection, list) and all(isinstance(s, dict) for s in selection):
        return any(_selection_matches(s, fields) for s in selection)
    raise ValueError("unsupported selection structure")


def rule_matches_event(rule: Mapping[str, Any], event: TelemetryEvent) -> bool:
    """Evaluate a Sigma rule against one event."""
    logsource = rule["logsource"]
    if logsource.get("category") and logsource["category"] != event_category(event):
        return False
    if logsource.get("product") and str(logsource["product"]).lower() != "windows":
        return False
    detection = rule["detection"]
    fields = event_to_sigma_fields(event)
    results = {name: _selection_matches(sel, fields) for name, sel in detection.items() if name != "condition"}
    return _eval_ast(parse_condition(detection["condition"]), results)


# =================================================================== validation
def _check_selection(name: str, selection: Any, errors: list[str]) -> None:
    items: list[Any]
    if isinstance(selection, dict):
        items = [selection]
    elif isinstance(selection, list) and selection and all(isinstance(s, dict) for s in selection):
        items = selection
    else:
        errors.append(f"detection.{name} must be a mapping or a list of mappings")
        return
    for item in items:
        if not item:
            errors.append(f"detection.{name} must not be empty")
        for spec, value in item.items():
            field_name, *mods = str(spec).split("|")
            if not field_name:
                errors.append(f"detection.{name}: empty field name in {spec!r}")
            bad = [m for m in mods if m not in SUPPORTED_MODIFIERS]
            if bad:
                errors.append(f"detection.{name}.{spec}: unsupported modifier(s) {bad}")
            values = value if isinstance(value, list) else [value]
            if not values or any(v is None or (isinstance(v, str) and v == "") for v in values):
                errors.append(f"detection.{name}.{spec}: value must be non-empty")
            if "re" in mods or "i" in mods:
                if mods not in (["re"], ["re", "i"]):
                    errors.append(f"detection.{name}.{spec}: use re or re|i for regular expressions")
                for pattern in values:
                    try:
                        re.compile(pattern)
                    except (re.error, TypeError) as exc:
                        errors.append(f"detection.{name}.{spec}: invalid regular expression: {exc}")


def validate_rule(rule: Any) -> list[str]:
    """Return a list of schema problems (empty list means the rule is valid)."""
    if not isinstance(rule, Mapping):
        return ["rule must be a mapping"]
    errors: list[str] = []
    for key in REQUIRED_FIELDS:
        if key not in rule or rule[key] in (None, "", [], {}):
            errors.append(f"missing required field: {key}")

    title = rule.get("title")
    if title and (not isinstance(title, str) or len(title) > 256):
        errors.append("title must be a string of at most 256 characters")
    rid = rule.get("id")
    if rid:
        try:
            uuid.UUID(str(rid))
        except ValueError:
            errors.append("id must be a valid UUID")
    if rule.get("status") and rule["status"] not in VALID_STATUS:
        errors.append(f"status must be one of {VALID_STATUS}")
    if rule.get("level") and rule["level"] not in SEVERITIES:
        errors.append(f"level must be one of {SEVERITIES}")
    d = rule.get("date")
    if isinstance(d, date_cls):  # unquoted YAML dates parse to date objects
        d = d.isoformat()
    if d:
        if not isinstance(d, str) or not _DATE_RE.match(d):
            errors.append("date must be a YYYY-MM-DD string")
        else:
            try:
                datetime.strptime(d, "%Y-%m-%d")
            except ValueError:
                errors.append("date is not a real calendar date")

    tags = rule.get("tags")
    if tags:
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            errors.append("tags must be a list of strings")
        else:
            has_tech = has_tactic = False
            for t in tags:
                if t != t.lower():
                    errors.append(f"tag {t!r} must be lowercase")
                elif _TECHNIQUE_TAG.match(t):
                    has_tech = True
                elif _OTHER_ATTACK_TAG.match(t):
                    name = t.split(".", 1)[1]
                    if re.fullmatch(r"[gs]\d{4}", name):
                        continue
                    if name in ATTACK_TACTICS:
                        has_tactic = True
                    else:
                        errors.append(f"tag {t!r} is not a known ATT&CK tactic")
                else:
                    errors.append(f"tag {t!r} is not a valid attack.* tag")
            if not has_tech:
                errors.append("tags must include a technique tag such as attack.t1059.001")
            if not has_tactic:
                errors.append("tags must include a tactic tag such as attack.execution")

    ls = rule.get("logsource")
    if ls:
        if not isinstance(ls, dict) or not any(ls.get(k) for k in ("category", "product", "service")):
            errors.append("logsource needs at least one of category, product, service")
        elif set(ls) - {"category", "product", "service", "definition"}:
            errors.append("logsource has unknown keys")

    det = rule.get("detection")
    if det:
        if not isinstance(det, dict):
            errors.append("detection must be a mapping")
        else:
            selections = {k: v for k, v in det.items() if k != "condition"}
            if "selection" not in selections:
                errors.append("detection must define a 'selection' block")
            if "condition" not in det:
                errors.append("detection must define a condition")
            for n, sel in selections.items():
                _check_selection(n, sel, errors)
            if "condition" in det:
                try:
                    refs = condition_identifiers(det["condition"])
                except SigmaConditionError as exc:
                    errors.append(f"invalid condition: {exc}")
                else:
                    undefined = sorted(refs - set(selections))
                    if undefined:
                        errors.append(f"condition references undefined selection(s): {undefined}")
                    unused = sorted(set(selections) - refs)
                    if unused:
                        errors.append(f"selection(s) defined but unused in condition: {unused}")
    fp = rule.get("falsepositives")
    if fp is not None and (not isinstance(fp, list) or not all(isinstance(x, str) for x in fp)):
        errors.append("falsepositives must be a list of strings")
    return errors


# ================================================================== fixture tests
@dataclass
class RuleEvaluation:
    rule_id: str
    title: str
    technique_id: str | None
    valid: bool
    validation_errors: list[str]
    attack_hits: int            # attack events matched (any technique)
    true_positives: int         # attack events matched whose ground-truth technique equals the rule's
    technique_events: int       # attack events of the rule's technique AND logsource category in the test set
    false_positives: int        # benign events matched
    benign_total: int
    false_positive_event_ids: list[str] = field(default_factory=list)
    matched_event_ids: list[str] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return self.true_positives / self.technique_events if self.technique_events else 0.0

    @property
    def precision(self) -> float:
        total = self.attack_hits + self.false_positives
        return self.attack_hits / total if total else 0.0

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["recall"] = round(self.recall, 4)
        d["precision"] = round(self.precision, 4)
        return d


def rule_technique(rule: Mapping[str, Any]) -> str | None:
    for tag in rule.get("tags") or []:
        if isinstance(tag, str) and _TECHNIQUE_TAG.match(tag):
            return tag.split(".", 1)[1].upper()
    return None


def evaluate_rule(
    rule: Mapping[str, Any], attack_events: Iterable[TelemetryEvent], benign_events: Iterable[TelemetryEvent]
) -> RuleEvaluation:
    """Run a rule over attack and benign telemetry; invalid rules score zero hits."""
    attack = list(attack_events)
    benign = list(benign_events)
    errors = validate_rule(rule)
    tech = rule_technique(rule)
    category = (rule.get("logsource") or {}).get("category") if isinstance(rule.get("logsource"), Mapping) else None
    technique_events = sum(
        1 for e in attack if tech and e.technique_id == tech and (not category or event_category(e) == category)
    )
    if errors:
        return RuleEvaluation(str(rule.get("id", "")), str(rule.get("title", "")), tech, False, errors, 0, 0,
                              technique_events, 0, len(benign))
    matched = [e for e in attack if rule_matches_event(rule, e)]
    fps = [e for e in benign if rule_matches_event(rule, e)]
    return RuleEvaluation(
        rule["id"], rule["title"], tech, True, [], len(matched),
        sum(1 for e in matched if e.technique_id == tech), technique_events, len(fps), len(benign),
        [e.event_id for e in fps], [e.event_id for e in matched],
    )
