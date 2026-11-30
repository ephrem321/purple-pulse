"""Detection & anomaly engine.

Two layers, both operating purely on observable telemetry fields (never on the simulator's
ground-truth ``label`` / ``technique_id``):

1. **Behavioral rules** with stable logic. Each rule also carries a static Sigma template that
   mirrors its logic, so exported Sigma rules can be re-tested against the same fixtures.
2. **Anomaly scoring** (0-100): unusual outbound ports, suspicious command flags, base64 /
   high-entropy arguments, Office-spawns-shell, LOLBin file drops. Scores raise alert
   confidence, and a high score with no rule match yields an anomaly-only alert.
"""
from __future__ import annotations

import copy
import ipaddress
import math
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Iterable

from .models import INTERNAL_NETWORKS, SEVERITIES, Alert, TelemetryEvent, is_internal_ip

ALERT_NAMESPACE = uuid.UUID("6f1c2f0e-4c1e-4f8e-9a53-8f7a3d1b2c40")

COMMON_PORTS = (22, 25, 53, 80, 123, 143, 443, 465, 587, 993, 995)
SUSPICIOUS_PORTS = (1337, 4443, 4444, 5555, 6666, 6667, 9001, 9050, 31337)
WRITABLE_PATH_MARKERS = ("\\Users\\Public\\", "\\AppData\\", "\\Temp\\", "\\ProgramData\\")
KNOWN_GOOD_RUN_VALUES = ("\\Microsoft\\OneDrive\\",)
LOLBIN_DOWNLOADERS = ("certutil.exe", "bitsadmin.exe")
OFFICE_PARENTS = frozenset({"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"})
SHELL_CHILDREN = frozenset({"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"})
POWERSHELL_NAMES = frozenset({"powershell.exe", "pwsh.exe"})
LARGE_TRANSFER_BYTES = 1_000_000
HIGH_ENTROPY_BITS = 4.5

# -EncodedCommand may be abbreviated to any unambiguous prefix (-e, -en, -enc ...) and -ec.
_ENC_FLAGS = ["ec"] + ["encodedcommand"[:i] for i in range(1, len("encodedcommand") + 1)]
_ENC_FLAG_PATTERN = r"(^|\s)[-/](" + "|".join(_ENC_FLAGS) + r")\s+"
_ENC_PAYLOAD_PATTERN = r"[A-Za-z0-9+/=]{16,}"
_ENC_RE = re.compile(_ENC_FLAG_PATTERN + f"(?P<payload>{_ENC_PAYLOAD_PATTERN})", re.IGNORECASE)
_CLEAR_LOG_RE = re.compile(r"\s(cl|clear-log)\s", re.IGNORECASE)
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")
_SUSPICIOUS_FLAGS: dict[str, re.Pattern[str]] = {
    "no_profile": re.compile(r"(?:^|\s)-nop(?:rofile)?\b", re.IGNORECASE),
    "hidden_window": re.compile(r"(?:^|\s)-w(?:indowstyle)?\s+hidden\b", re.IGNORECASE),
    "exec_policy_bypass": re.compile(r"(?:^|\s)-(?:ep|executionpolicy)\s+bypass\b", re.IGNORECASE),
    "non_interactive": re.compile(r"(?:^|\s)-noni(?:nteractive)?\b", re.IGNORECASE),
    "download_cradle": re.compile(
        r"\b(?:downloadstring|downloadfile|invoke-webrequest|frombase64string|invoke-expression|iex)\b", re.IGNORECASE
    ),
}


@dataclass(frozen=True)
class RuleMatch:
    indicators: tuple[str, ...]
    severity: str
    reason: str


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    name: str
    description: str
    technique_id: str
    tactic: str
    event_type: str
    base_confidence: float
    false_positives: tuple[str, ...]
    logsource: dict
    detection: dict
    matcher: Callable[[TelemetryEvent], RuleMatch | None] = field(compare=False)


@dataclass(frozen=True)
class Signal:
    name: str
    weight: int
    detail: str
    technique_id: str | None = None
    tactic: str | None = None


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def _external_dest(event: TelemetryEvent) -> bool:
    """True when the destination is not an internal IP (hostnames and unparsable values count as external)."""
    return bool(event.dest_ip) and not is_internal_ip(event.dest_ip)


def _has_writable_path(text: str) -> bool:
    low = text.lower()
    return any(m.lower() in low for m in WRITABLE_PATH_MARKERS)


def _suspicious_flags(cmd: str) -> list[str]:
    return [name for name, rx in _SUSPICIOUS_FLAGS.items() if rx.search(cmd)]


# ------------------------------------------------------------------ rule matchers
def _match_ps_encoded(e: TelemetryEvent) -> RuleMatch | None:
    if e.process_name not in POWERSHELL_NAMES:
        return None
    m = _ENC_RE.search(e.command_line)
    if not m:
        return None
    extras = _suspicious_flags(e.command_line)
    sev = "high" if extras else "medium"
    ind = ["flag:encoded_command", f"base64_payload_len:{len(m.group('payload'))}"] + [f"flag:{x}" for x in extras]
    return RuleMatch(tuple(ind), sev, "PowerShell launched with an encoded command argument")


def _match_outbound(e: TelemetryEvent) -> RuleMatch | None:
    if not _external_dest(e) or e.dest_port in COMMON_PORTS or e.dest_port == 0:
        return None
    suspicious = e.dest_port in SUSPICIOUS_PORTS
    large = e.bytes_out >= LARGE_TRANSFER_BYTES
    ind = [f"dest_port:{e.dest_port}", f"dest_ip:{e.dest_ip}", f"process:{e.process_name}"]
    if suspicious:
        ind.append("port:known_suspicious")
    if large:
        ind.append(f"bytes_out:{e.bytes_out}")
    return RuleMatch(tuple(ind), "high" if (suspicious or large) else "medium",
                     "Outbound connection to an external host on a non-standard port")


def _match_run_key(e: TelemetryEvent) -> RuleMatch | None:
    target = e.registry_target.lower()
    if not any(m in target for m in ("\\currentversion\\run\\", "\\currentversion\\runonce\\")):
        return None
    data = e.registry_value_data
    if not _has_writable_path(data) or any(k.lower() in data.lower() for k in KNOWN_GOOD_RUN_VALUES):
        return None
    return RuleMatch((f"registry_key:{e.registry_key}", f"value_name:{e.registry_value_name}", f"value_data:{data}"),
                     "high", "Run/RunOnce autostart entry pointing at a user-writable path")


def _match_schtasks(e: TelemetryEvent) -> RuleMatch | None:
    if e.process_name != "schtasks.exe":
        return None
    low = e.command_line.lower()
    if "/create" not in low:
        return None
    risky = [t for t in ("/sc minute", "/sc onlogon", "/ru system") if t in low]
    if _has_writable_path(low):
        risky.append("writable_path")
    if not risky:
        return None
    return RuleMatch(tuple(f"risk:{r}" for r in risky), "medium", "Scheduled task created with risky schedule, account or path")


def _match_log_clear(e: TelemetryEvent) -> RuleMatch | None:
    if e.process_name != "wevtutil.exe":
        return None
    if not _CLEAR_LOG_RE.search(e.command_line):
        return None
    return RuleMatch(("wevtutil:clear-log",), "high", "Windows event log cleared via wevtutil")


def _match_certutil_download(e: TelemetryEvent) -> RuleMatch | None:
    if e.process_name != "certutil.exe":
        return None
    low = e.command_line.lower()
    hits = [f for f in ("-urlcache", "/urlcache") if f in low]
    if not hits:
        return None
    return RuleMatch(tuple(f"flag:{h}" for h in hits), "medium", "certutil used to fetch remote content")


def _match_file_drop(e: TelemetryEvent) -> RuleMatch | None:
    if e.process_name not in LOLBIN_DOWNLOADERS or not _has_writable_path(e.file_path):
        return None
    return RuleMatch((f"process:{e.process_name}", f"file:{e.file_path}"), "medium",
                     "LOLBin wrote a file into a user-writable location")


_WIN = {"product": "windows"}
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def _image_selection(*names: str) -> list[dict[str, list[str]]]:
    """Match a whole basename, optionally preceded by a Windows or POSIX path."""
    names = tuple(sorted(names))
    return [
        {"Image": list(names)},
        {"Image|endswith": [separator + name for name in names for separator in ("\\", "/")]},
    ]


def build_rules() -> tuple[DetectionRule, ...]:
    """The rule catalog. Sigma templates mirror each matcher's logic."""
    writable = list(WRITABLE_PATH_MARKERS)
    return (
        DetectionRule(
            "PP-001", "Suspicious PowerShell Encoded Command",
            "Detects PowerShell started with an -EncodedCommand style argument, a common way to hide script content.",
            "T1059.001", "execution", "process_creation", 0.60,
            ("Management agents and installers that legitimately pass encoded commands",),
            {"category": "process_creation", **_WIN},
            {"selection": {"CommandLine|re|i": _ENC_FLAG_PATTERN + _ENC_PAYLOAD_PATTERN},
             "selection_image": _image_selection(*POWERSHELL_NAMES),
             "condition": "selection and selection_image"},
            _match_ps_encoded,
        ),
        DetectionRule(
            "PP-002", "Outbound Connection To Non-Standard Port",
            "Detects connections to external hosts on ports outside the common service set.",
            "T1041", "exfiltration", "network_connection", 0.55,
            ("Custom internet-facing applications", "Game clients and P2P software"),
            {"category": "network_connection", **_WIN},
            {"selection": {"Initiated": "true", "DestinationIp|re": ".+"},
             "filter_internal": {"DestinationIp|cidr": list(INTERNAL_NETWORKS)},
             "filter_common_ports": {"DestinationPort": [0, *COMMON_PORTS]},
             "condition": "selection and not filter_internal and not filter_common_ports"},
            _match_outbound,
        ),
        DetectionRule(
            "PP-003", "Run Key Persistence From Writable Path",
            "Detects Run/RunOnce registry values that launch binaries from user-writable directories.",
            "T1547.001", "persistence", "registry_event", 0.65,
            ("Per-user installers that register autostart entries under AppData",),
            {"category": "registry_set", **_WIN},
            {"selection": {"TargetObject|contains": ["\\CurrentVersion\\Run\\", "\\CurrentVersion\\RunOnce\\"],
                           "Details|contains": writable},
             "filter_known_good": {"Details|contains": list(KNOWN_GOOD_RUN_VALUES)},
             "condition": "selection and not filter_known_good"},
            _match_run_key,
        ),
        DetectionRule(
            "PP-004", "Scheduled Task Created With Risky Attributes",
            "Detects schtasks /create using minute-level schedules, SYSTEM context or writable-path binaries.",
            "T1053.005", "persistence", "process_creation", 0.55,
            ("Administrators scripting maintenance tasks",),
            {"category": "process_creation", **_WIN},
            {"selection": {"CommandLine|contains": "/create"},
             "selection_image": _image_selection("schtasks.exe"),
             "selection_risky": {"CommandLine|contains": ["/sc minute", "/sc onlogon", "/ru system", *writable]},
             "condition": "selection and selection_image and selection_risky"},
            _match_schtasks,
        ),
        DetectionRule(
            "PP-005", "Windows Event Log Cleared Via Wevtutil",
            "Detects wevtutil used to clear an event log, a common anti-forensics step.",
            "T1070.001", "defense-evasion", "process_creation", 0.75,
            ("Log-rotation scripts run by administrators",),
            {"category": "process_creation", **_WIN},
            {"selection": {"CommandLine|re|i": _CLEAR_LOG_RE.pattern},
             "selection_image": _image_selection("wevtutil.exe"),
             "condition": "selection and selection_image"},
            _match_log_clear,
        ),
        DetectionRule(
            "PP-006", "Certutil Used To Download Content",
            "Detects certutil with -urlcache, which can retrieve remote files.",
            "T1105", "command-and-control", "process_creation", 0.65,
            ("Certificate and CRL retrieval during PKI troubleshooting",),
            {"category": "process_creation", **_WIN},
            {"selection": {"CommandLine|contains": ["-urlcache", "/urlcache"]},
             "selection_image": _image_selection("certutil.exe"),
             "condition": "selection and selection_image"},
            _match_certutil_download,
        ),
        DetectionRule(
            "PP-007", "LOLBin File Write To Writable Directory",
            "Detects certutil or bitsadmin creating files in user-writable directories.",
            "T1105", "command-and-control", "file_event", 0.55,
            ("Software deployment tooling staging files",),
            {"category": "file_event", **_WIN},
            {"selection": {"TargetFilename|contains": writable},
             "selection_image": _image_selection(*LOLBIN_DOWNLOADERS),
             "condition": "selection and selection_image"},
            _match_file_drop,
        ),
    )


RULES: tuple[DetectionRule, ...] = build_rules()


# ------------------------------------------------------------------ anomaly scoring
def score_event(e: TelemetryEvent) -> tuple[int, list[Signal]]:
    """Return an additive 0-100 anomaly score and the contributing signals."""
    signals: list[Signal] = []
    if e.command_line:
        tokens = _B64_TOKEN_RE.findall(e.command_line)
        if tokens:
            longest = max(tokens, key=len)
            signals.append(Signal("base64_like_argument", 25, f"base64-like token of {len(longest)} chars", "T1027", "defense-evasion"))
            ent = shannon_entropy(longest)
            # Base64 of UTF-16LE text (normal -EncodedCommand) is low-entropy (~3.7); compressed,
            # encrypted or random data base64-encodes to ~5.5. 4.5 separates the two.
            if ent >= HIGH_ENTROPY_BITS:
                signals.append(Signal("high_entropy_argument", 20, f"token entropy {ent:.2f} bits/char", "T1027", "defense-evasion"))
        flags = _suspicious_flags(e.command_line)
        if flags:
            tech = ("T1059.001", "execution") if e.process_name in POWERSHELL_NAMES else (None, None)
            signals.append(Signal("suspicious_flags", min(30, 10 * len(flags)), "flags: " + ", ".join(flags), *tech))
    if e.event_type == "process_creation" and e.parent_name in OFFICE_PARENTS and e.process_name in SHELL_CHILDREN:
        signals.append(Signal("office_spawns_shell", 30, f"{e.parent_name} spawned {e.process_name}", "T1204.002", "execution"))
    if e.event_type == "network_connection" and _external_dest(e) and e.dest_port and e.dest_port not in COMMON_PORTS:
        if e.dest_port in SUSPICIOUS_PORTS:
            signals.append(Signal("suspicious_outbound_port", 30, f"port {e.dest_port} is commonly abused", "T1571", "command-and-control"))
        else:
            signals.append(Signal("unusual_outbound_port", 20, f"uncommon external port {e.dest_port}", "T1571", "command-and-control"))
        if e.bytes_out >= LARGE_TRANSFER_BYTES:
            signals.append(Signal("large_outbound_transfer", 10, f"{e.bytes_out} bytes sent", "T1041", "exfiltration"))
    if e.event_type == "file_event" and e.process_name in LOLBIN_DOWNLOADERS and _has_writable_path(e.file_path):
        signals.append(Signal("lolbin_file_drop", 25, f"{e.process_name} wrote {e.file_path}", "T1105", "command-and-control"))
    return min(100, sum(s.weight for s in signals)), signals


class BlueDetector:
    """Evaluates telemetry with behavioral rules plus anomaly scoring."""

    def __init__(self, rules: Iterable[DetectionRule] | None = None, anomaly_threshold: int = 60) -> None:
        if not 1 <= anomaly_threshold <= 100:
            raise ValueError("anomaly_threshold must be within 1..100")
        self.rules = tuple(rules) if rules is not None else RULES
        self.anomaly_threshold = anomaly_threshold

    def analyze_event(self, event: TelemetryEvent) -> list[Alert]:
        score, signals = score_event(event)
        alerts: list[Alert] = []
        for rule in self.rules:
            if rule.event_type != event.event_type:
                continue
            match = rule.matcher(event)
            if match is None:
                continue
            confidence = round(min(0.99, rule.base_confidence + 0.25 * score / 100), 2)
            sig_txt = "; ".join(f"{s.name} (+{s.weight}: {s.detail})" for s in signals) or "none"
            rationale = (
                f"{match.reason}. Rule fidelity {rule.base_confidence:.2f}; anomaly score {score}/100 "
                f"from signals [{sig_txt}], giving confidence {confidence:.2f}. "
                f"Known benign overlap: {'; '.join(rule.false_positives)}."
            )
            alerts.append(Alert(
                alert_id=str(uuid.uuid5(ALERT_NAMESPACE, f"{event.event_id}:{rule.rule_id}")),
                rule_id=rule.rule_id, rule_name=rule.name, severity=match.severity, confidence=confidence,
                rationale=rationale, description=rule.description, technique_id=rule.technique_id, tactic=rule.tactic,
                indicators=list(match.indicators), event_id=event.event_id, host=event.host, timestamp=event.timestamp,
                anomaly_score=score, false_positives=list(rule.false_positives),
                sigma={"logsource": copy.deepcopy(rule.logsource), "detection": copy.deepcopy(rule.detection)},
            ))
        if not alerts and score >= self.anomaly_threshold:
            alerts.append(self._anomaly_alert(event, score, signals))
        return alerts

    def analyze(self, events: Iterable[TelemetryEvent]) -> list[Alert]:
        out: list[Alert] = []
        for event in events:
            out.extend(self.analyze_event(event))
        return out

    @staticmethod
    def _anomaly_alert(event: TelemetryEvent, score: int, signals: list[Signal]) -> Alert:
        lead = next((s for s in sorted(signals, key=lambda s: -s.weight) if s.technique_id), None)
        confidence = round(min(0.9, 0.30 + 0.50 * score / 100), 2)
        sig_txt = "; ".join(f"{s.name} (+{s.weight}: {s.detail})" for s in signals)
        return Alert(
            alert_id=str(uuid.uuid5(ALERT_NAMESPACE, f"{event.event_id}:PP-ANOM")),
            rule_id="PP-ANOM", rule_name="High Anomaly Score Without Rule Match",
            severity="high" if score >= 85 else "medium", confidence=confidence,
            rationale=f"No behavioral rule matched, but anomaly score {score}/100 exceeded the threshold from signals [{sig_txt}].",
            description="Event is statistically unusual but not covered by a stable detection rule.",
            technique_id=lead.technique_id if lead else None, tactic=lead.tactic if lead else None,
            indicators=[s.name for s in signals], event_id=event.event_id, host=event.host,
            timestamp=event.timestamp, anomaly_score=score,
            false_positives=["Unreviewed; anomaly-only alerts are not exportable as Sigma rules"], sigma=None,
        )
