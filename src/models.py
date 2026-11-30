"""Shared data models: telemetry events and alerts."""
from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Mapping

EVENT_TYPES = ("process_creation", "network_connection", "file_event", "registry_event")
SEVERITIES = ("informational", "low", "medium", "high", "critical")
LABELS = ("attack", "benign", "unknown")

# Networks treated as "internal". Deliberately explicit: Python's ``is_private`` also
# covers documentation ranges (e.g. 203.0.113.0/24) which this project uses to represent
# *external* simulated destinations.
INTERNAL_NETWORKS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "::1/128",
    "fe80::/10",
    "fc00::/7",
)
_INTERNAL = tuple(ipaddress.ip_network(n) for n in INTERNAL_NETWORKS)


class ModelError(ValueError):
    """Raised when a telemetry event or alert fails validation."""


def is_internal_ip(value: str) -> bool:
    """True if ``value`` is an IP inside an internal range. Non-IP strings return False."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in net for net in _INTERNAL if net.version == ip.version)


def basename(path: str) -> str:
    """Lower-cased final path component for Windows- or POSIX-style paths."""
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


@dataclass(frozen=True)
class TelemetryEvent:
    """A single structured telemetry record.

    ``label``, ``scenario``, ``technique_id`` and ``tactic`` are simulator ground truth
    used only for scoring. The detector never reads them.
    """

    event_id: str
    timestamp: str
    host: str
    event_type: str
    label: str = "unknown"
    scenario: str = ""
    technique_id: str | None = None
    tactic: str | None = None
    user: str = ""
    image: str = ""
    command_line: str = ""
    parent_image: str = ""
    dest_ip: str = ""
    dest_port: int = 0
    protocol: str = ""
    bytes_out: int = 0
    file_path: str = ""
    registry_key: str = ""
    registry_value_name: str = ""
    registry_value_data: str = ""

    def __post_init__(self) -> None:
        if self.event_type not in EVENT_TYPES:
            raise ModelError(f"invalid event_type {self.event_type!r}; expected one of {EVENT_TYPES}")
        if self.label not in LABELS:
            raise ModelError(f"invalid label {self.label!r}; expected one of {LABELS}")
        for name in ("event_id", "timestamp", "host"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ModelError(f"{name} must be a non-empty string")
        for name in ("dest_port", "bytes_out"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ModelError(f"{name} must be an integer")
        if not 0 <= self.dest_port <= 65535:
            raise ModelError("dest_port must be within 0..65535")
        if self.bytes_out < 0:
            raise ModelError("bytes_out must be >= 0")
        for name in (
            "scenario", "user", "image", "command_line", "parent_image", "dest_ip", "protocol",
            "file_path", "registry_key", "registry_value_name", "registry_value_data",
        ):
            if not isinstance(getattr(self, name), str):
                raise ModelError(f"{name} must be a string")
        for name in ("technique_id", "tactic"):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise ModelError(f"{name} must be a string or null")

    @property
    def process_name(self) -> str:
        return basename(self.image)

    @property
    def parent_name(self) -> str:
        return basename(self.parent_image)

    @property
    def registry_target(self) -> str:
        return f"{self.registry_key}\\{self.registry_value_name}" if self.registry_value_name else self.registry_key

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TelemetryEvent":
        if not isinstance(data, Mapping):
            raise ModelError("telemetry record must be a JSON object")
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ModelError(f"unknown telemetry field(s): {sorted(unknown)}")
        try:
            return cls(**dict(data))
        except TypeError as exc:  # missing required fields
            raise ModelError(str(exc)) from exc


@dataclass
class Alert:
    """Structured detection result."""

    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    confidence: float
    rationale: str
    description: str
    technique_id: str | None
    tactic: str | None
    indicators: list[str]
    event_id: str
    host: str
    timestamp: str
    anomaly_score: int
    false_positives: list[str] = field(default_factory=list)
    # Static Sigma template for the rule that fired: {"logsource": {...}, "detection": {...}}.
    # None for anomaly-only alerts, which have no stable rule logic to export.
    sigma: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ModelError(f"invalid severity {self.severity!r}")
        if not 0.0 <= self.confidence <= 1.0:
            raise ModelError("confidence must be within 0..1")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
