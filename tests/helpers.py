"""Small builders shared by the test modules."""
from __future__ import annotations

import uuid
from typing import Any

from src.models import TelemetryEvent

SYSTEM32 = "C:\\Windows\\System32"
PS = f"{SYSTEM32}\\WindowsPowerShell\\v1.0\\powershell.exe"


def make_event(event_type: str = "process_creation", **kw: Any) -> TelemetryEvent:
    kw.setdefault("event_id", str(uuid.uuid4()))
    kw.setdefault("timestamp", "2026-01-15T09:00:00.000Z")
    kw.setdefault("host", "127.0.0.1")
    return TelemetryEvent(event_type=event_type, **kw)


def make_rule(detection: dict, category: str = "process_creation", **overrides: Any) -> dict:
    rule = {
        "title": "Test Rule",
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": "unit-test rule",
        "author": "tests",
        "date": "2026-01-15",
        "tags": ["attack.execution", "attack.t1059.001"],
        "logsource": {"category": category, "product": "windows"},
        "detection": detection,
        "level": "low",
    }
    rule.update(overrides)
    return rule
