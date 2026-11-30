from __future__ import annotations

import pytest

from src.models import Alert, ModelError, TelemetryEvent, is_internal_ip
from tests.helpers import make_event


def test_event_round_trip():
    e = make_event(image="C:\\x\\a.exe", command_line="a.exe -x", label="attack", technique_id="T1059.001")
    assert TelemetryEvent.from_dict(e.to_dict()) == e
    assert e.process_name == "a.exe"


@pytest.mark.parametrize("kw", [
    {"event_type": "bogus"},
    {"label": "evil"},
    {"dest_port": 70000},
    {"dest_port": -1},
    {"dest_port": "443"},
    {"bytes_out": -5},
    {"host": ""},
])
def test_event_validation_rejects_bad_values(kw):
    args = {"event_type": "network_connection", **kw}
    with pytest.raises(ModelError):
        make_event(**args)


def test_from_dict_rejects_unknown_and_missing_fields():
    good = make_event().to_dict()
    with pytest.raises(ModelError, match="unknown"):
        TelemetryEvent.from_dict({**good, "surprise": 1})
    del good["host"]
    with pytest.raises(ModelError):
        TelemetryEvent.from_dict(good)
    with pytest.raises(ModelError):
        TelemetryEvent.from_dict(["not", "a", "dict"])


@pytest.mark.parametrize("ip,expected", [
    ("10.10.0.5", True), ("192.168.1.1", True), ("127.0.0.1", True), ("::1", True),
    ("203.0.113.9", False),   # documentation range is *external* in this project
    ("8.8.8.8", False), ("evil.example", False), ("", False),
])
def test_is_internal_ip(ip, expected):
    assert is_internal_ip(ip) is expected


def test_alert_validation():
    base = dict(alert_id="a", rule_id="r", rule_name="n", severity="high", confidence=0.5, rationale="x",
                description="d", technique_id=None, tactic=None, indicators=[], event_id="e", host="h",
                timestamp="t", anomaly_score=0)
    Alert(**base)
    with pytest.raises(ModelError):
        Alert(**{**base, "severity": "catastrophic"})
    with pytest.raises(ModelError):
        Alert(**{**base, "confidence": 1.5})
