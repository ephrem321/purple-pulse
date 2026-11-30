"""Guards the non-code deliverables: pinned deps, hardened container config, no stubs."""
from __future__ import annotations

import re

import yaml

from tests.conftest import ROOT


def test_requirements_are_pinned_and_minimal():
    lines = [l.strip() for l in (ROOT / "requirements.txt").read_text().splitlines() if l.strip() and not l.startswith("#")]
    assert lines and all(re.fullmatch(r"[A-Za-z0-9_.-]+==\d+(\.\d+)*", l) for l in lines)
    assert {l.split("==")[0].lower() for l in lines} == {"pyyaml", "pytest"}


def test_no_placeholders_or_stubs_in_source():
    banned = re.compile(r"\bTODO\b|\bFIXME\b|NotImplementedError|\.\.\.\s*#\s*placeholder", re.IGNORECASE)
    files = list((ROOT / "src").glob("*.py")) + [ROOT / "main.py"]
    offenders = [f.name for f in files if banned.search(f.read_text())]
    assert offenders == []


def test_compose_is_network_isolated_and_hardened():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    assert compose["services"], "no services"
    for name, svc in compose["services"].items():
        assert svc.get("network_mode") == "none", f"{name} must have no network"
        assert svc.get("cap_drop") == ["ALL"], name
        assert svc.get("read_only") is True, name
        assert "no-new-privileges:true" in svc.get("security_opt", []), name
        assert str(svc.get("user", "")).split(":")[0] not in ("", "0", "root"), name


def test_dockerfile_runs_as_non_root_with_pinned_base():
    text = (ROOT / "Dockerfile").read_text()
    assert re.search(r"^FROM python:3\.\d+(\.\d+)?-slim", text, re.MULTILINE)
    assert re.search(r"^USER\s+(?!root)\S+", text, re.MULTILINE)
    assert "requirements.txt" in text


def test_readme_has_required_sections():
    text = (ROOT / "README.md").read_text()
    for heading in ("Architecture", "Threat model", "Authorized use", "Setup", "Example output"):
        assert re.search(rf"^#+ .*{heading}", text, re.IGNORECASE | re.MULTILINE), heading
    assert "```mermaid" in text
