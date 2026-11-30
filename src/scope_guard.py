"""Authorization & scope enforcement.

Every simulation run must (1) acknowledge lab mode and (2) present a target that matches
the explicit allowlist in ``config/scope.json``. Anything else fails closed: a typed
exception is raised and, when a ledger is attached, a tamper-evident audit record is written.

Design notes:
* Hostnames are matched literally. No DNS resolution is ever performed, so a hostname
  cannot be steered out of scope by DNS tricks.
* The allowlist itself is validated at load time: networks must sit inside loopback /
  RFC 1918 / ULA space and hostnames must be single-label or use a lab-only suffix.
  A config that tries to allowlist a public range is rejected, not honored.
* Unparseable input (empty, URLs, wildcards, CIDRs with host bits) is out of scope.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Union

if TYPE_CHECKING:  # pragma: no cover
    from .audit_ledger import AuditLedger

logger = logging.getLogger(__name__)

DEFAULT_SCOPE_PATH = Path(__file__).resolve().parent.parent / "config" / "scope.json"

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# Allowlisted networks must be contained in one of these (loopback, RFC 1918, ULA).
LAB_PERMITTED_NETWORKS: tuple[Network, ...] = tuple(
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")
)
LAB_HOSTNAME_SUFFIXES = (".local", ".lab", ".internal", ".lan", ".test", ".localdomain", ".home.arpa")

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})*$")


class ScopeError(Exception):
    """Base class for all scope / authorization failures."""


class ScopeConfigError(ScopeError):
    """The scope configuration is missing, malformed, or unsafe."""


class ScopeViolationError(ScopeError):
    """A target is outside the authorized scope."""

    def __init__(self, target: str, reason: str) -> None:
        super().__init__(f"target {target!r} is out of scope: {reason}")
        self.target = target
        self.reason = reason


class LabModeRequiredError(ScopeError):
    """The explicit ``--lab-mode`` acknowledgment was not provided."""


def _is_lab_network(net: Network) -> bool:
    return any(net.version == p.version and net.subnet_of(p) for p in LAB_PERMITTED_NETWORKS)


def _is_lab_hostname(name: str) -> bool:
    return "." not in name or name.endswith(LAB_HOSTNAME_SUFFIXES)


def _normalize_hostname(value: str) -> str | None:
    host = value.strip().lower().removesuffix(".")
    return host if _HOSTNAME_RE.fullmatch(host) else None


@dataclass(frozen=True)
class ScopeConfig:
    allowed_hosts: frozenset[str]
    allowed_networks: tuple[Network, ...]

    @classmethod
    def from_dict(cls, data: object) -> "ScopeConfig":
        if not isinstance(data, dict):
            raise ScopeConfigError("scope config must be a JSON object")
        unknown = set(data) - {"version", "description", "allowed_hosts", "allowed_networks"}
        if unknown:
            raise ScopeConfigError(f"unknown scope config key(s): {sorted(unknown)}")
        hosts_raw = data.get("allowed_hosts", [])
        nets_raw = data.get("allowed_networks", [])
        if not isinstance(hosts_raw, list) or not isinstance(nets_raw, list):
            raise ScopeConfigError("allowed_hosts and allowed_networks must be lists")
        if not hosts_raw and not nets_raw:
            raise ScopeConfigError("scope config allows nothing; refusing to run with an empty allowlist")

        hosts: set[str] = set()
        for item in hosts_raw:
            if not isinstance(item, str):
                raise ScopeConfigError(f"allowed_hosts entries must be strings, got {item!r}")
            host = _normalize_hostname(item)
            if host is None:
                raise ScopeConfigError(f"invalid hostname in allowed_hosts: {item!r}")
            if not _is_lab_hostname(host):
                raise ScopeConfigError(
                    f"hostname {item!r} is not a lab hostname (single label or one of {LAB_HOSTNAME_SUFFIXES})"
                )
            hosts.add(host)

        nets: list[Network] = []
        for item in nets_raw:
            if not isinstance(item, str):
                raise ScopeConfigError(f"allowed_networks entries must be strings, got {item!r}")
            try:
                net = ipaddress.ip_network(item.strip(), strict=True)
            except ValueError as exc:
                raise ScopeConfigError(f"invalid network in allowed_networks: {item!r} ({exc})") from exc
            if not _is_lab_network(net):
                raise ScopeConfigError(
                    f"network {item!r} is outside loopback/private lab space and cannot be allowlisted"
                )
            nets.append(net)
        return cls(frozenset(hosts), tuple(nets))

    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_SCOPE_PATH) -> "ScopeConfig":
        p = Path(path)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ScopeConfigError(f"scope file not found: {p}") from exc
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ScopeConfigError(f"cannot read scope file {p}: {exc}") from exc
        return cls.from_dict(data)


class ScopeGuard:
    """Validates targets against a :class:`ScopeConfig` and audits every decision."""

    def __init__(
        self,
        config: ScopeConfig,
        ledger: "AuditLedger | None" = None,
        run_id: str | None = None,
    ) -> None:
        self.config = config
        self._ledger = ledger
        self._run_id = run_id or "unbound"

    @classmethod
    def from_file(
        cls, path: str | Path = DEFAULT_SCOPE_PATH, ledger: "AuditLedger | None" = None, run_id: str | None = None
    ) -> "ScopeGuard":
        return cls(ScopeConfig.from_file(path), ledger, run_id)

    # --------------------------------------------------------------- evaluation
    def _evaluate(self, target: object) -> tuple[str, str | None]:
        """Return ``(normalized_target, None)`` if in scope, else ``(repr, reason)``."""
        if not isinstance(target, str) or not target.strip():
            return repr(target), "empty or non-string target"
        raw = target.strip()

        if "/" in raw:  # CIDR range: must be fully contained in an allowed network
            try:
                net = ipaddress.ip_network(raw, strict=True)
            except ValueError:
                return raw, "malformed CIDR (or host bits set)"
            ok = any(net.version == a.version and net.subnet_of(a) for a in self.config.allowed_networks)
            return (str(net), None) if ok else (str(net), "CIDR is not fully contained in an allowed network")

        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            ip = None
        if ip is not None:
            if ip.version == 6 and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            ok = any(ip.version == a.version and ip in a for a in self.config.allowed_networks)
            return (str(ip), None) if ok else (str(ip), "IP address is not inside any allowed network")

        host = _normalize_hostname(raw)
        if host is None:
            return raw, "not a valid IP address, CIDR, or hostname"
        if host in self.config.allowed_hosts:
            return host, None
        return host, "hostname is not on the allowlist (hostnames are never resolved via DNS)"

    def is_in_scope(self, target: str) -> bool:
        """Pure predicate with no auditing side effects."""
        return self._evaluate(target)[1] is None

    def check(self, target: str) -> str:
        """Return the normalized target or raise :class:`ScopeViolationError` (fail closed)."""
        normalized, reason = self._evaluate(target)
        if reason is not None:
            logger.warning("scope violation", extra={"target": normalized, "reason": reason, "run_id": self._run_id})
            self._audit_denial("scope_violation", {"target": normalized, "reason": reason})
            raise ScopeViolationError(normalized, reason)
        if self._ledger is not None:
            self._ledger.append(self._run_id, "scope_check_passed", {"target": normalized})
        return normalized

    def require_lab_mode(self, lab_mode: bool) -> None:
        """Fail closed unless the operator explicitly acknowledged lab mode."""
        if lab_mode is not True:
            self._audit_denial("lab_mode_missing", {"detail": "--lab-mode acknowledgment not provided"})
            raise LabModeRequiredError(
                "explicit --lab-mode acknowledgment is required: this tool may only be run against "
                "systems you are authorized to test"
            )

    def _audit_denial(self, event_type: str, payload: dict) -> None:
        if self._ledger is None:
            return
        try:
            self._ledger.append(self._run_id, event_type, payload)
        except Exception:  # never let an audit failure mask the original decision
            logger.exception("failed to write audit record", extra={"event_type": event_type})
