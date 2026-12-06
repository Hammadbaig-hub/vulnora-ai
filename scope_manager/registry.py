"""Scope Registry: one place that classifies every asset and every discovered destination.

    status = classify(target, rules)       # in_scope | out_of_scope | unknown | invalid

Rules of the registry (they never change, whatever a module or model says):
  * Every asset carries a ScopeStatus. Only IN_SCOPE assets may be analysed.
  * OUT_OF_SCOPE (explicit exclusion) and UNKNOWN (no rule covers it) are rejected.
  * Scope is never expanded silently: wildcards are not enumerated, discovered hosts and
    redirect destinations are classified and audited but never added to the scope.
  * Every classification change is written to the audit log.

The DNS guard closes a classic bypass: an in-scope *name* that resolves to an internal
address (127.0.0.1, 10.x, 169.254.169.254, ...) is blocked unless that address itself is
explicitly in scope (or the in-scope name is a local development name such as *.localhost).
"""

from __future__ import annotations

import ipaddress
import logging
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urljoin

from sqlalchemy import select
from sqlalchemy.orm import Session

from database import audit
from database.enums import AuditDecision, ScopeStatus, TargetType
from database.models import Asset, Endpoint
from scope_manager.rules import Decision, InvalidTarget, Rule, evaluate, parse_target

logger = logging.getLogger("bughunter.scope.registry")

Resolver = Callable[[str], list[str]]
LOCAL_DEV_SUFFIXES = (".localhost",)
LOCAL_DEV_NAMES = frozenset({"localhost"})


def classify(target: str, rules: list[Rule]) -> tuple[ScopeStatus, Decision]:
    decision = evaluate(target, rules)
    return ScopeStatus(decision.scope_status), decision


# --------------------------------------------------------------------------- DNS guard
def system_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({info[4][0] for info in infos})


def _is_internal(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return not ip.is_global or ip.is_multicast


def _explicitly_listed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, rules: Iterable[Rule]) -> bool:
    for rule in rules:
        if rule.is_exclusion:
            continue
        if rule.target_type == TargetType.IP and ipaddress.ip_address(rule.value) == ip:
            return True
        if rule.target_type == TargetType.CIDR and ip in ipaddress.ip_network(rule.value):
            return True
        if rule.target_type == TargetType.URL:
            try:
                if parse_target(rule.value).ip == ip:
                    return True
            except InvalidTarget:
                continue
    return False


@dataclass(frozen=True)
class DnsVerdict:
    allowed: bool
    reason: str
    addresses: tuple[str, ...] = ()


def check_resolution(target: str, rules: list[Rule], resolver: Resolver | None = None) -> DnsVerdict:
    """Block in-scope names that resolve to internal addresses not explicitly in scope."""
    try:
        parsed = parse_target(target)
    except InvalidTarget as exc:
        return DnsVerdict(False, f"invalid target: {exc}")
    if parsed.ip is not None:
        return DnsVerdict(True, "literal IP address (checked by the scope rules)", (str(parsed.ip),))
    host = parsed.host
    if host in LOCAL_DEV_NAMES or host.endswith(LOCAL_DEV_SUFFIXES):
        # The researcher explicitly scoped a local development name (e.g. the practice lab).
        return DnsVerdict(True, "local development name explicitly in scope")
    addresses = (resolver or system_resolver)(host)
    if not addresses:
        return DnsVerdict(True, "host did not resolve (the request will fail on its own)")
    for raw in addresses:
        try:
            ip = ipaddress.ip_address(raw.split("%", 1)[0])
        except ValueError:
            return DnsVerdict(False, f"resolver returned an unparseable address: {raw}", tuple(addresses))
        if _is_internal(ip) and not _explicitly_listed(ip, rules):
            return DnsVerdict(False, f"{host} resolves to internal address {ip}, which is not explicitly in scope "
                                     "(possible DNS-based scope bypass)", tuple(addresses))
    return DnsVerdict(True, "resolves to public addresses", tuple(addresses))


# --------------------------------------------------------------------- redirects / discovery
def validate_redirect(base_url: str, location: str, rules: list[Rule]) -> tuple[ScopeStatus, Decision, str]:
    """Classify where a redirect would lead. Redirects are never followed automatically."""
    destination = urljoin(base_url, location or "")
    status, decision = classify(destination, rules)
    return status, decision, destination


def record_discovered(db: Session, program_id: int, url: str, rules: list[Rule], *, source: str,
                      actor: str = "registry") -> ScopeStatus:
    """Audit a destination found during analysis (link, redirect, API doc). Nothing is added to scope."""
    status, decision = classify(url, rules)
    audit.record(db, "scope.discovered", actor=actor, target=decision.target, program_id=program_id,
                 decision=AuditDecision.ALLOWED if status == ScopeStatus.IN_SCOPE else AuditDecision.BLOCKED,
                 details={"status": str(status), "reason": decision.reason, "source": source,
                          "rule": decision.matched_rule})
    return status


# ---------------------------------------------------------------------------- assets
@dataclass
class RegistrySummary:
    in_scope: int = 0
    out_of_scope: int = 0
    unknown: int = 0
    invalid: int = 0
    changed: int = 0
    endpoints_in_scope: int = 0
    endpoints_rejected: int = 0

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def sync_program(db: Session, program_id: int, rules: list[Rule], *, actor: str = "registry") -> RegistrySummary:
    """(Re)classify every asset and endpoint of a program and audit every change."""
    summary = RegistrySummary()
    for asset in db.scalars(select(Asset).where(Asset.program_id == program_id)):
        status, decision = classify(asset.url or asset.host, rules)
        setattr(summary, str(status), getattr(summary, str(status)) + 1)
        if asset.scope_status != status or asset.in_scope != decision.allowed:
            if asset.in_scope != decision.allowed or asset.scope_status is not None:
                from reconnaissance.inventory import record_changes  # local import: avoids a cycle
                record_changes(asset, {"scope_status": [asset.scope_status, str(status)]}, "scope-registry")
            audit.record(db, "scope.classify", actor=actor, target=decision.target, program_id=program_id,
                         decision=AuditDecision.ALLOWED if decision.allowed else AuditDecision.BLOCKED,
                         details={"asset_id": asset.id, "from": asset.scope_status, "to": str(status),
                                  "reason": decision.reason, "rule": decision.matched_rule})
            asset.scope_status = str(status)
            asset.in_scope = decision.allowed
            asset.scope_reason = decision.reason
            summary.changed += 1
    for endpoint in db.scalars(select(Endpoint).where(Endpoint.program_id == program_id)):
        decision = evaluate(endpoint.url, rules)
        if endpoint.in_scope != decision.allowed:
            endpoint.in_scope = decision.allowed
            endpoint.scope_reason = decision.reason
            summary.changed += 1
        if decision.allowed:
            summary.endpoints_in_scope += 1
        else:
            summary.endpoints_rejected += 1
    db.flush()
    return summary
