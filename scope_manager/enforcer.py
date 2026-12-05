"""Central Scope Enforcement Engine.

EVERY module that sends traffic (crawler, scanner, API checker, tool adapter)
must go through this engine:

    guard = enforcer.guard(program_id, actor="recon")
    guard.check("https://app.example.com/login")      # raises ScopeViolation if blocked
    guard.wait_turn("app.example.com")                 # respects the rate limit

Checks, in order (any failure = BLOCKED and audited):
  1. Global emergency stop is off.
  2. The program exists and is active.
  3. The HTTP method is allowed (destructive methods are never allowed).
  4. Scope rules (see scope_manager.rules) -> default deny.
  5. DNS guard (traffic only): an in-scope name that resolves to an internal address
     not explicitly in scope is blocked (see scope_manager.registry).
Every decision, allowed or blocked, is written to the audit log.
A ScanGuard halts permanently after its first violation.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import select
from sqlalchemy.orm import Session

from database import audit
from database.enums import AuditDecision
from database.models import AppSetting, Asset, Program, ScopeRule
from database.session import Database
from scope_manager.rate_limiter import RateLimiter
from scope_manager.registry import Resolver, check_resolution
from scope_manager.rules import Decision, Rule, evaluate, make_rule

logger = logging.getLogger("bughunter.scope")

# Never allowed, whatever a program says: they modify or delete data.
FORBIDDEN_METHODS = frozenset({"PUT", "PATCH", "DELETE", "TRACE", "CONNECT"})
SAFE_DEFAULT_METHODS = ("GET", "HEAD", "OPTIONS")
CONFIGURABLE_METHODS = ("GET", "HEAD", "OPTIONS", "POST")
EMERGENCY_STOP_KEY = "emergency_stop"
NETWORK_KEY = "network_features"


class ScopeViolation(Exception):
    def __init__(self, decision: Decision) -> None:
        super().__init__(f"BLOCKED {decision.target}: {decision.reason}")
        self.decision = decision


def parse_methods(value: str | None) -> set[str]:
    return {m.strip().upper() for m in (value or "").split(",") if m.strip()}


def load_rules(db: Session, program_id: int) -> list[Rule]:
    rows = db.scalars(select(ScopeRule).where(ScopeRule.program_id == program_id))
    rules: list[Rule] = []
    for row in rows:
        try:
            rules.append(make_rule(row.rule_type, row.target_type, row.value, row.id))
        except ValueError:
            # A corrupt in-scope rule is ignored (narrower scope). A corrupt
            # exclusion cannot be honoured, so we refuse to evaluate at all.
            if row.rule_type == "out_of_scope":
                raise
            logger.warning("ignoring invalid in-scope rule id=%s value=%r", row.id, row.value)
    return rules


class ScopeEnforcer:
    def __init__(self, database: Database, global_max_rps: float, rate_limiter: RateLimiter | None = None,
                 network_default: bool = True, dns_guard: bool = False, resolver: Resolver | None = None) -> None:
        self.database = database
        self.global_max_rps = global_max_rps
        self.rate_limiter = rate_limiter or RateLimiter()
        self.network_default = network_default
        self.dns_guard = dns_guard
        self.resolver = resolver

    # ------------------------------------------------------------------ sessions
    @contextmanager
    def _session(self, db: Session | None) -> Iterator[Session]:
        if db is not None:
            yield db
        else:
            with self.database.session() as own:
                yield own

    # ------------------------------------------------------------ emergency stop
    def is_stopped(self, db: Session | None = None) -> bool:
        with self._session(db) as s:
            setting = s.get(AppSetting, EMERGENCY_STOP_KEY)
            return bool(setting and setting.value == "on")

    def set_emergency_stop(self, active: bool, *, actor: str = "user", reason: str = "", db: Session | None = None) -> None:
        with self._session(db) as s:
            setting = s.get(AppSetting, EMERGENCY_STOP_KEY) or AppSetting(key=EMERGENCY_STOP_KEY, value="off")
            setting.value = "on" if active else "off"
            s.add(setting)
            audit.record(
                s,
                "scope.emergency_stop" if active else "scope.emergency_resume",
                actor=actor,
                decision=AuditDecision.BLOCKED if active else AuditDecision.INFO,
                details={"reason": reason},
            )
        logger.warning("emergency stop %s by %s %s", "ON" if active else "OFF", actor, reason)

    # --------------------------------------------------------- network features
    def network_enabled(self, db: Session | None = None) -> bool:
        """Recon / safe checks may only send traffic when this is on (off by default in the app)."""
        with self._session(db) as s:
            setting = s.get(AppSetting, NETWORK_KEY)
            return self.network_default if setting is None else setting.value == "on"

    def set_network_enabled(self, enabled: bool, *, actor: str = "user", reason: str = "",
                            db: Session | None = None) -> None:
        with self._session(db) as s:
            setting = s.get(AppSetting, NETWORK_KEY) or AppSetting(key=NETWORK_KEY, value="off")
            setting.value = "on" if enabled else "off"
            s.add(setting)
            audit.record(s, "scope.network_enabled" if enabled else "scope.network_disabled", actor=actor,
                         decision=AuditDecision.INFO if enabled else AuditDecision.BLOCKED,
                         details={"reason": reason})
        logger.warning("network features %s by %s %s", "ENABLED" if enabled else "DISABLED", actor, reason)

    # -------------------------------------------------------------------- checks
    def effective_rps(self, program: Program) -> float:
        return min(program.max_requests_per_second or self.global_max_rps, self.global_max_rps)

    def evaluate(self, db: Session, program_id: int, target: str, method: str = "GET", traffic: bool = True) -> Decision:
        """Pure decision (no audit). Use `check` for anything that sends traffic.

        `traffic=False` is only for the manual "would this be allowed?" test, which sends nothing.
        """
        method = (method or "GET").upper()
        if self.is_stopped(db):
            return Decision(False, "emergency stop is active", str(target)[:2000])
        if traffic and not self.network_enabled(db):
            return Decision(False, "network features are disabled (enable them on the Reconnaissance page)",
                            str(target)[:2000])
        program = db.get(Program, program_id)
        if program is None:
            return Decision(False, "unknown program; authorization unclear", str(target)[:2000])
        if program.archived:
            return Decision(False, "program is archived", str(target)[:2000])
        if not program.is_active:
            return Decision(False, "program is inactive", str(target)[:2000])
        if method in FORBIDDEN_METHODS:
            return Decision(False, f"method {method} is never allowed (destructive)", str(target)[:2000])
        allowed_methods = parse_methods(program.allowed_methods) - FORBIDDEN_METHODS
        if method not in allowed_methods:
            return Decision(False, f"method {method} not allowed for this program", str(target)[:2000])
        try:
            rules = load_rules(db, program_id)
        except ValueError:
            return Decision(False, "a stored out-of-scope rule is invalid; fix scope before testing", str(target)[:2000])
        decision = evaluate(target, rules)
        if decision.allowed and traffic and self.dns_guard:
            verdict = check_resolution(target, rules, self.resolver)
            if not verdict.allowed:
                return Decision(False, verdict.reason, decision.target, decision.matched_rule, decision.host,
                                "out_of_scope")
        return decision

    def check(
        self,
        program_id: int,
        target: str,
        *,
        method: str = "GET",
        actor: str = "system",
        action: str = "scope.check",
        db: Session | None = None,
        traffic: bool = True,
    ) -> Decision:
        """Evaluate and write the decision to the audit log."""
        with self._session(db) as s:
            decision = self.evaluate(s, program_id, target, method, traffic=traffic)
            audit.record(
                s,
                action,
                actor=actor,
                target=decision.target,
                decision=AuditDecision.ALLOWED if decision.allowed else AuditDecision.BLOCKED,
                program_id=program_id,
                details={"method": method.upper(), "reason": decision.reason, "rule": decision.matched_rule},
            )
        if not decision.allowed:
            logger.info("BLOCKED program=%s actor=%s target=%s reason=%s", program_id, actor, decision.target, decision.reason)
        return decision

    def require(self, program_id: int, target: str, **kwargs) -> Decision:
        decision = self.check(program_id, target, **kwargs)
        if not decision.allowed:
            raise ScopeViolation(decision)
        return decision

    # ---------------------------------------------------------------- rate limit
    def wait_turn(self, program_id: int, host: str, db: Session | None = None) -> float:
        with self._session(db) as s:
            program = s.get(Program, program_id)
            rps = self.effective_rps(program) if program else self.global_max_rps
        return self.rate_limiter.acquire((program_id, host.lower()), rps)

    async def wait_turn_async(self, program_id: int, host: str) -> float:
        with self._session(None) as s:
            program = s.get(Program, program_id)
            rps = self.effective_rps(program) if program else self.global_max_rps
        return await self.rate_limiter.acquire_async((program_id, host.lower()), rps)

    # -------------------------------------------------------------------- assets
    def reclassify_assets(self, db: Session, program_id: int) -> int:
        """Re-check every stored asset after scope changes. Returns how many changed."""
        try:
            rules = load_rules(db, program_id)
        except ValueError:
            rules = []
        changed = 0
        for asset in db.scalars(select(Asset).where(Asset.program_id == program_id)):
            decision = evaluate(asset.url or asset.host, rules)
            if asset.scope_status != decision.scope_status:
                asset.scope_status = decision.scope_status
            if asset.in_scope != decision.allowed or asset.scope_reason != decision.reason:
                if asset.in_scope != decision.allowed:
                    from reconnaissance.inventory import record_changes  # local import: avoids a cycle
                    record_changes(asset, {"in_scope": [asset.in_scope, decision.allowed]}, "scope-change")
                asset.in_scope = decision.allowed
                asset.scope_reason = decision.reason
                changed += 1
        return changed

    def guard(self, program_id: int, actor: str) -> ScanGuard:
        return ScanGuard(self, program_id, actor)


class ScanGuard:
    """Per-scan wrapper: the first blocked target halts the whole scan."""

    def __init__(self, enforcer: ScopeEnforcer, program_id: int, actor: str) -> None:
        self.enforcer = enforcer
        self.program_id = program_id
        self.actor = actor
        self.halted: Decision | None = None

    def check(self, target: str, method: str = "GET") -> Decision:
        if self.halted is not None:
            raise ScopeViolation(Decision(False, f"scan halted earlier: {self.halted.reason}", target))
        decision = self.enforcer.check(self.program_id, target, method=method, actor=self.actor)
        if not decision.allowed:
            self.halted = decision
            raise ScopeViolation(decision)
        return decision

    def wait_turn(self, host: str) -> float:
        return self.enforcer.wait_turn(self.program_id, host)

    async def wait_turn_async(self, host: str) -> float:
        return await self.enforcer.wait_turn_async(self.program_id, host)
