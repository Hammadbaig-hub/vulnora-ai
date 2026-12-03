"""Scope Manager + central Scope Enforcement Engine.

Every scanner, crawler and checker MUST ask the engine before touching a target.
Default deny, exclusions always win, destructive methods never allowed,
rate limits per host, emergency stop, and every decision is audited.
"""

from scope_manager.enforcer import ScanGuard, ScopeEnforcer, ScopeViolation
from scope_manager.parsers import parse_scope
from scope_manager.rules import Decision, InvalidRule, InvalidTarget, evaluate, make_rule, parse_target

__all__ = [
    "Decision",
    "InvalidRule",
    "InvalidTarget",
    "ScanGuard",
    "ScopeEnforcer",
    "ScopeViolation",
    "evaluate",
    "make_rule",
    "parse_scope",
    "parse_target",
]
