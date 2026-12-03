"""Phase 2: enforcement engine, audit trail, rate limiter, kill switch."""

import asyncio

import pytest
from sqlalchemy import select

from database.models import Asset, AuditLog, Program, ScopeRule
from scope_manager.enforcer import ScopeEnforcer, ScopeViolation
from scope_manager.rate_limiter import RateLimiter


@pytest.fixture
def program_id(database):
    with database.session() as db:
        program = Program(name="Acme", platform="custom", max_requests_per_second=2.0)
        program.scope_rules += [
            ScopeRule(rule_type="in_scope", target_type="wildcard", value="*.acme.test"),
            ScopeRule(rule_type="out_of_scope", target_type="domain", value="admin.acme.test"),
        ]
        db.add(program)
        db.flush()
        return program.id


@pytest.fixture
def enforcer(database):
    return ScopeEnforcer(database, global_max_rps=5.0)


def audit_rows(database):
    with database.session() as db:
        return list(db.scalars(select(AuditLog).order_by(AuditLog.id)))


def test_allowed_and_blocked_are_both_audited(database, enforcer, program_id):
    assert enforcer.check(program_id, "https://app.acme.test/").allowed
    assert not enforcer.check(program_id, "https://admin.acme.test/").allowed
    rows = audit_rows(database)
    assert [r.decision for r in rows] == ["allowed", "blocked"]
    assert rows[1].details["reason"] == "matches an out-of-scope rule"


def test_unknown_and_inactive_program_blocked(database, enforcer, program_id):
    assert "unknown program" in enforcer.check(999, "https://app.acme.test/").reason
    with database.session() as db:
        db.get(Program, program_id).is_active = False
    assert "inactive" in enforcer.check(program_id, "https://app.acme.test/").reason


def test_method_policy(database, enforcer, program_id):
    assert enforcer.check(program_id, "https://app.acme.test/", method="HEAD").allowed
    assert "not allowed" in enforcer.check(program_id, "https://app.acme.test/", method="POST").reason
    with database.session() as db:
        db.get(Program, program_id).allowed_methods = "GET,POST,DELETE"
    assert enforcer.check(program_id, "https://app.acme.test/", method="POST").allowed
    # DELETE is never allowed, even if a program lists it.
    assert "never allowed" in enforcer.check(program_id, "https://app.acme.test/", method="DELETE").reason


def test_emergency_stop_blocks_everything(database, enforcer, program_id):
    enforcer.set_emergency_stop(True, reason="test")
    assert enforcer.is_stopped()
    assert "emergency stop" in enforcer.check(program_id, "https://app.acme.test/").reason
    enforcer.set_emergency_stop(False)
    assert enforcer.check(program_id, "https://app.acme.test/").allowed


def test_scan_guard_halts_after_first_violation(enforcer, program_id):
    guard = enforcer.guard(program_id, actor="recon")
    guard.check("https://app.acme.test/")
    with pytest.raises(ScopeViolation):
        guard.check("https://evil.test/")
    # Even an in-scope target is refused once the scan is halted.
    with pytest.raises(ScopeViolation, match="halted"):
        guard.check("https://app.acme.test/")


def test_require_raises(enforcer, program_id):
    with pytest.raises(ScopeViolation):
        enforcer.require(program_id, "https://not-acme.test/")


def test_reclassify_assets(database, enforcer, program_id):
    with database.session() as db:
        db.add_all(
            [
                Asset(program_id=program_id, host="app.acme.test", in_scope=False),
                Asset(program_id=program_id, host="admin.acme.test", in_scope=True),
            ]
        )
    with database.session() as db:
        assert enforcer.reclassify_assets(db, program_id) == 2
    with database.session() as db:
        result = {a.host: a.in_scope for a in db.scalars(select(Asset))}
    assert result == {"app.acme.test": True, "admin.acme.test": False}


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def test_rate_limiter_spaces_requests():
    clock = FakeClock()
    limiter = RateLimiter(clock)
    waits = [limiter.reserve(("p", "h"), 2.0) for _ in range(4)]
    assert waits == [0.0, 0.5, 1.0, 1.5]
    assert limiter.reserve(("p", "other-host"), 2.0) == 0.0   # separate host, separate budget
    clock.now += 10
    assert limiter.reserve(("p", "h"), 2.0) == 0.0


def test_effective_rps_never_above_global(database, enforcer, program_id):
    with database.session() as db:
        program = db.get(Program, program_id)
        program.max_requests_per_second = 50
        assert enforcer.effective_rps(program) == 5.0


def test_async_wait_turn(enforcer, program_id):
    async def run():
        await enforcer.wait_turn_async(program_id, "app.acme.test")
        return await enforcer.wait_turn_async(program_id, "app.acme.test")

    assert 0.4 <= asyncio.run(run()) <= 0.5   # second call waits ~1/2 s at 2 rps
