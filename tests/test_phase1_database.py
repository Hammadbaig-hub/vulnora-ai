"""Phase 1 tests: database models, relationships and cascades."""

from sqlalchemy import func, select

from database import audit
from database.enums import AuditDecision, FindingStatus
from database.models import Asset, AuditLog, Evidence, Finding, Program, ScopeRule


def test_models_relationships_and_cascade(database):
    with database.session() as db:
        program = Program(name="Acme", platform="bugcrowd")
        program.scope_rules.append(ScopeRule(rule_type="in_scope", target_type="wildcard", value="*.acme.test"))
        program.assets.append(Asset(host="app.acme.test", in_scope=True))
        finding = Finding(title="Reflected input", category="xss", status=FindingStatus.POTENTIAL)
        finding.evidence.append(Evidence(url="https://app.acme.test/?q=x", method="GET", status_code=200))
        program.findings.append(finding)
        db.add(program)

    with database.session() as db:
        program = db.scalar(select(Program).where(Program.name == "Acme"))
        assert program.assets[0].in_scope is True
        assert program.findings[0].evidence[0].status_code == 200
        audit.record(db, "test.blocked", decision=AuditDecision.BLOCKED, program_id=program.id)
        db.delete(program)

    with database.session() as db:
        for model in (Program, ScopeRule, Asset, Finding, Evidence):
            assert db.scalar(select(func.count()).select_from(model)) == 0
        # Audit entries are kept even after the program is gone.
        assert db.scalar(select(func.count()).select_from(AuditLog)) == 1


def test_asset_defaults_to_out_of_scope(database):
    """Default deny: an asset is never in scope unless something proves it."""
    with database.session() as db:
        program = Program(name="Deny", platform="custom")
        program.assets.append(Asset(host="unknown.example"))
        db.add(program)
    with database.session() as db:
        assert db.scalar(select(Asset)).in_scope is False
