"""Scope Manager endpoints: rules, import, target checks, emergency stop."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.deps import get_db, get_enforcer
from backend.schemas import (
    EmergencyStopIn,
    ScopeCheckIn,
    ScopeDecisionOut,
    ScopeImportIn,
    ScopeImportOut,
    ScopeRuleCreate,
    ScopeRuleOut,
    ScopeStatusOut,
)
from database import audit
from database.models import Program, ScopeRule
from scope_manager.enforcer import FORBIDDEN_METHODS, ScopeEnforcer
from scope_manager.parsers import parse_scope
from scope_manager.rules import InvalidRule, classify, make_rule

router = APIRouter(prefix="/api", tags=["scope"])


def _program_or_404(db: Session, program_id: int) -> Program:
    program = db.get(Program, program_id)
    if program is None:
        raise HTTPException(status_code=404, detail="Program not found")
    return program


def _existing_labels(db: Session, program_id: int) -> set[tuple[str, str, str]]:
    rows = db.scalars(select(ScopeRule).where(ScopeRule.program_id == program_id))
    return {(r.rule_type, r.target_type, r.value) for r in rows}


@router.get("/scope/status", response_model=ScopeStatusOut)
def scope_status(db: Session = Depends(get_db), enforcer: ScopeEnforcer = Depends(get_enforcer)) -> ScopeStatusOut:
    return ScopeStatusOut(
        emergency_stop=enforcer.is_stopped(db),
        global_max_requests_per_second=enforcer.global_max_rps,
        forbidden_methods=sorted(FORBIDDEN_METHODS),
    )


@router.post("/scope/emergency-stop", response_model=ScopeStatusOut)
def emergency_stop(
    payload: EmergencyStopIn, db: Session = Depends(get_db), enforcer: ScopeEnforcer = Depends(get_enforcer)
) -> ScopeStatusOut:
    enforcer.set_emergency_stop(payload.active, actor="user", reason=payload.reason, db=db)
    return scope_status(db, enforcer)


@router.get("/programs/{program_id}/scope", response_model=list[ScopeRuleOut])
def list_rules(program_id: int, db: Session = Depends(get_db)) -> list[ScopeRule]:
    _program_or_404(db, program_id)
    query = select(ScopeRule).where(ScopeRule.program_id == program_id).order_by(ScopeRule.rule_type, ScopeRule.value)
    return list(db.scalars(query))


@router.post("/programs/{program_id}/scope/rules", response_model=ScopeRuleOut, status_code=status.HTTP_201_CREATED)
def add_rule(
    program_id: int,
    payload: ScopeRuleCreate,
    db: Session = Depends(get_db),
    enforcer: ScopeEnforcer = Depends(get_enforcer),
) -> ScopeRule:
    _program_or_404(db, program_id)
    try:
        if payload.target_type == "auto":
            target_type, value = classify(payload.value)
        else:
            target_type, value = payload.target_type, payload.value
        rule = make_rule(payload.rule_type, target_type, value)
    except InvalidRule as exc:
        raise HTTPException(status_code=422, detail=f"Invalid rule: {exc}") from exc

    if (rule.rule_type, rule.target_type, rule.value) in _existing_labels(db, program_id):
        raise HTTPException(status_code=409, detail="This rule already exists")

    row = ScopeRule(
        program_id=program_id,
        rule_type=rule.rule_type,
        target_type=rule.target_type,
        value=rule.value,
        notes=payload.notes,
    )
    db.add(row)
    db.flush()
    audit.record(db, "scope.rule_added", actor="user", target=rule.label(), program_id=program_id)
    enforcer.reclassify_assets(db, program_id)
    return row


@router.delete("/programs/{program_id}/scope/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    program_id: int, rule_id: int, db: Session = Depends(get_db), enforcer: ScopeEnforcer = Depends(get_enforcer)
) -> None:
    row = db.get(ScopeRule, rule_id)
    if row is None or row.program_id != program_id:
        raise HTTPException(status_code=404, detail="Rule not found")
    audit.record(
        db,
        "scope.rule_deleted",
        actor="user",
        target=f"{row.rule_type}:{row.target_type}:{row.value}",
        program_id=program_id,
    )
    db.delete(row)
    db.flush()
    enforcer.reclassify_assets(db, program_id)


@router.post("/programs/{program_id}/scope/import", response_model=ScopeImportOut)
def import_scope(
    program_id: int,
    payload: ScopeImportIn,
    db: Session = Depends(get_db),
    enforcer: ScopeEnforcer = Depends(get_enforcer),
) -> ScopeImportOut:
    _program_or_404(db, program_id)
    result = parse_scope(payload.content, payload.format)

    if payload.replace:
        db.execute(delete(ScopeRule).where(ScopeRule.program_id == program_id))
        db.flush()
    existing = _existing_labels(db, program_id)

    added: list[ScopeRule] = []
    skipped = 0
    for parsed in result.rules:
        rule = parsed.rule
        key = (str(rule.rule_type), str(rule.target_type), rule.value)
        if key in existing:
            skipped += 1
            continue
        row = ScopeRule(
            program_id=program_id,
            rule_type=rule.rule_type,
            target_type=rule.target_type,
            value=rule.value,
            notes=parsed.notes,
        )
        db.add(row)
        added.append(row)
        existing.add(key)
    db.flush()

    audit.record(
        db,
        "scope.imported",
        actor="user",
        program_id=program_id,
        details={
            "format": result.format,
            "added": len(added),
            "skipped_existing": skipped,
            "warnings": len(result.warnings),
            "replace": payload.replace,
        },
    )
    changed = enforcer.reclassify_assets(db, program_id)
    return ScopeImportOut(
        format=result.format,
        added=[ScopeRuleOut.model_validate(r) for r in added],
        skipped_existing=skipped,
        warnings=result.warnings,
        assets_reclassified=changed,
    )


@router.post("/programs/{program_id}/scope/check", response_model=ScopeDecisionOut)
def check_target(
    program_id: int,
    payload: ScopeCheckIn,
    db: Session = Depends(get_db),
    enforcer: ScopeEnforcer = Depends(get_enforcer),
) -> ScopeDecisionOut:
    """Manual "would this be allowed?" test from the UI. Sends no traffic."""
    _program_or_404(db, program_id)
    decision = enforcer.check(
        program_id, payload.target, method=payload.method, actor="user", action="scope.test", db=db
    )
    return ScopeDecisionOut(**decision.__dict__)
