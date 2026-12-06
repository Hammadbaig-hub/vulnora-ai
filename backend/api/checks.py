"""Controlled testing: list the safe checks and start a safe-check scan for a program."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.deps import get_db, get_enforcer
from backend.schemas import CheckInfoOut, SafeChecksIn, ScanOut
from database import audit
from database.enums import ScanStatus
from database.models import Program, Scan, ScopeRule
from scope_manager.enforcer import ScopeEnforcer
from vulnerability_analyzer.checks import CHECKS

router = APIRouter(prefix="/api", tags=["checks"])


@router.get("/checks", response_model=list[CheckInfoOut])
def list_checks() -> list[CheckInfoOut]:
    return [CheckInfoOut(id=c.id, name=c.name, description=c.description,
                         max_requests_per_target=c.max_requests_per_target) for c in CHECKS.values()]


@router.post("/programs/{program_id}/checks", response_model=ScanOut, status_code=202)
def start_checks(
    program_id: int,
    payload: SafeChecksIn,
    request: Request,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    enforcer: ScopeEnforcer = Depends(get_enforcer),
) -> Scan:
    program = db.get(Program, program_id)
    if program is None:
        raise HTTPException(status_code=404, detail="Program not found")
    unknown = sorted(set(payload.checks) - set(CHECKS))
    if unknown:
        raise HTTPException(status_code=422, detail=f"Unknown check(s): {', '.join(unknown)}")
    if not payload.confirm_authorized:
        raise HTTPException(
            status_code=422,
            detail="Confirm that this program's policy authorizes testing of its in-scope assets (confirm_authorized)",
        )
    if enforcer.is_stopped(db):
        raise HTTPException(status_code=409, detail="Emergency stop is active")
    if not enforcer.network_enabled(db):
        raise HTTPException(status_code=409, detail="Network features are disabled; enable them first")
    if program.archived:
        raise HTTPException(status_code=409, detail="Program is archived")
    if not program.is_active:
        raise HTTPException(status_code=409, detail="Program is inactive")
    has_in_scope = db.scalar(select(func.count()).select_from(ScopeRule).where(
        ScopeRule.program_id == program_id, ScopeRule.rule_type == "in_scope"))
    if not has_in_scope:
        raise HTTPException(status_code=409, detail="Program has no in-scope rules; authorization unclear")
    running = db.scalar(select(Scan).where(Scan.program_id == program_id,
                                           Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING])))
    if running:
        raise HTTPException(status_code=409, detail=f"Scan #{running.id} ({running.scan_type}) is still running")

    options = {"checks": list(dict.fromkeys(payload.checks)), "max_requests": payload.max_requests,
               "max_targets": payload.max_targets}
    scan = Scan(program_id=program_id, scan_type="safe_checks", status=ScanStatus.PENDING, options=options)
    db.add(scan)
    db.flush()
    audit.record(db, "checks.started", actor="user", program_id=program_id,
                 details={"scan_id": scan.id, "authorized_confirmed": True, **options})
    db.commit()  # the background task must see the scan row
    background.add_task(request.app.state.check_engine.run, scan.id)
    return scan
