"""Start analysis: one click from supplied scope to prioritised, evidence-classified findings.

    POST /api/analysis/start               import scope (+policy) and start a run (202)
    POST /api/analysis/scope-preview       validate / normalise scope lists (nothing saved)
    GET  /api/analysis/runs[?program_id]   analysis history
    GET  /api/analysis/runs/{id}           progress, modules, log, results
    POST /api/analysis/runs/{id}/stop      stop a running analysis
    POST /api/analysis/runs/{id}/resume    resume an interrupted / failed / stopped run
    GET  /api/analysis/modules             module + verifier catalogue
    GET  /api/programs/{id}/restrictions   program policy, parsed
    GET  /api/programs/{id}/scope-registry asset classification + excluded assets
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from analysis_engine import scope_import
from analysis_engine.knowledge import KB, groups
from analysis_engine.modules import MODULES
from analysis_engine.orchestrator import AnalysisOrchestrator
from analysis_engine.verification import VERIFIERS
from backend.deps import get_db, get_enforcer
from backend.schemas import UTCDatetime
from database import audit
from database.enums import AnalysisStatus, Platform, ScopeStatus
from database.models import AnalysisRun, Asset, Program, ScopeRule
from scope_manager.enforcer import ScopeEnforcer
from scope_manager.policy import parse_policy

router = APIRouter(prefix="/api", tags=["analysis"])
_ACTIVE = [AnalysisStatus.PENDING, AnalysisStatus.RUNNING]


# ------------------------------------------------------------------ schemas
class NewProgramIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    platform: Platform = Platform.CUSTOM
    program_url: str | None = Field(default=None, max_length=500)


class SuppliedEvidenceIn(BaseModel):
    url: str = Field(min_length=1, max_length=2000)
    method: str = Field(default="GET", max_length=10)
    request: str = Field(default="", max_length=200_000)
    response: str = Field(default="", max_length=500_000)


class AnalysisOptionsIn(BaseModel):
    include_hypotheses: bool = True
    max_hypotheses: int = Field(default=25, ge=0, le=200)
    lab_verification: bool = True
    ai_review: bool = False
    max_requests: int = Field(default=400, ge=1, le=5000)


class AnalysisStartIn(BaseModel):
    program_id: int | None = None
    program: NewProgramIn | None = None
    in_scope: str = Field(default="", max_length=500_000)
    out_of_scope: str = Field(default="", max_length=500_000)
    policy: str | None = Field(default=None, max_length=100_000)
    replace_scope: bool = False
    options: AnalysisOptionsIn = AnalysisOptionsIn()
    supplied_evidence: list[SuppliedEvidenceIn] = Field(default_factory=list, max_length=200)


class ScopePreviewIn(BaseModel):
    in_scope: str = Field(default="", max_length=500_000)
    out_of_scope: str = Field(default="", max_length=500_000)


class AnalysisRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    program_id: int
    status: str
    stage: str
    progress: float
    options: dict
    modules: dict
    stats: dict
    log: list
    summary: str | None
    error: str | None
    created_at: UTCDatetime
    started_at: UTCDatetime | None
    finished_at: UTCDatetime | None
    scope_import: dict | None = None


def get_orchestrator(request: Request) -> AnalysisOrchestrator:
    return request.app.state.analysis_engine


def _out(run: AnalysisRun) -> AnalysisRunOut:
    out = AnalysisRunOut.model_validate(run)
    out.scope_import = (run.checkpoint or {}).get("scope_import")
    return out


def _run_or_404(db: Session, run_id: int) -> AnalysisRun:
    run = db.get(AnalysisRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    return run


def _program_or_404(db: Session, program_id: int) -> Program:
    program = db.get(Program, program_id)
    if program is None:
        raise HTTPException(status_code=404, detail="Program not found")
    return program


# ------------------------------------------------------------------ routes
@router.post("/analysis/scope-preview")
def scope_preview(payload: ScopePreviewIn) -> dict:
    entries = scope_import.parse_lists(payload.in_scope, payload.out_of_scope)
    return {"entries": [e.as_dict() for e in entries],
            "valid": sum(e.status == "valid" for e in entries),
            "invalid": sum(e.status == "invalid" for e in entries),
            "duplicate": sum(e.status == "duplicate" for e in entries)}


@router.post("/analysis/start", response_model=AnalysisRunOut, status_code=202)
def start_analysis(
    payload: AnalysisStartIn,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    enforcer: ScopeEnforcer = Depends(get_enforcer),
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
) -> AnalysisRunOut:
    if enforcer.is_stopped(db):
        raise HTTPException(status_code=409, detail="Emergency stop is active")
    if payload.program_id is not None:
        program = _program_or_404(db, payload.program_id)
    elif payload.program is not None:
        program = Program(name=payload.program.name.strip(), platform=payload.program.platform,
                          program_url=payload.program.program_url, policy_notes=payload.policy)
        db.add(program)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="A program with this name already exists") from exc
        audit.record(db, "program.created", actor="user", target=program.name, program_id=program.id,
                     details={"via": "start_analysis"})
    else:
        raise HTTPException(status_code=422, detail="Choose an existing program or describe a new one")
    if program.archived or not program.is_active:
        raise HTTPException(status_code=409, detail="Program is archived or inactive")
    running = db.scalar(select(AnalysisRun).where(AnalysisRun.program_id == program.id,
                                                  AnalysisRun.status.in_(_ACTIVE)))
    if running:
        raise HTTPException(status_code=409, detail=f"Analysis #{running.id} is already running for this program")
    if payload.policy is not None and payload.program_id is not None and payload.policy != program.policy_notes:
        program.policy_notes = payload.policy
        audit.record(db, "program.policy_updated", actor="user", program_id=program.id)

    summary = None
    if payload.in_scope.strip() or payload.out_of_scope.strip() or payload.replace_scope:
        summary = scope_import.apply(db, program, payload.in_scope, payload.out_of_scope,
                                     replace=payload.replace_scope)
        enforcer.reclassify_assets(db, program.id)
    has_in_scope = db.scalar(select(func.count()).select_from(ScopeRule).where(
        ScopeRule.program_id == program.id, ScopeRule.rule_type == "in_scope"))
    if not has_in_scope:
        db.commit()   # keep the program + import record so the researcher can fix the lists
        detail = "No valid in-scope entries: authorization unclear, nothing will be analysed."
        if summary and summary.rejected:
            detail += " Rejected: " + "; ".join(f"{e.raw} ({e.reason})" for e in summary.entries
                                                if e.status == "invalid")[:600]
        raise HTTPException(status_code=422, detail=detail)

    supplied = [e.model_dump() for e in payload.supplied_evidence]
    message = "Scope imported: " + (f"{summary.added} rule(s) added, {summary.existing} already present, "
                                    f"{summary.rejected} line(s) rejected, {summary.assets_created} asset(s) created."
                                    if summary else "no new entries (using the stored scope).")
    run = AnalysisRun(program_id=program.id, status=AnalysisStatus.PENDING, stage="scope_import", progress=3.0,
                      options={**payload.options.model_dump()}, modules={}, stats={},
                      checkpoint={"done": ["scope_import"], "supplied": supplied,
                                  "scope_import": summary.as_dict() if summary else None},
                      log=[{"at": datetime.now().astimezone().isoformat(), "stage": "scope_import",
                            "message": message}])
    db.add(run)
    db.flush()
    audit.record(db, "analysis.requested", actor="user", program_id=program.id,
                 details={"run_id": run.id, "options": payload.options.model_dump(),
                          "supplied_evidence": len(supplied)})
    db.commit()   # the background task must see the run row
    background.add_task(orchestrator.run, run.id)
    return _out(run)


@router.get("/analysis/runs", response_model=list[AnalysisRunOut])
def list_runs(program_id: int | None = None, limit: int = Query(default=20, ge=1, le=200),
              db: Session = Depends(get_db)) -> list[AnalysisRunOut]:
    query = select(AnalysisRun).order_by(AnalysisRun.id.desc()).limit(limit)
    if program_id is not None:
        query = query.where(AnalysisRun.program_id == program_id)
    return [_out(r) for r in db.scalars(query)]


@router.get("/analysis/runs/{run_id}", response_model=AnalysisRunOut)
def get_run(run_id: int, db: Session = Depends(get_db)) -> AnalysisRunOut:
    return _out(_run_or_404(db, run_id))


@router.post("/analysis/runs/{run_id}/stop", response_model=AnalysisRunOut)
def stop_run(run_id: int, db: Session = Depends(get_db),
             orchestrator: AnalysisOrchestrator = Depends(get_orchestrator)) -> AnalysisRunOut:
    run = _run_or_404(db, run_id)
    if run.status not in _ACTIVE:
        raise HTTPException(status_code=409, detail=f"Analysis is {run.status}, not running")
    orchestrator.request_stop(run_id)
    audit.record(db, "analysis.stop_requested", actor="user", program_id=run.program_id, details={"run_id": run_id})
    return _out(run)


@router.post("/analysis/runs/{run_id}/resume", response_model=AnalysisRunOut, status_code=202)
def resume_run(run_id: int, background: BackgroundTasks, db: Session = Depends(get_db),
               orchestrator: AnalysisOrchestrator = Depends(get_orchestrator)) -> AnalysisRunOut:
    run = _run_or_404(db, run_id)
    if run.status not in (AnalysisStatus.INTERRUPTED, AnalysisStatus.FAILED, AnalysisStatus.STOPPED):
        raise HTTPException(status_code=409, detail=f"Only interrupted, failed or stopped runs can be resumed "
                                                    f"(this one is {run.status})")
    other = db.scalar(select(AnalysisRun).where(AnalysisRun.program_id == run.program_id,
                                                AnalysisRun.status.in_(_ACTIVE)))
    if other:
        raise HTTPException(status_code=409, detail=f"Analysis #{other.id} is already running for this program")
    run.status = AnalysisStatus.PENDING
    run.finished_at = None
    audit.record(db, "analysis.resume_requested", actor="user", program_id=run.program_id, details={"run_id": run_id})
    db.commit()
    background.add_task(orchestrator.run, run_id)
    return _out(run)


@router.get("/analysis/modules")
def module_catalogue() -> dict:
    return {
        "modules": [{"id": m.id, "name": m.name, "description": m.description,
                     "categories": [str(c) for c in m.categories]} for m in MODULES.values()],
        "verifiers": [{"id": v.id, "category": str(v.category), "needs_post": v.needs_post} for v in VERIFIERS],
        "categories": {str(k): {"name": v.name, "group": v.group, "cwe": v.cwe, "severity": v.severity}
                       for k, v in KB.items()},
        "groups": groups(),
    }


@router.get("/programs/{program_id}/restrictions")
def restrictions(program_id: int, db: Session = Depends(get_db)) -> dict:
    program = _program_or_404(db, program_id)
    parsed = parse_policy(program.policy_notes).as_dict()
    return {**parsed, "policy_text": program.policy_notes or "", "allowed_methods": program.allowed_methods,
            "max_requests_per_second_program": program.max_requests_per_second,
            "extra_headers": program.extra_headers or {}}


@router.get("/programs/{program_id}/scope-registry")
def scope_registry(program_id: int, db: Session = Depends(get_db)) -> dict:
    _program_or_404(db, program_id)
    counts = {str(s): 0 for s in ScopeStatus}
    for status, n in db.execute(select(Asset.scope_status, func.count()).where(Asset.program_id == program_id)
                                .group_by(Asset.scope_status)).all():
        counts[status or "unknown"] = counts.get(status or "unknown", 0) + n
    excluded = [{"id": a.id, "host": a.host, "url": a.url, "scope_status": a.scope_status or "unknown",
                 "reason": a.scope_reason}
                for a in db.scalars(select(Asset).where(Asset.program_id == program_id,
                                                        Asset.in_scope.is_(False)).order_by(Asset.host).limit(500))]
    rules = [{"id": r.id, "target_type": r.target_type, "value": r.value, "notes": r.notes}
             for r in db.scalars(select(ScopeRule).where(ScopeRule.program_id == program_id,
                                                         ScopeRule.rule_type == "out_of_scope"))]
    return {"counts": counts, "excluded_assets": excluded, "out_of_scope_rules": rules}


