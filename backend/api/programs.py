"""Bug bounty program endpoints (create, list, view, delete)."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.deps import get_db
from backend.schemas import ProgramCreate, ProgramOut, ProgramSummaryOut, ProgramUpdate
from database import audit
from database.enums import FindingStatus
from database.models import Asset, Endpoint, Evidence, Finding, Program, Report, Scan, ScopeRule
from evidence_collector.store import delete_unused_files

router = APIRouter(prefix="/api/programs", tags=["programs"])


def _get_or_404(db: Session, program_id: int) -> Program:
    program = db.get(Program, program_id)
    if program is None:
        raise HTTPException(status_code=404, detail="Program not found")
    return program


@router.get("", response_model=list[ProgramOut])
def list_programs(include_archived: bool = False, db: Session = Depends(get_db)) -> list[Program]:
    query = select(Program).order_by(Program.created_at.desc())
    if not include_archived:
        query = query.where(Program.archived.is_(False))
    return list(db.scalars(query))


@router.post("", response_model=ProgramOut, status_code=status.HTTP_201_CREATED)
def create_program(payload: ProgramCreate, db: Session = Depends(get_db)) -> Program:
    name = payload.name.strip()
    if db.scalar(select(Program).where(Program.name == name)):
        raise HTTPException(status_code=409, detail="A program with this name already exists")

    # A program can never be faster than the global safety ceiling.
    ceiling = get_settings().default_requests_per_second
    program = Program(
        name=name,
        platform=payload.platform,
        program_url=str(payload.program_url) if payload.program_url else None,
        policy_notes=payload.policy_notes,
        max_requests_per_second=min(payload.max_requests_per_second, ceiling),
        platform_handle=payload.platform_handle,
        description=payload.description,
    )
    db.add(program)
    db.flush()
    audit.record(
        db,
        "program.created",
        actor="user",
        target=program.name,
        program_id=program.id,
        details={"platform": program.platform, "max_rps": program.max_requests_per_second},
    )
    return program


@router.get("/{program_id}", response_model=ProgramOut)
def get_program(program_id: int, db: Session = Depends(get_db)) -> Program:
    return _get_or_404(db, program_id)


@router.patch("/{program_id}", response_model=ProgramOut)
def update_program(program_id: int, payload: ProgramUpdate, db: Session = Depends(get_db)) -> Program:
    program = _get_or_404(db, program_id)
    changes = payload.model_dump(exclude_unset=True)
    if changes.get("name"):
        name = changes["name"].strip()
        clash = db.scalar(select(Program).where(Program.name == name, Program.id != program_id))
        if clash:
            raise HTTPException(status_code=409, detail="A program with this name already exists")
        program.name = name
    if changes.get("platform"):
        program.platform = str(changes["platform"])
    if "program_url" in changes:
        program.program_url = str(changes["program_url"]) if changes["program_url"] else None
    if "platform_handle" in changes:
        program.platform_handle = changes["platform_handle"] or None
    if "description" in changes:
        program.description = changes["description"] or None
    if "max_requests_per_second" in changes and changes["max_requests_per_second"] is not None:
        ceiling = get_settings().default_requests_per_second
        program.max_requests_per_second = min(changes["max_requests_per_second"], ceiling)
    if changes.get("allowed_methods"):
        program.allowed_methods = ",".join(sorted(set(changes["allowed_methods"])))
    if changes.get("extra_headers") is not None:
        program.extra_headers = changes["extra_headers"]
    if changes.get("is_active") is not None:
        if changes["is_active"] and program.archived:
            raise HTTPException(status_code=409, detail="Unarchive the program before activating it")
        program.is_active = changes["is_active"]
    if "policy_notes" in changes:
        program.policy_notes = changes["policy_notes"]
    audit.record(
        db,
        "program.updated",
        actor="user",
        target=program.name,
        program_id=program.id,
        # Header values may contain usernames/tokens: log only their names.
        details={
            k: (sorted(v) if k == "extra_headers" and v else v)
            for k, v in payload.model_dump(mode="json", exclude_unset=True).items()
            if k not in ("policy_notes", "description")
        },
    )
    return program


@router.post("/{program_id}/archive", response_model=ProgramOut)
def archive_program(program_id: int, db: Session = Depends(get_db)) -> Program:
    """Hide the program and block all testing for it. Its data is kept."""
    program = _get_or_404(db, program_id)
    program.archived = True
    program.is_active = False
    audit.record(db, "program.archived", actor="user", target=program.name, program_id=program.id)
    return program


@router.post("/{program_id}/unarchive", response_model=ProgramOut)
def unarchive_program(program_id: int, db: Session = Depends(get_db)) -> Program:
    """Bring the program back. It stays inactive until you activate it."""
    program = _get_or_404(db, program_id)
    program.archived = False
    audit.record(db, "program.unarchived", actor="user", target=program.name, program_id=program.id)
    return program


@router.get("/{program_id}/summary", response_model=ProgramSummaryOut)
def program_summary(program_id: int, db: Session = Depends(get_db)) -> ProgramSummaryOut:
    _get_or_404(db, program_id)

    def count(model, *where) -> int:
        return db.scalar(select(func.count()).select_from(model).where(model.program_id == program_id, *where)) or 0

    open_statuses = [FindingStatus.NEW, FindingStatus.NEEDS_REVIEW, FindingStatus.POTENTIAL, FindingStatus.CONFIRMED]
    return ProgramSummaryOut(
        program_id=program_id,
        scope_rules=count(ScopeRule),
        in_scope_rules=count(ScopeRule, ScopeRule.rule_type == "in_scope"),
        assets=count(Asset),
        in_scope_assets=count(Asset, Asset.in_scope.is_(True)),
        live_assets=count(Asset, Asset.is_live.is_(True), Asset.in_scope.is_(True)),
        endpoints=count(Endpoint, Endpoint.in_scope.is_(True)),
        scans=count(Scan),
        findings=count(Finding),
        findings_open=count(Finding, Finding.status.in_(open_statuses)),
        reports=db.scalar(select(func.count()).select_from(Report).join(Finding)
                          .where(Finding.program_id == program_id)) or 0,
        last_scan_at=db.scalar(select(func.max(Scan.created_at)).where(Scan.program_id == program_id)),
    )


@router.delete("/{program_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_program(program_id: int, request: Request, db: Session = Depends(get_db)) -> None:
    program = _get_or_404(db, program_id)
    paths = set(db.scalars(select(Evidence.storage_path).join(Finding).where(
        Finding.program_id == program_id, Evidence.storage_path.is_not(None))))
    audit.record(db, "program.deleted", actor="user", target=program.name, program_id=program.id)
    db.delete(program)
    db.flush()
    delete_unused_files(db, request.app.state.evidence_dir, paths)
