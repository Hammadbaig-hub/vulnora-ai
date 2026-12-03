"""Bug bounty program endpoints (create, list, view, delete)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.deps import get_db
from backend.schemas import ProgramCreate, ProgramOut, ProgramUpdate
from database import audit
from database.models import Program

router = APIRouter(prefix="/api/programs", tags=["programs"])


def _get_or_404(db: Session, program_id: int) -> Program:
    program = db.get(Program, program_id)
    if program is None:
        raise HTTPException(status_code=404, detail="Program not found")
    return program


@router.get("", response_model=list[ProgramOut])
def list_programs(db: Session = Depends(get_db)) -> list[Program]:
    return list(db.scalars(select(Program).order_by(Program.created_at.desc())))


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
    if "max_requests_per_second" in changes and changes["max_requests_per_second"] is not None:
        ceiling = get_settings().default_requests_per_second
        program.max_requests_per_second = min(changes["max_requests_per_second"], ceiling)
    if changes.get("allowed_methods"):
        program.allowed_methods = ",".join(sorted(set(changes["allowed_methods"])))
    if changes.get("extra_headers") is not None:
        program.extra_headers = changes["extra_headers"]
    if changes.get("is_active") is not None:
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
            for k, v in changes.items()
            if k != "policy_notes"
        },
    )
    return program


@router.delete("/{program_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_program(program_id: int, db: Session = Depends(get_db)) -> None:
    program = _get_or_404(db, program_id)
    audit.record(db, "program.deleted", actor="user", target=program.name, program_id=program.id)
    db.delete(program)
