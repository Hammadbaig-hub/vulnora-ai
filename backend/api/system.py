"""Health check, dashboard statistics and audit log endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from backend import __version__
from backend.config import get_settings
from backend.deps import get_db
from backend.schemas import AuditLogOut, HealthOut, StatsOut
from database.enums import AuditDecision, FindingStatus
from database.models import Asset, AuditLog, Endpoint, Finding, Program, Report, Scan

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health", response_model=HealthOut)
def health(db: Session = Depends(get_db)) -> HealthOut:
    settings = get_settings()
    try:
        db.execute(text("SELECT 1"))
        db_status = "ok"
    except Exception:  # pragma: no cover - only when the DB is down
        db_status = "error"
    return HealthOut(
        status="ok" if db_status == "ok" else "degraded",
        app=settings.app_name,
        version=__version__,
        environment=settings.environment,
        database=db_status,
        ai_provider=settings.ai_provider,
    )


@router.get("/stats", response_model=StatsOut)
def stats(db: Session = Depends(get_db)) -> StatsOut:
    def count(model, *where) -> int:
        return db.scalar(select(func.count()).select_from(model).where(*where)) or 0

    return StatsOut(
        programs=count(Program),
        total_assets=count(Asset),
        in_scope_assets=count(Asset, Asset.in_scope.is_(True)),
        out_of_scope_assets=count(Asset, Asset.in_scope.is_(False)),
        live_assets=count(Asset, Asset.is_live.is_(True)),
        endpoints_total=count(Endpoint),
        # Real blocks by testing modules (manual "would this be allowed?" tests excluded).
        out_of_scope_blocked=count(
            AuditLog, AuditLog.decision == AuditDecision.BLOCKED, AuditLog.action == "scope.check"
        ),
        findings_total=count(Finding),
        findings_confirmed=count(Finding, Finding.status == FindingStatus.CONFIRMED),
        findings_potential=count(Finding, Finding.status == FindingStatus.POTENTIAL),
        findings_false_positive=count(Finding, Finding.status == FindingStatus.FALSE_POSITIVE),
        scans_total=count(Scan),
        reports_total=count(Report),
    )


@router.get("/audit", response_model=list[AuditLogOut])
def audit_log(
    limit: int = Query(default=50, ge=1, le=500),
    program_id: int | None = None,
    decision: AuditDecision | None = None,
    important: bool = False,
    db: Session = Depends(get_db),
) -> list[AuditLog]:
    query = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if program_id is not None:
        query = query.where(AuditLog.program_id == program_id)
    if decision is not None:
        query = query.where(AuditLog.decision == decision)
    if important:
        # Hide routine "request allowed" entries (one per request during scans).
        query = query.where(~((AuditLog.action == "scope.check") & (AuditLog.decision == AuditDecision.ALLOWED)))
    return list(db.scalars(query))
