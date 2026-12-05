"""Health check, dashboard statistics and audit log endpoints."""

import csv
import io
import json
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from backend import __version__
from backend.api.findings import _evidence_counts, to_out
from backend.config import get_settings
from backend.deps import get_db, get_enforcer
from backend.schemas import AuditLogOut, DashboardOut, HealthOut, StatsOut
from database.enums import AuditDecision, FindingStatus, ScanStatus
from database.models import AnalysisRun, Asset, AuditLog, Endpoint, Finding, Program, Report, Scan
from scope_manager.enforcer import ScopeEnforcer

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health", response_model=HealthOut)
def health(db: Session = Depends(get_db)) -> HealthOut:
    settings = get_settings()
    try:
        db.execute(text("SELECT 1"))
        db_status = "ok"
    except Exception:  # pragma: no cover - only when the DB is down
        db_status = "error"
    from ai_engine.service import load_config  # local import: avoids a cycle at startup

    return HealthOut(
        status="ok" if db_status == "ok" else "degraded",
        app=settings.app_name,
        version=__version__,
        environment=settings.environment,
        database=db_status,
        ai_provider=load_config(db).provider if db_status == "ok" else settings.ai_provider,
    )


def _stats(db: Session) -> StatsOut:
    def count(model, *where) -> int:
        return db.scalar(select(func.count()).select_from(model).where(*where)) or 0

    return StatsOut(
        programs=count(Program),
        active_programs=count(Program, Program.is_active.is_(True), Program.archived.is_(False)),
        archived_programs=count(Program, Program.archived.is_(True)),
        imported_assets=count(Asset, Asset.source.contains("import:")),
        findings_new=count(Finding, Finding.status == FindingStatus.NEW),
        findings_needs_review=count(Finding, Finding.status == FindingStatus.NEEDS_REVIEW),
        findings_submitted=count(Finding, Finding.status == FindingStatus.SUBMITTED),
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
        unknown_assets=count(Asset, Asset.scope_status.in_(["unknown", "invalid"])),
        excluded_assets=count(Asset, Asset.scope_status == "out_of_scope"),
        classified_endpoints=count(Endpoint, Endpoint.function.is_not(None)),
        total_urls=count(Endpoint) + count(Asset, Asset.url.is_not(None)),
        analysis_runs=count(AnalysisRun),
        findings_hypothesis=count(Finding, Finding.classification == "hypothesis"),
        findings_review_required=count(Finding, Finding.classification == "needs_review",
                                       Finding.status != FindingStatus.FALSE_POSITIVE),
        findings_verified_lab=count(Finding, Finding.classification == "verified_local_lab"),
        findings_informational=count(Finding, Finding.classification == "informational"),
    )


@router.get("/stats", response_model=StatsOut)
def stats(db: Session = Depends(get_db)) -> StatsOut:
    return _stats(db)


def _group(db: Session, column, *where) -> dict[str, int]:
    rows = db.execute(select(column, func.count()).where(*where).group_by(column)).all()
    return {str(k): n for k, n in rows if k is not None}


@router.get("/dashboard", response_model=DashboardOut)
def dashboard(
    days: int = Query(default=14, ge=1, le=90),
    db: Session = Depends(get_db),
    enforcer: ScopeEnforcer = Depends(get_enforcer),
) -> DashboardOut:
    # Activity per day (routine "request allowed" entries are counted separately as requests).
    since = datetime.now(UTC) - timedelta(days=days - 1)
    since = since.replace(hour=0, minute=0, second=0, microsecond=0)
    buckets: dict[str, dict] = {}
    for i in range(days):
        day = (since + timedelta(days=i)).strftime("%Y-%m-%d")
        buckets[day] = {"date": day, "actions": 0, "requests": 0, "blocked": 0}
    rows = db.execute(select(AuditLog.timestamp, AuditLog.action, AuditLog.decision)
                      .where(AuditLog.timestamp >= since)).all()
    for ts, action, decision in rows:
        day = ts.strftime("%Y-%m-%d")
        if day not in buckets:
            continue
        if decision == AuditDecision.BLOCKED:
            buckets[day]["blocked"] += 1
        if action == "scope.check" and decision == AuditDecision.ALLOWED:
            buckets[day]["requests"] += 1
        else:
            buckets[day]["actions"] += 1

    programs = []
    open_statuses = [FindingStatus.NEW, FindingStatus.NEEDS_REVIEW, FindingStatus.POTENTIAL, FindingStatus.CONFIRMED]
    finding_counts = dict(db.execute(select(Finding.program_id, func.count()).group_by(Finding.program_id)).all())
    open_counts = dict(db.execute(select(Finding.program_id, func.count())
                                  .where(Finding.status.in_(open_statuses)).group_by(Finding.program_id)).all())
    asset_counts = dict(db.execute(select(Asset.program_id, func.count())
                                   .where(Asset.in_scope.is_(True)).group_by(Asset.program_id)).all())
    for p in db.scalars(select(Program).where(Program.archived.is_(False)).order_by(Program.name)):
        programs.append({"id": p.id, "name": p.name, "platform": p.platform, "is_active": p.is_active,
                         "in_scope_assets": asset_counts.get(p.id, 0), "findings": finding_counts.get(p.id, 0),
                         "open_findings": open_counts.get(p.id, 0)})

    recent = list(db.scalars(select(Finding).order_by(Finding.id.desc()).limit(8)))
    counts = _evidence_counts(db, [f.id for f in recent])
    return DashboardOut(
        stats=_stats(db),
        findings_by_severity=_group(db, Finding.severity, Finding.status != FindingStatus.FALSE_POSITIVE),
        findings_by_status=_group(db, Finding.status),
        findings_by_category=_group(db, Finding.category, Finding.status != FindingStatus.FALSE_POSITIVE),
        reports_by_status=_group(db, Report.status),
        active_scans=db.scalar(select(func.count()).select_from(Scan).where(
            Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING]))) or 0,
        emergency_stop=enforcer.is_stopped(db),
        activity=list(buckets.values()),
        programs=programs,
        recent_findings=[to_out(f, counts.get(f.id, 0)) for f in recent],
        recent_scope_decisions=list(db.scalars(
            select(AuditLog).where(AuditLog.action.in_(["scope.check", "scope.test"]))
            .order_by(AuditLog.id.desc()).limit(10))),
        network_features=enforcer.network_enabled(db),
        findings_by_classification=_group(db, Finding.classification),
        latest_analysis=_latest_analysis(db),
    )


def _latest_analysis(db: Session) -> dict | None:
    run = db.scalar(select(AnalysisRun).order_by(AnalysisRun.id.desc()).limit(1))
    if run is None:
        return None
    modules = run.modules or {}
    return {"id": run.id, "program_id": run.program_id, "status": run.status, "stage": run.stage,
            "progress": run.progress, "summary": run.summary,
            "modules_total": len(modules),
            "modules_completed": sum(1 for m in modules.values() if m.get("status") in ("completed", "not_applicable"))}


def _audit_query(program_id, decision, important, action, actor, search):
    query = select(AuditLog).order_by(AuditLog.id.desc())
    if program_id is not None:
        query = query.where(AuditLog.program_id == program_id)
    if decision is not None:
        query = query.where(AuditLog.decision == decision)
    if important:
        # Hide routine "request allowed" entries (one per request during scans).
        query = query.where(~((AuditLog.action == "scope.check") & (AuditLog.decision == AuditDecision.ALLOWED)))
    if action:
        query = query.where(AuditLog.action.startswith(action))
    if actor:
        query = query.where(AuditLog.actor == actor)
    if search:
        query = query.where(AuditLog.target.contains(search))
    return query


@router.get("/audit", response_model=list[AuditLogOut])
def audit_log(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    program_id: int | None = None,
    decision: AuditDecision | None = None,
    important: bool = False,
    action: str | None = Query(default=None, max_length=100),
    actor: str | None = Query(default=None, max_length=50),
    search: str | None = Query(default=None, max_length=200),
    db: Session = Depends(get_db),
) -> list[AuditLog]:
    query = _audit_query(program_id, decision, important, action, actor, search)
    return list(db.scalars(query.limit(limit).offset(offset)))


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formulas (CSV injection) in exported cells."""
    text_value = value if isinstance(value, str) else json.dumps(value, default=str) if value is not None else ""
    return "'" + text_value if text_value[:1] in ("=", "+", "-", "@", "\t", "\r") else text_value


@router.get("/audit/export")
def export_audit(
    program_id: int | None = None,
    decision: AuditDecision | None = None,
    important: bool = False,
    action: str | None = Query(default=None, max_length=100),
    actor: str | None = Query(default=None, max_length=50),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=10_000, ge=1, le=100_000),
    db: Session = Depends(get_db),
) -> Response:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "timestamp_utc", "actor", "action", "decision", "program_id", "target", "details"])
    query = _audit_query(program_id, decision, important, action, actor, search).limit(limit)
    for e in db.scalars(query):
        ts = e.timestamp.replace(tzinfo=UTC) if e.timestamp.tzinfo is None else e.timestamp
        writer.writerow([e.id, ts.isoformat(), _csv_safe(e.actor), _csv_safe(e.action), e.decision,
                         e.program_id if e.program_id is not None else "", _csv_safe(e.target),
                         _csv_safe(e.details)])
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="audit-{stamp}.csv"'})
