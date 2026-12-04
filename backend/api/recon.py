"""Recon endpoints: start/stop scans, list scans, assets, endpoints, integrations."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.deps import get_db, get_enforcer
from backend.schemas import AssetOut, EndpointOut, EndpointPage, IntegrationOut, ReconOptionsIn, ScanOut
from database import audit
from database.enums import ScanStatus
from database.models import Asset, Endpoint, Program, Scan, ScopeRule
from integrations import ADAPTERS
from reconnaissance.engine import ReconEngine
from scope_manager.enforcer import ScopeEnforcer

router = APIRouter(prefix="/api", tags=["recon"])


def get_recon_engine(request: Request) -> ReconEngine:
    return request.app.state.recon_engine


def _program_or_404(db: Session, program_id: int) -> Program:
    program = db.get(Program, program_id)
    if program is None:
        raise HTTPException(status_code=404, detail="Program not found")
    return program


@router.post("/programs/{program_id}/recon", response_model=ScanOut, status_code=202)
def start_recon(
    program_id: int,
    options: ReconOptionsIn,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    enforcer: ScopeEnforcer = Depends(get_enforcer),
    engine: ReconEngine = Depends(get_recon_engine),
) -> Scan:
    program = _program_or_404(db, program_id)
    # Refuse early with a clear message; the engine enforces all of this again per request.
    if enforcer.is_stopped(db):
        raise HTTPException(status_code=409, detail="Emergency stop is active")
    if not program.is_active:
        raise HTTPException(status_code=409, detail="Program is inactive")
    has_in_scope = db.scalar(
        select(func.count()).select_from(ScopeRule).where(
            ScopeRule.program_id == program_id, ScopeRule.rule_type == "in_scope"
        )
    )
    if not has_in_scope:
        raise HTTPException(status_code=409, detail="Program has no in-scope rules; authorization unclear")
    running = db.scalar(
        select(Scan).where(
            Scan.program_id == program_id,
            Scan.scan_type == "recon",
            Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING]),
        )
    )
    if running:
        raise HTTPException(status_code=409, detail=f"Recon scan #{running.id} is already running")

    scan = Scan(program_id=program_id, scan_type="recon", status=ScanStatus.PENDING, options=options.model_dump())
    db.add(scan)
    db.flush()
    audit.record(db, "recon.started", actor="user", program_id=program_id, details={"scan_id": scan.id, **options.model_dump()})
    db.commit()  # the background task must see the scan row
    background.add_task(engine.run, scan.id)
    return scan


@router.get("/scans", response_model=list[ScanOut])
def list_scans(
    program_id: int | None = None,
    scan_type: str | None = Query(default=None, pattern="^(recon|safe_checks)$"),
    limit: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[Scan]:
    query = select(Scan).order_by(Scan.id.desc()).limit(limit)
    if program_id is not None:
        query = query.where(Scan.program_id == program_id)
    if scan_type is not None:
        query = query.where(Scan.scan_type == scan_type)
    return list(db.scalars(query))


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.post("/scans/{scan_id}/stop", response_model=ScanOut)
def stop_scan(scan_id: int, request: Request, db: Session = Depends(get_db),
              engine: ReconEngine = Depends(get_recon_engine)) -> Scan:
    scan = get_scan(scan_id, db)
    if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
        if scan.scan_type == "safe_checks":
            request.app.state.check_engine.request_stop(scan_id)
        else:
            engine.request_stop(scan_id)
        prefix = "checks" if scan.scan_type == "safe_checks" else "recon"
        audit.record(db, f"{prefix}.stop_requested", actor="user", program_id=scan.program_id,
                     details={"scan_id": scan_id})
    return scan


@router.get("/programs/{program_id}/assets", response_model=list[AssetOut])
def list_assets(
    program_id: int,
    in_scope: bool | None = None,
    live: bool | None = None,
    db: Session = Depends(get_db),
) -> list[Asset]:
    _program_or_404(db, program_id)
    query = select(Asset).where(Asset.program_id == program_id)
    if in_scope is not None:
        query = query.where(Asset.in_scope.is_(in_scope))
    if live is not None:
        query = query.where(Asset.is_live.is_(live))
    return list(db.scalars(query.order_by(Asset.in_scope.desc(), Asset.is_live.desc(), Asset.host).limit(5000)))


@router.get("/programs/{program_id}/endpoints", response_model=EndpointPage)
def list_endpoints(
    program_id: int,
    category: str | None = None,
    host: str | None = None,
    search: str | None = Query(default=None, max_length=200),
    in_scope: bool | None = True,
    limit: int = Query(default=200, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> EndpointPage:
    _program_or_404(db, program_id)
    base = select(Endpoint).where(Endpoint.program_id == program_id)
    if in_scope is not None:
        base = base.where(Endpoint.in_scope.is_(in_scope))
    if host:
        base = base.where(Endpoint.host == host.lower())
    if search:
        base = base.where(Endpoint.url.contains(search))

    cat_rows = db.execute(base.with_only_columns(Endpoint.category, func.count()).group_by(Endpoint.category)).all()
    categories = {c: n for c, n in cat_rows}

    if category:
        base = base.where(Endpoint.category == category)
    total = db.scalar(base.with_only_columns(func.count()))
    items = db.scalars(base.order_by(Endpoint.host, Endpoint.path).limit(limit).offset(offset))
    return EndpointPage(total=total or 0, items=[EndpointOut.model_validate(e) for e in items], categories=categories)


@router.get("/integrations", response_model=list[IntegrationOut])
def list_integrations() -> list[IntegrationOut]:
    return [IntegrationOut(**adapter.info().__dict__) for adapter in ADAPTERS.values()]
