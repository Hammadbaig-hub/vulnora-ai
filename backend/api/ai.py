"""AI endpoints: settings, connection test, model list, attack-surface analysis."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ai_engine.providers import ProviderError, make_provider
from ai_engine.service import is_local_url, load_config, run_attack_surface_analysis, save_config, test_connection
from backend.deps import get_database, get_db
from backend.schemas import AIAnalysisOut, AISettingsIn, AISettingsOut, AITestOut
from database import audit
from database.models import AIAnalysis, Program
from database.session import Database

router = APIRouter(prefix="/api", tags=["ai"])


def _transport(request: Request):
    return getattr(request.app.state, "http_transport", None)


def _settings_out(config) -> AISettingsOut:
    key = config.api_key or ""
    return AISettingsOut(
        provider=config.provider,
        base_url=config.base_url,
        model=config.model,
        api_key_set=bool(key),
        api_key_hint=f"…{key[-4:]}" if len(key) >= 8 else ("set" if key else None),
        is_local=is_local_url(config.base_url),
    )


@router.get("/ai/settings", response_model=AISettingsOut)
def get_ai_settings(db: Session = Depends(get_db)) -> AISettingsOut:
    return _settings_out(load_config(db))


@router.put("/ai/settings", response_model=AISettingsOut)
def put_ai_settings(payload: AISettingsIn, db: Session = Depends(get_db)) -> AISettingsOut:
    config = save_config(
        db,
        provider=payload.provider,
        base_url=str(payload.base_url),
        model=payload.model,
        api_key=payload.api_key,
        clear_api_key=payload.clear_api_key,
    )
    return _settings_out(config)


@router.post("/ai/test", response_model=AITestOut)
def test_ai(request: Request, db: Session = Depends(get_db)) -> AITestOut:
    return AITestOut(**test_connection(load_config(db), _transport(request)))


@router.get("/ai/models", response_model=list[str])
def list_models(request: Request, db: Session = Depends(get_db)) -> list[str]:
    provider = make_provider(load_config(db), _transport(request))
    if provider is None:
        return []
    try:
        return provider.list_models()
    except ProviderError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.post("/programs/{program_id}/ai/analyze", response_model=AIAnalysisOut, status_code=202)
def start_analysis(
    program_id: int,
    request: Request,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    database: Database = Depends(get_database),
) -> AIAnalysis:
    if db.get(Program, program_id) is None:
        raise HTTPException(status_code=404, detail="Program not found")
    running = db.scalar(
        select(AIAnalysis).where(AIAnalysis.program_id == program_id, AIAnalysis.status.in_(["pending", "running"]))
    )
    if running:
        raise HTTPException(status_code=409, detail=f"Analysis #{running.id} is already running")
    analysis = AIAnalysis(program_id=program_id, kind="attack_surface", status="pending")
    db.add(analysis)
    db.flush()
    audit.record(db, "ai.analysis_started", actor="user", program_id=program_id,
                 details={"analysis_id": analysis.id, "provider": load_config(db).provider})
    db.commit()
    background.add_task(run_attack_surface_analysis, database, analysis.id, _transport(request))
    return analysis


@router.get("/programs/{program_id}/ai/analyses", response_model=list[AIAnalysisOut])
def list_analyses(program_id: int, db: Session = Depends(get_db)) -> list[AIAnalysis]:
    query = select(AIAnalysis).where(AIAnalysis.program_id == program_id).order_by(AIAnalysis.id.desc()).limit(10)
    return list(db.scalars(query))


@router.get("/ai/analyses/{analysis_id}", response_model=AIAnalysisOut)
def get_analysis(analysis_id: int, db: Session = Depends(get_db)) -> AIAnalysis:
    analysis = db.get(AIAnalysis, analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis
