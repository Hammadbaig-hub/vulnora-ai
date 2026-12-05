"""AI endpoints: settings, connection test, model list, attack-surface analysis."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ai_engine.providers import ProviderError, make_provider
from ai_engine.service import is_local_url, load_config, run_attack_surface_analysis, save_config, test_connection
from backend.deps import get_database, get_db
from datetime import UTC, datetime

from backend.schemas import (
    AIAnalysisOut,
    AISettingsIn,
    AISettingsOut,
    AITestOut,
    HypothesisReviewIn,
    HypothesisReviewOut,
)
from database.enums import FindingSource, FindingStatus
from database.models import Finding
from evidence_collector.redaction import redact_text, redact_url
from false_positive_analyzer.analyzer import fingerprint
from scope_manager.enforcer import load_rules
from scope_manager.rules import evaluate
from vulnerability_analyzer.checks import CWE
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


@router.post("/ai/analyses/{analysis_id}/hypotheses/{index}/review", response_model=HypothesisReviewOut)
def review_hypothesis(analysis_id: int, index: int, payload: HypothesisReviewIn,
                      db: Session = Depends(get_db)) -> HypothesisReviewOut:
    """Human review of one hypothesis. Accepting creates an UNVERIFIED finding ('needs_review')."""
    analysis = db.get(AIAnalysis, analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    hyps = (analysis.result or {}).get("hypotheses", [])
    if not 0 <= index < len(hyps):
        raise HTTPException(status_code=404, detail="Hypothesis not found")
    reviews = dict((analysis.result or {}).get("reviews", {}))
    if str(index) in reviews:
        raise HTTPException(status_code=409, detail=f"Already {reviews[str(index)]['decision']}ed")
    h = hyps[index]
    finding_id = None
    if payload.decision == "accept":
        try:
            rules = load_rules(db, analysis.program_id)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail="A stored out-of-scope rule is invalid") from exc
        decision = evaluate(h["target_url"], rules)
        if not decision.allowed:
            raise HTTPException(status_code=422, detail=f"Hypothesis target is not in scope: {decision.reason}")
        url = redact_url(h["target_url"])[:2000]
        checks = "\n".join(f"- {c}" for c in h.get("safe_checks", []))
        finding = Finding(
            program_id=analysis.program_id,
            title=redact_text(h["title"], 300),
            category=h["category"],
            severity=h.get("suggested_severity") or "low",
            status=FindingStatus.NEEDS_REVIEW,
            confidence=min(float(h.get("confidence", 0.2)), 0.3),
            affected_url=url,
            description=redact_text(h["rationale"] + (f"\n\nSuggested safe checks (NOT performed):\n{checks}"
                                                      if checks else "")),
            cwe=CWE.get(h["category"]),
            source=FindingSource.AI_HYPOTHESIS,
            fingerprint=fingerprint(analysis.program_id, h["category"], url),
            details={"hypothesis": {"analysis_id": analysis_id, "index": index, "engine": analysis.engine,
                                    "fp_warnings": h.get("fp_warnings", []),
                                    "evidence_refs": h.get("evidence_refs", [])}},
        )
        db.add(finding)
        db.flush()
        finding_id = finding.id
    reviews[str(index)] = {"decision": payload.decision, "at": datetime.now(UTC).isoformat(),
                           "note": redact_text(payload.note, 2000), "finding_id": finding_id}
    analysis.result = {**(analysis.result or {}), "reviews": reviews}
    audit.record(db, f"ai.hypothesis_{payload.decision}ed", actor="user", target=redact_url(h["target_url"]),
                 program_id=analysis.program_id,
                 details={"analysis_id": analysis_id, "index": index, "finding_id": finding_id})
    return HypothesisReviewOut(analysis_id=analysis_id, index=index, decision=payload.decision, finding_id=finding_id)
