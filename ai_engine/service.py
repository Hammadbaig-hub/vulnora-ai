"""AI settings storage and background analysis runs."""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ai_engine.analyzer import analyze_attack_surface
from ai_engine.heuristics import AssetInfo, EndpointInfo
from ai_engine.providers import PROVIDERS, ProviderConfig, ProviderError, make_provider
from ai_engine.schemas import PingResult
from backend.config import get_settings
from database import audit
from database.models import AIAnalysis, AppSetting, Asset, Endpoint
from database.session import Database
from scope_manager.enforcer import load_rules

logger = logging.getLogger("bughunter.ai")

_KEYS = {"provider": "ai.provider", "base_url": "ai.base_url", "model": "ai.model", "api_key": "ai.api_key"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def is_local_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in LOCAL_HOSTS or host.endswith(".localhost")


def load_config(db: Session) -> ProviderConfig:
    """Settings saved in the app override the .env defaults."""
    s = get_settings()
    values = {"provider": s.ai_provider, "base_url": s.ai_base_url, "model": s.ai_model, "api_key": s.ai_api_key}
    for field, key in _KEYS.items():
        row = db.get(AppSetting, key)
        if row is not None:
            values[field] = row.value
    if values["provider"] not in PROVIDERS:
        values["provider"] = "none"
    return ProviderConfig(**values)


def save_config(db: Session, *, provider: str, base_url: str, model: str,
                api_key: str | None, clear_api_key: bool) -> ProviderConfig:
    updates = {"provider": provider, "base_url": base_url.rstrip("/"), "model": model}
    if clear_api_key:
        updates["api_key"] = ""
    elif api_key:
        updates["api_key"] = api_key
    for field, value in updates.items():
        row = db.get(AppSetting, _KEYS[field]) or AppSetting(key=_KEYS[field], value="")
        row.value = value
        db.add(row)
    db.flush()
    audit.record(
        db,
        "ai.settings_updated",
        actor="user",
        details={"provider": provider, "base_url": updates["base_url"], "model": model,
                 "api_key_changed": bool(api_key) or clear_api_key, "remote": not is_local_url(base_url)},
    )
    return load_config(db)


def test_connection(config: ProviderConfig, transport: httpx.BaseTransport | None = None) -> dict:
    provider = make_provider(config, transport)
    if provider is None:
        return {"ok": True, "message": "No AI model configured: the built-in rule-based analyst will be used.",
                "models": [], "latency_ms": 0}
    started = time.monotonic()
    models: list[str] = []
    try:
        models = provider.list_models()
    except ProviderError as exc:
        return {"ok": False, "message": str(exc), "models": [], "latency_ms": 0}
    wanted = config.model.removeprefix("models/")
    if models and wanted not in models and f"{wanted}:latest" not in models:
        hint = f" Run: ollama pull {config.model}" if config.provider == "ollama" else ""
        return {"ok": False, "message": f"Server reachable, but model '{config.model}' is not available.{hint}",
                "models": models, "latency_ms": int((time.monotonic() - started) * 1000)}
    try:
        provider.generate("Reply with JSON only.", 'Return exactly {"status": "ok"}.', PingResult, retries=0)
    except ProviderError as exc:
        return {"ok": False, "message": str(exc), "models": models, "latency_ms": 0}
    return {"ok": True, "message": f"{config.model} answered with valid structured output.", "models": models,
            "latency_ms": int((time.monotonic() - started) * 1000)}


def run_attack_surface_analysis(database: Database, analysis_id: int,
                                transport: httpx.BaseTransport | None = None) -> None:
    try:
        with database.session() as db:
            analysis = db.get(AIAnalysis, analysis_id)
            analysis.status = "running"
            program_id = analysis.program_id
            config = load_config(db)
            rules = load_rules(db, program_id)
            assets = [
                AssetInfo(a.host, a.url, a.title, list(a.technologies or []), a.http_status)
                for a in db.scalars(select(Asset).where(Asset.program_id == program_id, Asset.in_scope.is_(True)))
            ]
            endpoints = [
                EndpointInfo(e.url, e.category, e.status_code)
                for e in db.scalars(
                    select(Endpoint).where(Endpoint.program_id == program_id, Endpoint.in_scope.is_(True)).limit(20_000)
                )
            ]

        outcome = analyze_attack_surface(assets, endpoints, rules, make_provider(config, transport))

        with database.session() as db:
            analysis = db.get(AIAnalysis, analysis_id)
            analysis.status = "completed"
            analysis.engine = outcome.engine
            analysis.summary = outcome.result.summary
            analysis.result = outcome.result.model_dump(mode="json")
            analysis.notes = outcome.notes[:50]
            analysis.input_stats = outcome.input_stats
            analysis.duration_ms = outcome.duration_ms
            analysis.finished_at = datetime.now(UTC)
            audit.record(db, "ai.analysis_completed", actor="ai", program_id=program_id,
                         details={"analysis_id": analysis_id, "engine": outcome.engine,
                                  "hypotheses": len(outcome.result.hypotheses)})
    except Exception as exc:  # never leave an analysis stuck
        logger.exception("analysis %s failed", analysis_id)
        with database.session() as db:
            analysis = db.get(AIAnalysis, analysis_id)
            if analysis is not None:
                analysis.status = "failed"
                analysis.error = f"{exc.__class__.__name__}: {exc}"[:2000]
                analysis.finished_at = datetime.now(UTC)
