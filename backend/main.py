"""FastAPI application entry point.

Start the server from the project root:
    uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
API docs are then at http://127.0.0.1:8000/docs
"""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend import __version__
from analysis_engine.orchestrator import AnalysisOrchestrator, mark_interrupted_runs
from backend.api import ai, analysis, checks, findings, programs, recon, reports, scope, system
from backend.config import get_settings
from backend.logging_config import setup_logging
from database import audit
from database.session import Database
from reconnaissance.engine import ReconEngine, mark_interrupted_scans
from scope_manager.enforcer import ScopeEnforcer
from vulnerability_analyzer.engine import SafeCheckEngine

logger = logging.getLogger("bughunter.app")


def create_app(database: Database | None = None, http_transport=None, evidence_dir: Path | None = None) -> FastAPI:
    """Build the app. Tests pass a temporary `database`, a fake `http_transport` and an `evidence_dir`."""
    settings = get_settings()
    setup_logging(settings.log_level, to_file=database is None, fmt=settings.log_format)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = database or Database(settings.database_url)
        db.create_all()
        app.state.database = db
        app.state.http_transport = http_transport
        app.state.enforcer = ScopeEnforcer(db, settings.default_requests_per_second,
                                           network_default=settings.network_features_default,
                                           dns_guard=settings.dns_guard)
        app.state.recon_engine = ReconEngine(db, app.state.enforcer, transport=http_transport)
        app.state.check_engine = SafeCheckEngine(db, app.state.enforcer, transport=http_transport)
        app.state.analysis_engine = AnalysisOrchestrator(db, app.state.enforcer, transport=http_transport)
        app.state.evidence_dir = Path(evidence_dir or settings.evidence_dir)
        app.state.evidence_dir.mkdir(parents=True, exist_ok=True)
        runs = mark_interrupted_runs(db)
        if runs:
            logger.warning("marked %s interrupted analysis run(s) as resumable", runs)
        interrupted = mark_interrupted_scans(db)
        if interrupted:
            logger.warning("marked %s interrupted scan(s) as failed", interrupted)
        with db.session() as session:
            audit.record(session, "app.started", details={"version": __version__})
        logger.info("%s %s started (db=%s)", settings.app_name, __version__, db.engine.url.render_as_string())
        yield
        db.dispose()

    app = FastAPI(title=settings.app_name, version=__version__, lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Content-Type"],
    )
    app.include_router(system.router)
    app.include_router(programs.router)
    app.include_router(scope.router)
    app.include_router(recon.router)
    app.include_router(ai.router)
    app.include_router(findings.router)
    app.include_router(checks.router)
    app.include_router(reports.router)
    app.include_router(analysis.router)
    return app


app = create_app()
