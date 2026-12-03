# AI Bug Hunter

A locally running, scope-enforced assistant for **authorized** bug bounty research
(HackerOne, Bugcrowd, private programs). Nothing leaves your machine unless you
configure a remote AI provider yourself.

> Only test assets that a program explicitly lists as in scope. The platform is
> default-deny: anything not proven in scope is blocked and logged.

## Status

| Phase | Module | Status |
|-------|--------|--------|
| 1 | Project setup, backend, database, audit log, dashboard shell | ✅ done ([guide](docs/PHASE1_SETUP.md)) |
| 2 | Scope Manager + Scope Enforcement Engine | ✅ done ([guide](docs/PHASE2_SCOPE.md)) |
| 3 | Reconnaissance (passive-first) + tool adapters | ✅ done ([guide](docs/PHASE3_RECON.md)) |
| 4 | AI engine (Ollama / OpenAI-compatible, structured output) | ✅ done ([guide](docs/PHASE4_AI.md)) |
| 5 | Safe vulnerability checks + evidence collection (with redaction) | next |
| 6 | False-positive analysis, duplicates, confidence | |
| 7 | Report generator (Markdown / HTML / PDF) | |

## Project layout

```
vulnora AI/
├── backend/                  FastAPI app (API routes, settings, logging)
│   ├── main.py               app entry point  -> uvicorn backend.main:app
│   ├── config.py             settings from .env
│   ├── schemas.py            API request/response models
│   └── api/                  routers: system.py (health/stats/audit), programs.py
├── database/                 SQLAlchemy models, sessions, audit log helper
├── scope_manager/            rules.py, parsers.py, enforcer.py, rate_limiter.py
├── reconnaissance/           sources.py, prober.py, fingerprint.py, engine.py
├── integrations/             tool adapters (subfinder)
├── ai_engine/                providers.py, heuristics.py, analyzer.py, service.py
├── vulnerability_analyzer/   Phase 5
├── evidence_collector/       redaction.py (evidence storage in Phase 5)
├── false_positive_analyzer/  Phase 6
├── report_generator/         Phase 7
├── frontend/                 React + TypeScript + Tailwind dashboard
├── tests/                    pytest tests
├── scripts/                  setup / test / run helpers
├── data/                     SQLite database file (git-ignored)
└── logs/                     log files (git-ignored)
```

## Quick start

See **[docs/PHASE1_SETUP.md](docs/PHASE1_SETUP.md)** for the full beginner guide.

```bash
git clone https://github.com/Hammadbaig-hub/vulnora-ai.git
cd vulnora-ai
bash scripts/setup.sh        # once
bash scripts/test.sh         # verify
bash scripts/run_backend.sh  # terminal 1 -> http://127.0.0.1:8000/docs
bash scripts/run_frontend.sh # terminal 2 -> http://127.0.0.1:5173
```

## License

MIT – see [LICENSE](LICENSE). Use only against targets you are explicitly authorized to test.
