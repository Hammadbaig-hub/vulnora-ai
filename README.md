# AI Bug Hunter

A locally running, scope-enforced assistant for **authorized** bug bounty research
(HackerOne, Bugcrowd, private programs). Nothing leaves your machine unless you
configure a remote AI provider yourself.

> Only test assets that a program explicitly lists as in scope. The platform is
> default-deny: anything not proven in scope is blocked and logged. Practise on the
> bundled local lab first. Reports are drafts: you submit them yourself.

## Features

| # | Module | What it does | Guide |
|---|--------|--------------|-------|
| 1 | **Dashboard** | Live statistics: findings by severity, status and category, 14-day activity, per-program table, recent findings, scans, emergency-stop state | – |
| 2 | **Program Management** | HackerOne / Bugcrowd / custom programs with platform handle, URL, rate limit, policy notes, active flag, required headers, per-program summary | [Setup](docs/PHASE1_SETUP.md) |
| 3 | **Scope Manager** | Exact in/out-of-scope rules (domain, wildcard, URL, path, IP, CIDR), HackerOne/Bugcrowd import, "would this be allowed?" tester, emergency stop | [Scope](docs/PHASE2_SCOPE.md) |
| 4 | **Reconnaissance** | Passive discovery (crt.sh, Wayback, subfinder) plus active read-only probing of in-scope hosts, and **controlled safe checks** (headers, CORS, open redirect, reflection, exposed .git) | [Recon](docs/PHASE3_RECON.md), [Testing](docs/PHASE5_TESTING_EVIDENCE.md) |
| 5 | **AI Analysis** | Vulnerability hypotheses (rules, Ollama or OpenAI-compatible) and **false-positive review** with duplicate detection and re-checks | [AI](docs/PHASE4_AI.md), [False positives](docs/PHASE6_FALSE_POSITIVES.md) |
| 6 | **Findings** | Create (manual, from safe checks, from AI hypotheses), classify (category/CWE, severity, status, confidence), mark duplicates, filter and search | [Findings](docs/PHASE5_TESTING_EVIDENCE.md#findings) |
| 7 | **Evidence Manager** | Redacted HTTP evidence, notes and attachments with SHA-256 integrity checks, allow-listed file types and hash-named storage | [Evidence](docs/PHASE5_TESTING_EVIDENCE.md#evidence-manager) |
| 8 | **Reports** | HackerOne / Bugcrowd / generic report drafts, an editor with preview, Markdown and HTML export, status tracking. No automatic submission. | [Reports](docs/PHASE7_REPORTS.md) |
| 9 | **Audit Log** | Every action and every scope decision, with filters (area, program, target, blocked), paging and CSV export | – |
| 10 | **AI Settings** | Local AI (Ollama, LM Studio, llama.cpp, vLLM, LocalAI) or a hosted OpenAI-compatible API, connection test, model list | [AI](docs/PHASE4_AI.md) |

### Safety model

- **Default deny.** Every request a module sends passes the Scope Enforcement Engine
  (scope rules, program active, method allowed, emergency stop) and is audited.
- **Read-only.** `PUT`/`PATCH`/`DELETE`/`TRACE`/`CONNECT` are never allowed. Safe checks only send `GET`.
- **Rate-limited and budgeted** per host. Scans can be stopped at any time, and there is a global emergency stop.
- **Explicit authorization.** Safe checks require ticking "this program authorizes testing".
- **Redaction.** Cookies, tokens, API keys, JWTs, emails, card numbers and phone numbers
  are masked before anything is stored, sent to an AI model or put in a report.
- **Human in the loop.** Nothing is auto-confirmed or auto-submitted. A finding needs
  evidence before it can be confirmed.

## Quick start (Kali / Debian / Ubuntu)

Requirements: Python 3.11+, Node.js 18+ (20+ recommended), git. Full beginner guide:
**[docs/PHASE1_SETUP.md](docs/PHASE1_SETUP.md)**.

```bash
git clone https://github.com/Hammadbaig-hub/vulnora-ai.git
cd vulnora-ai
bash scripts/setup.sh        # once: .venv, Python + npm packages, .env, database
bash scripts/test.sh         # backend tests, frontend tests, type-check + build
bash scripts/run_backend.sh  # terminal 1 -> http://127.0.0.1:8000/docs
bash scripts/run_frontend.sh # terminal 2 -> http://127.0.0.1:5173
```

### Try it safely on the local practice lab

```bash
bash scripts/run_lab.sh      # terminal 3 -> deliberately vulnerable app on 127.0.0.1:8081
```

1. **Programs** → add "Local Practice Lab" (platform *Custom*).
2. **Scope Manager** → import `http://127.0.0.1:8081/` and `!/admin`.
3. **Reconnaissance** → *Start recon*, then *Run safe checks* (tick the authorization box).
4. **Findings** → review the 7 findings, add evidence, run the review, confirm one.
5. **Reports** → generate a HackerOne or Bugcrowd draft and download it.

## Testing

```bash
bash scripts/test.sh
```

| Suite | Command | Covers |
|---|---|---|
| Backend (pytest, 228 tests) | `.venv/bin/pytest` | Scope engine, recon, AI, safe checks against the lab, findings, evidence security, false-positive review, reports, dashboard, audit, migrations |
| Frontend (Vitest, 16 tests) | `cd frontend && npm test` | API client, dashboard, findings, evidence, review, controlled testing, reports, programs, audit log |
| Build | `cd frontend && npm run build` | TypeScript type-check and production bundle |

No test sends real network traffic: recon tests use a fake internet and safe-check tests
run the practice lab in-process.

## Upgrading an existing installation

```bash
git pull
bash scripts/setup.sh    # installs any new packages; keeps your .env and database
```

Database upgrades run automatically when the backend starts. They are **additive only**:
new columns and indexes are added, nothing is dropped or rewritten, so programs, scope
rules, findings, audit entries and AI settings are kept. The reached version is stored in
`app_settings.schema_version`. To be extra careful, back up first:

```bash
cp data/bughunter.db data/bughunter.db.bak
```

## Project layout

```
vulnora-ai/
├── backend/                  FastAPI app (main.py, config.py, schemas.py)
│   └── api/                  system, programs, scope, recon, ai, checks, findings, reports
├── database/                 models, sessions, audit helper, additive migrations
├── scope_manager/            rules, parsers, enforcement engine, rate limiter
├── reconnaissance/           passive sources, prober, fingerprinting, engine
├── integrations/             external tool adapters (subfinder)
├── ai_engine/                providers, rule-based analyst, hypotheses
├── vulnerability_analyzer/   safe checks, guarded HTTP, check engine (scans + re-checks)
├── evidence_collector/       redaction, evidence storage (hashing, file validation)
├── false_positive_analyzer/  fingerprints, duplicates, rule + AI review
├── report_generator/         HackerOne / Bugcrowd / generic templates, Markdown → HTML
├── labs/                     local practice lab (deliberately vulnerable, loopback only)
├── frontend/                 React + TypeScript + Tailwind dashboard (Vitest tests)
├── tests/                    pytest tests
├── scripts/                  setup / test / run_backend / run_frontend / run_lab
├── docs/                     phase guides
├── data/                     SQLite database + evidence files (git-ignored)
└── logs/                     log files (git-ignored)
```

## API

Interactive documentation: http://127.0.0.1:8000/docs (all endpoints, with schemas).
Main groups: `/api/programs`, `/api/programs/{id}/scope`, `/api/programs/{id}/recon`,
`/api/programs/{id}/checks`, `/api/scans`, `/api/findings`, `/api/evidence`,
`/api/reports`, `/api/ai`, `/api/dashboard`, `/api/audit`.

## License

MIT – see [LICENSE](LICENSE). Use only against targets you are explicitly authorized to test.
