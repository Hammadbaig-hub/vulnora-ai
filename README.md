# Vulnora AI – AI Bug Hunter

A locally running, scope-enforced platform for **authorized** bug bounty research
(HackerOne, Bugcrowd, private programs): program and scope management, asset inventory,
AI-assisted analysis, findings with redacted evidence, and professional report drafts.
Nothing leaves your machine unless you configure a remote AI provider yourself.

> Only test assets that a program explicitly lists as in scope. The platform is
> **default-deny**, **network features are off by default**, nothing is confirmed
> automatically and nothing is ever submitted to a platform for you.

## Contents

1. [Features](#features) · 2. [Safety model](#safety-model) · 3. [Install on Kali Linux](#install-on-kali-linux) ·
4. [Configuration](#configuration) · 5. [Start the app](#start-the-app) · 6. [AI model setup](#ai-model-setup) ·
7. [Workflow](#workflow) · 8. [Testing](#testing) · 9. [Upgrading](#upgrading-an-existing-installation) ·
10. [Troubleshooting](#troubleshooting) · 11. [Project layout](#project-layout)

## Features

| # | Section | What it does | Guide |
|---|---------|--------------|-------|
| 0 | **Start Analysis** | Paste in-scope / out-of-scope lists and the program policy, press **START ANALYSIS**: scope registry (in/out/unknown/invalid), endpoint + parameter classification, 5 passive analysis modules covering 30+ vulnerability categories, local-lab verification (16 verifiers, lab only), evidence correlation, false-positive filtering, prioritised findings with an evidence classification, resumable runs, technical report + executive summary (PDF/HTML/MD/JSON/CSV) | [Analysis](docs/PHASE8_ANALYSIS.md) |
| 1 | **Dashboard** | Live database statistics: programs (active/archived), in/out-of-scope and imported assets, findings by status/severity/category, reports, 14-day activity, recent scope decisions, recent findings | – |
| 2 | **Programs** | HackerOne / Bugcrowd / custom programs with handle, URL, description, rate limit, policy notes, active flag; edit, **archive**, delete; per-program summary | [Setup](docs/PHASE1_SETUP.md) |
| 3 | **Scope Manager** | Exact host, wildcard, URL/path, IP, CIDR rules; out-of-scope always wins; default deny; HTTP method policy; required headers; rate limit; **import with preview** (HackerOne CSV/JSON, Bugcrowd JSON/CSV, plain text) and import history with the **original data** | [Scope](docs/PHASE2_SCOPE.md) |
| 4 | **Reconnaissance** | **Asset inventory**: import approved host/URL lists (text/CSV/JSON), de-duplication, source, discovery date, verification status, change history, exclude, CSV export. Optional (off by default) passive discovery, read-only probing and safe checks against in-scope targets | [Recon](docs/PHASE3_RECON.md), [Testing](docs/PHASE5_TESTING_EVIDENCE.md) |
| 5 | **AI Analysis** | Rule-based (offline), Ollama or OpenAI-compatible model; structured JSON; confidence, **suggested severity**, **false-positive warnings**, **evidence references**; **human accept/reject** for every hypothesis | [AI](docs/PHASE4_AI.md), [False positives](docs/PHASE6_FALSE_POSITIVES.md) |
| 6 | **Findings** | Manual, imported (JSON/CSV), from safe checks, or accepted hypotheses (unverified drafts). Status: New → Needs review → Potential → Confirmed (human) → Submitted → Resolved, plus False positive / Duplicate. Scope status, duplicate detection, review and re-check | [Findings](docs/PHASE5_TESTING_EVIDENCE.md#findings) |
| 7 | **Evidence** | Screenshots, text, notes, HTTP request/response, files; redaction; hash-named local storage; file validation; SHA-256 integrity checks | [Evidence](docs/PHASE5_TESTING_EVIDENCE.md#evidence-manager) |
| 8 | **Reports** | Bugcrowd, HackerOne and generic drafts; **human approval before export**; Markdown, HTML and **PDF**; unverified drafts are clearly marked | [Reports](docs/PHASE7_REPORTS.md) |
| 9 | **Audit Log** | Every action and scope decision (secrets redacted), filters, paging, CSV export | – |
| 10 | **AI Settings** | Provider, URL, model, API key (never shown again), connection test, model list | [AI](docs/PHASE4_AI.md) |

## Safety model

- **Default deny.** Every request any module sends passes the Scope Enforcement Engine on
  the server: network features on, emergency stop off, program active and not archived,
  method allowed, scope rules. Every decision is audited.
- **Network features are off by default.** Recon, safe checks and re-checks only work
  after you enable them on the Reconnaissance page (audited). Importing data never sends
  traffic.
- **Read-only.** `PUT`/`PATCH`/`DELETE`/`TRACE`/`CONNECT` are never allowed; safe checks
  only send `GET`, rate-limited, budgeted and stoppable.
- **Redaction everywhere.** Cookies, tokens, API keys, JWTs, emails, card and phone numbers
  are masked before storage, AI processing, reports and the audit log.
- **Evidence classification.** Every finding is Hypothesis, Potential, Needs Review, Verified in
  Local Lab, Informational or False Positive. Confidence is capped by evidence strength; only the
  synthetic local lab can produce "verified", and public program assets are analysed passively
  (zero requests). A DNS guard blocks in-scope names that resolve to internal addresses.
- **Human in the loop.** AI output is a hypothesis; accepting one creates an *unverified*
  finding. Only you can confirm a finding (evidence required) and approve a report
  (confirmed finding required). Nothing is submitted automatically.

## Install on Kali Linux

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip nodejs npm git fonts-dejavu-core
```
`fonts-dejavu-core` gives PDF reports full Unicode support (optional; without it PDFs use a basic font).

```bash
python3 --version   # 3.11 or newer
node --version      # 18 or newer (20+ recommended)
```

```bash
git clone https://github.com/Hammadbaig-hub/vulnora-ai.git
cd vulnora-ai
bash scripts/setup.sh
```
`setup.sh` creates `.venv/`, installs Python and npm packages, copies `.env.example` to
`.env` and creates/upgrades the SQLite database in `data/bughunter.db`.

```bash
bash scripts/test.sh
```
Runs all backend tests, frontend tests and the production build. It must end with `All checks passed`.

## Configuration

Settings live in `.env` (created from `.env.example`; never commit it). Restart the backend after editing.

| Variable | Default | Meaning |
|---|---|---|
| `BUGHUNTER_DATABASE_URL` | SQLite in `data/` | PostgreSQL: `postgresql+psycopg://user:pass@localhost:5432/bughunter` |
| `BUGHUNTER_DEFAULT_REQUESTS_PER_SECOND` | `2.0` | Global per-host speed limit; programs can be slower, never faster |
| `BUGHUNTER_NETWORK_FEATURES_DEFAULT` | `false` | Initial state of network features (the in-app switch overrides it) |
| `BUGHUNTER_AI_PROVIDER` / `_BASE_URL` / `_MODEL` / `_API_KEY` | `none` | Default AI settings (usually set in **AI Settings**) |
| `BUGHUNTER_EVIDENCE_DIR` | `data/evidence` | Evidence attachments (git-ignored, files mode 0600) |
| `BUGHUNTER_MAX_EVIDENCE_BYTES` | `8388608` | Largest attachment |
| `BUGHUNTER_LOG_LEVEL` / `BUGHUNTER_LOG_FORMAT` | `INFO` / `text` | `json` gives structured one-object-per-line logs in `logs/bughunter.log` |
| `BUGHUNTER_DNS_GUARD` | `true` | Block in-scope names that resolve to internal addresses not explicitly in scope |
| `BUGHUNTER_CORS_ORIGINS` | localhost:5173 | Browser origins allowed to call the API |

## Start the app

Terminal 1 – backend API (http://127.0.0.1:8000, docs at http://127.0.0.1:8000/docs):
```bash
bash scripts/run_backend.sh
```

Terminal 2 – dashboard (http://127.0.0.1:5173):
```bash
bash scripts/run_frontend.sh
```

Optional – the synthetic verification lab with vulnerable and secure variants of every class
(http://127.0.0.1:8082, see [docs/PHASE8_ANALYSIS.md](docs/PHASE8_ANALYSIS.md)):
```bash
bash scripts/run_verification_lab.sh
```

Optional, terminal 3 – the local practice lab (deliberately vulnerable, loopback only, http://127.0.0.1:8081):
```bash
bash scripts/run_lab.sh
```

All servers listen on `127.0.0.1` only. Stop any of them with `Ctrl+C`.

## AI model setup

Without a model, the built-in rule-based analyst works offline. For a free local model:

```bash
curl -fsSL https://ollama.com/install.sh | sh
```
Installs Ollama with its official Linux installer.

```bash
ollama pull llama3.2:3b
```
Downloads a small (~2 GB) model that runs on a normal laptop CPU.

```bash
ollama serve
```
Only needed if Ollama is not already running as a service.

Then in the app: **AI Settings** → *Ollama (local)*, URL `http://localhost:11434`, model
`llama3.2:3b` → **Save** → **Test connection** → it should say *Working*. OpenAI-compatible
servers (LM Studio, llama.cpp, vLLM, LocalAI or a hosted API) are configured the same way
with provider *OpenAI-compatible*. Hosted services receive **redacted** data only. Details:
[docs/PHASE4_AI.md](docs/PHASE4_AI.md).

## Workflow

0. **Fastest path: Start Analysis** – choose or create a program, paste the In-scope and
   Out-of-scope lists and the policy → **Preview scope** → **START ANALYSIS**. Watch the progress,
   then open the results (links filter *Findings* by classification) and download the technical
   report or executive summary. The steps below are the manual workflow.
1. **Create a program** – *Programs* → name, platform, handle (the URL is filled from it),
   description, rate limit → *Add program*. *Archive* hides a program and blocks testing
   while keeping its data.
2. **Import scope** – *Scope Manager* → paste or load the program's scope (HackerOne
   CSV/JSON, Bugcrowd JSON/CSV with target + scope columns, or plain text) → **Preview**
   → check the rules and warnings → **Save**. *Import history* keeps the original data.
   Use *Test a target* to ask the engine about any URL (sends nothing).
3. **Import assets** – *Reconnaissance* → *Asset inventory* → **Import assets** → paste
   hosts/URLs (one per line), a CSV (`host,url,title,technologies,status,web_server`) or
   JSON. Each entry is scope-checked and de-duplicated, and changes are recorded in its
   history. **Exclude** adds an enforced out-of-scope rule. **Export CSV** downloads the inventory.
4. *(Optional, authorized targets only)* **Enable network features** on the same page →
   *Start recon* → *Run safe checks* (tick the authorization box).
5. **AI Analysis** → *Analyse attack surface* → review each hypothesis →
   **Accept as unverified finding** or **Reject**.
6. **Findings** → add evidence (note, request/response, screenshot) → *Run review* →
   **Confirm (human review)** once you reproduced it yourself. *Import findings* accepts JSON/CSV.
7. **Reports** → from a finding, *Generate report draft* (Bugcrowd / HackerOne / generic)
   → edit → **Approve** → download **.md / .html / .pdf** → submit it yourself on the
   platform → **Mark submitted**.
8. **Audit Log** → review or export everything that happened.

To practise the whole flow safely, start the lab and import the scope
`http://127.0.0.1:8081/` and `!/admin` (see [docs/PHASE5_TESTING_EVIDENCE.md](docs/PHASE5_TESTING_EVIDENCE.md)).

## Testing

```bash
bash scripts/test.sh
```

| Suite | Command | Covers |
|---|---|---|
| Backend (pytest, 305 tests) | `.venv/bin/pytest` | Analysis orchestrator, every lab verifier against vulnerable + secure variants, scope registry, DNS guard, policy parser, correlation/false-positive filtering, prompt-injection handling, resume, program reports, v7 migration; scope rules (exact, wildcard, URL/path, precedence, default deny, normalisation), scope imports, network gate, programs/archive, asset imports, recon, AI analysis + hypothesis review, safe checks, findings + import + workflow, evidence security, false-positive review, reports + approval + PDF, dashboard, audit redaction, data isolation, migrations |
| Frontend (Vitest, 27 tests) | `cd frontend && npm test` | API client and every page's main actions with a mocked backend |
| Build | `cd frontend && npm run build` | TypeScript type-check + production bundle |

Tests never contact real third-party targets: recon tests use a fake internet, safe-check
tests run the practice lab in-process, and import tests fail if any request is attempted.

## Upgrading an existing installation

```bash
cp data/bughunter.db data/bughunter.db.bak
git pull
bash scripts/setup.sh
```
Database upgrades run automatically at backend start. They are additive (new tables,
columns, indexes) plus one-time renames of status values (`reported` → `submitted`,
report `ready` → `approved`). No row is deleted. The version is stored in
`app_settings.schema_version` (currently 7).

## Troubleshooting

| Problem | Fix |
|---|---|
| `ensurepip is not available` | `sudo apt install -y python3-venv`, then `rm -rf .venv` and `bash scripts/setup.sh` |
| `npm: command not found` | `sudo apt install -y nodejs npm` |
| Dashboard says "Backend offline" | Start `bash scripts/run_backend.sh` in another terminal |
| `Address already in use` | Another copy is running: `ss -ltnp \| grep -E '8000\|5173\|8081'` |
| "Network features are disabled" | Intended default. Enable them on *Reconnaissance* only for authorized targets, or import approved asset data instead |
| AI Analysis shows 0 hosts / URLs | Import assets (or run recon) first; only **in-scope** data is analysed |
| "Add evidence before marking a finding as confirmed" | Attach a note, request/response or screenshot first |
| Report downloads are greyed out | Confirm the finding, then **Approve** the report |
| PDF shows `?` instead of characters | `sudo apt install -y fonts-dejavu-core`, then restart the backend |
| AI test: "cannot reach Ollama" | `ollama serve`, and check the URL in *AI Settings* |
| `ModuleNotFoundError: fpdf` after `git pull` | `bash scripts/setup.sh` (installs new requirements) |
| Fresh database wanted | Stop the backend, `rm data/bughunter.db`, start it again |

## Project layout

```
vulnora-ai/
├── backend/                  FastAPI app (main.py, config.py, schemas.py, logging_config.py)
│   └── api/                  system, programs, scope, recon (+assets), ai, checks, findings, reports
├── database/                 models, sessions, audit helper (redacting), migrations
├── scope_manager/            rules, parsers (H1/Bugcrowd/CSV/text), enforcement engine, rate limiter
├── reconnaissance/           passive sources, prober, fingerprinting, engine, inventory (asset import)
├── integrations/             external tool adapters (subfinder)
├── analysis_engine/          Start Analysis: classification, modules, correlation, verifiers, orchestrator
├── ai_engine/                providers, rule-based analyst, hypotheses + enrichment, prompt-injection guard
├── vulnerability_analyzer/   safe checks, guarded HTTP, check engine
├── evidence_collector/       redaction, evidence storage
├── false_positive_analyzer/  fingerprints, duplicates, review, finding import parser
├── report_generator/         templates, Markdown → HTML, PDF
├── labs/                     practice lab + synthetic verification lab (loopback only)
├── frontend/                 React + TypeScript + Tailwind dashboard (+ Vitest tests)
├── tests/                    pytest tests
├── scripts/                  setup / test / run_backend / run_frontend / run_lab
├── docs/                     detailed guides
├── data/                     database + evidence (git-ignored)
└── logs/                     logs (git-ignored)
```

## License

MIT – see [LICENSE](LICENSE). Use only against targets you are explicitly authorized to test.
