# Phase 4 – AI Engine

The AI engine reviews recon data and produces **hypotheses**: prioritised,
safe-to-check leads such as "the `next` parameter may be an open redirect".
Hypotheses are **not findings**. Phases 5–6 verify them with evidence.

## Engines

| Setting | What it is | Cost / privacy |
|---|---|---|
| **Rules only** (default) | Built-in rule-based analyst | Free, offline, nothing sent anywhere |
| **Ollama (local)** | Local open models (e.g. `llama3.2:3b`) | Free, data stays on your computer |
| **OpenAI-compatible** | LM Studio, llama.cpp server, vLLM, LocalAI, or a hosted API | Local = free; hosted = sends redacted data to that service |

If the model is unreachable or answers badly, the rule-based result is shown
instead, with a note explaining why. Nothing breaks.

## Install a free local model on Kali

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
Starts Ollama, only if it is not already running as a service.

Then in the app: **AI Settings** → *Ollama (local)* → **Save** → **Test connection**.
It should say "Working". The first answer can take a minute while the model loads.

## Using it

1. Run a recon scan for the program (Phase 3).
2. **AI Analysis** → choose the program → **Analyse attack surface**.
3. Filter hypotheses by category. Each one shows the URL, why it is interesting,
   and the safe checks to try, using your own test accounts.

Categories: SQL Injection, XSS, IDOR, Broken Access Control, Authentication,
Authorization, SSRF, CSRF, Open Redirect, Security Misconfiguration,
Information Disclosure, API Security, Business Logic, File Upload,
Session Management, CORS Misconfiguration, Server-side.

## Safety design

- **Redaction before sending.** Tokens, JWTs, passwords, API keys (AWS, GitHub, Stripe, …),
  emails, card and phone numbers, and sensitive query values are removed.
  The same redaction will protect stored evidence in Phase 5.
- **Prompt-injection defence.** Website content is wrapped as *data*, and the model is told to
  ignore instructions inside it. Tested with a page that tells the AI to report another site.
- **Strict structured output.** Answers must match a JSON schema; each hypothesis is validated
  separately. Invalid output gets one retry, then falls back to rules.
- **Output filtering.** Hypotheses pointing at URLs that were not supplied, or that are
  out of scope, are dropped. Destructive suggestions (dumping databases, DoS, brute force,
  cloud-metadata access, …) are removed.
- **Suggest-only.** The model cannot send requests. Anything later tested still passes the
  Scope Enforcement Engine.
- **API keys** are never shown again after saving (only the last 4 characters) and never
  written to the audit log. A warning appears if the AI server is not on your computer.

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET / PUT | `/api/ai/settings` | read / change provider, URL, model, key |
| POST | `/api/ai/test` | check the model answers with valid structured output |
| GET | `/api/ai/models` | models available on the server |
| POST | `/api/programs/{id}/ai/analyze` | start an attack-surface analysis |
| GET | `/api/programs/{id}/ai/analyses` | recent analyses |
| GET | `/api/ai/analyses/{id}` | one analysis |

## Verify Phase 4

```bash
bash scripts/test.sh
```
All tests must pass (160 at the end of Phase 4). The AI tests use fake model
servers, so no model is needed to run them.

## Reviewing hypotheses

Every hypothesis carries a **suggested severity** (never *critical*: only you decide that),
**false-positive warnings** and **evidence references** (which recon/imported data it is
based on). Hypotheses are only produced from **in-scope** data, and that data is redacted
before any model sees it.

Click **Accept as unverified finding** to create a finding with status *needs review*
(confidence capped at 30 %) or **Reject**. Both decisions are recorded in the analysis and
the audit log. Nothing is tested or confirmed automatically.

API: `POST /api/ai/analyses/{id}/hypotheses/{index}/review` with `{"decision": "accept" | "reject"}`.
