# Phase 8 (schema v7): Start Analysis, Scope Registry and the Local Verification Lab

Provide a program's scope and press **START ANALYSIS**. Vulnora runs one complete, evidence-driven
analysis and turns it into prioritised findings with an honest evidence classification:

```
USER PROVIDES SCOPE → START ANALYSIS → SCOPE REGISTRY → ASSET/ENDPOINT CLASSIFICATION
→ ALL ANALYSIS MODULES → (LOCAL LAB VERIFICATION) → EVIDENCE CORRELATION
→ FALSE-POSITIVE FILTERING → PRIORITISED FINDINGS → TECHNICAL REPORT / EXECUTIVE SUMMARY
```

## Architecture

| Layer | Module | Responsibility |
|---|---|---|
| Scope import | `analysis_engine/scope_import.py` | Validates and normalises the in-scope / out-of-scope lists line by line, rejects invalid or ambiguous entries with a reason, stores rules plus the original text, and creates assets for concrete in-scope hosts and URLs. Wildcards are never enumerated. |
| Scope Registry | `scope_manager/registry.py` | Classifies every asset as `in_scope`, `out_of_scope`, `unknown` or `invalid`. Only `in_scope` is analysed. Every change is audited (`scope.classify`). Also contains the **DNS guard** and redirect/discovery classification. |
| Policy | `scope_manager/policy.py` | Turns the program's policy text into restrictions: no automation, rate limit, required headers, categories that are not accepted, forbidden activities. Restrictions only make the platform more careful. |
| Classification | `analysis_engine/classify.py` | Works out what each endpoint does (login, password reset, admin, API, upload, payment, …) and what each parameter is for (object id, redirect, URL fetch, file path, command, template, …), and flags sensitive operations. |
| Context | `analysis_engine/context.py` | Collects only in-scope assets, endpoints and evidence (stored HTTP evidence plus evidence you supply). Everything else is dropped and counted. Flags instruction-like text (prompt injection). |
| Modules | `analysis_engine/modules/*` | Five passive modules (below). They never send traffic. |
| Verification | `analysis_engine/verification.py` | 16 automated verifiers. They run **only** when every in-scope rule is a loopback address or a `*.localhost` name. |
| Correlation | `analysis_engine/correlate.py` | Merges duplicates, detects contradictions, filters false positives, caps confidence by evidence strength, applies policy exclusions and prioritises. |
| AI review | `analysis_engine/ai_review.py` | Optional. The model sees redacted, neutralised summaries and can only **lower** confidence or add warnings. If the provider fails, the rule-based result is used. |
| Orchestrator | `analysis_engine/orchestrator.py` | Runs the stages, records progress for each stage and module, saves a checkpoint after each stage (resumable), honours Stop and the emergency stop, and creates findings without ever overwriting a human decision. |
| Reports | `report_generator/program_report.py` | Technical report and executive summary as Markdown, HTML, PDF, JSON and CSV. |

## Vulnerability coverage

| Group | Categories |
|---|---|
| Access control | IDOR, BOLA, BFLA, broken access control, authorization bypass, horizontal / vertical, privilege escalation |
| Injection | SQL injection, XSS, command injection, SSTI, LDAP injection, XML injection / XXE |
| Authentication and sessions | authentication weaknesses, session management / cookie configuration, password recovery design, missing authentication, account enumeration |
| Server and infrastructure | SSRF, RCE, path traversal, file upload, security misconfiguration, information disclosure, sensitive information exposure |
| Web and API | CORS, CSRF, open redirect, API authorization / authentication, insecure API configuration, excessive data exposure, business logic |

`GET /api/analysis/modules` lists the full catalogue.

## Evidence classification

| Classification | Evidence strength | Confidence cap |
|---|---|---|
| **Hypothesis** | URL, parameter or endpoint pattern only | 30 % |
| **Potential** | an indicator was observed in real evidence | 60 % |
| **Needs Review** | the evidence directly shows the behaviour, or evidence conflicts | 80 % |
| **Verified in Local Lab** | reproduced by a verifier against the synthetic lab | 95 % |
| **Informational** | real, but no impact on its own, or the program does not accept the category | 50 % |
| **False Positive** | contradicted by direct evidence, or the evidence is only generic error pages | 10 % |

No rule and no model can move a real program's asset to "Verified". Confirming a finding stays a
human action, and it requires evidence.

### How false positives are filtered

Every filtered result keeps its reason (`fp_reasoning`) so you can see why it was dropped:

- Direct secure evidence of equal or higher strength beats an indicator, for example an HTML-encoded reflection, a 401/403, a hardened cookie, a same-site redirect, or a verifier that saw the protection work.
- Weaker contradicting evidence marks the result as *conflicting* (Needs Review) and lowers its confidence instead.
- When every piece of evidence is a 404/410/5xx page, the result is filtered (unless the issue *is* an error message, such as a SQL error or a stack trace).
- Categories the program says it does not accept are downgraded to Informational, and the policy sentence is quoted.
- Duplicates from different modules and evidence items are merged into one result. Independent evidence raises confidence slightly, but never above the cap.

## Scope protection

- Default deny. Out-of-scope always wins. Unknown and invalid assets are rejected and counted.
- Scope is checked again at the start of every run, before every lab request (`GuardedHttp` → `ScopeEnforcer`), and for every piece of evidence.
- **DNS guard** (`BUGHUNTER_DNS_GUARD=true` by default): an in-scope *name* that resolves to a private, loopback, link-local or metadata address is blocked unless that IP is explicitly in scope. Local development names (`localhost`, `*.localhost`) are allowed because you scoped them explicitly.
- Redirects are never followed. Discovered destinations can be classified and audited (`scope.discovered`) but are never added to the scope.
- Single-label host names (`intranet`) are rejected as ambiguous.

## Public programs vs. the local lab

For a public program, the orchestrator sends **zero** requests. It analyses the supplied scope,
stored recon data and the evidence you supply (paste a request/response pair captured within the
program's rules). This is covered by a test that fails if any request is attempted.

Active verification only runs when **every** in-scope rule is a loopback address or a `*.localhost`
name, network features are on, the program policy allows automation, and the emergency stop is off.
Even then, every request still goes through `GuardedHttp`: scope engine, method policy, rate limit,
request budget, emergency stop and audit log.

## Local verification lab

`labs/verification_lab.py` is a synthetic app with a vulnerable (`/v/...`) and a secure (`/s/...`)
variant of IDOR/BOLA, BFLA, missing authentication, excessive data exposure, XSS, SQL injection,
command injection, SSTI, code evaluation (RCE), SSRF, path traversal, file upload, open redirect,
CORS, CSRF and session cookie configuration.

Nothing in it is real: shell commands are simulated, files come from an in-memory file system,
"fetch" resolves against a fake internet, and the database is an in-memory SQLite with synthetic
products. The accounts are synthetic (`alice`, `bob`, `root-admin`).

```bash
bash scripts/run_verification_lab.sh
```
This starts the lab on http://127.0.0.1:8082.

In the app:
1. Create a program, open **Programs**, and set the allowed methods to `GET, HEAD, OPTIONS, POST`. The CSRF and upload verifiers need POST; without it they are skipped and the log says so.
2. Open **Start Analysis**, choose the program, and paste `http://127.0.0.1:8082/` plus the URLs listed on the lab's start page into *In scope*.
3. Turn on network features on the **Reconnaissance** page, then press **START ANALYSIS**.

Expected result: every `/v/` issue is *Verified in Local Lab*. No `/s/` endpoint is above
*Hypothesis*: the secure twins are filtered as false positives, with "Contradicted by direct
evidence: … restricted / encoded / refused" as the reason.

## API

| Endpoint | Purpose |
|---|---|
| `POST /api/analysis/start` | `{program_id \| program:{name,platform,program_url}, in_scope, out_of_scope, policy, replace_scope, options, supplied_evidence[]}` returns `202` with the run |
| `POST /api/analysis/scope-preview` | Validate the lists; nothing is saved |
| `GET /api/analysis/runs[?program_id=]`, `GET /api/analysis/runs/{id}` | History, progress, modules, log and results |
| `POST /api/analysis/runs/{id}/stop` · `/resume` | Stop a run, or resume an interrupted, failed or stopped one from its checkpoint |
| `GET /api/analysis/modules` | Module, verifier and category catalogue |
| `GET /api/programs/{id}/restrictions` | Parsed policy |
| `GET /api/programs/{id}/scope-registry` | Counts by scope status, excluded assets and out-of-scope rules |
| `GET /api/programs/{id}/analysis-report?kind=technical\|executive&format=markdown\|html\|pdf\|json\|csv` | Program reports |
| `GET /api/findings?classification=…` | Filter findings by evidence classification |

Runs that were running when the backend stopped are marked `interrupted` at the next start, and
you can resume them. Completed stages and module results are kept.

## Database (schema v7, additive)

- New columns: `assets.scope_status`, `endpoints.function`, `endpoints.analysis`, `findings.classification`, `findings.fp_warnings`, `findings.evidence_refs`, `findings.analysis_run_id`.
- New table: `analysis_runs`.
- Existing rows are classified from data that already exists (status, source, scope reason). No row is deleted.

## Redaction change

Stored `Set-Cookie` headers now keep the cookie **name and attributes** (`Secure`, `HttpOnly`,
`SameSite`, `Path`, …) so session security can be judged. The value is still masked
(`session=[REDACTED]; Path=/`).

## Limitations

- Passive analysis of public programs can only be as good as the evidence it has. URL patterns produce hypotheses, not findings.
- Verifiers are tuned for the synthetic lab's account model (session cookie per synthetic user). They do not authenticate against real applications, by design.
- Policy parsing recognises common phrasings only. Always read the program's rules yourself.
- The AI review is optional and can only make results more cautious. It does not find new issues.
