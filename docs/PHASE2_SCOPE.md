# Phase 2 – Scope Manager & Scope Enforcement Engine

The Scope Enforcement Engine is the safety core of AI Bug Hunter. Every later
module (recon, scanners, tool adapters) **must** ask it before sending a request.

## How a decision is made

For each target (URL or host) the engine checks, in order:

1. **Emergency stop** is off (red button in the top bar).
2. The **program exists and is active**.
3. The **HTTP method** is allowed for the program.
   - Default: `GET`, `HEAD`, `OPTIONS`. You may enable `POST` per program.
   - `PUT`, `PATCH`, `DELETE`, `TRACE`, `CONNECT` are **always** blocked.
4. **Scope rules**:
   - If any **out-of-scope** rule matches → BLOCKED (exclusions always win).
   - If the program has **no in-scope rules** → BLOCKED (authorization unclear).
   - If an **in-scope** rule matches → ALLOWED.
   - Otherwise → BLOCKED (**default deny**).

Every decision, allowed or blocked, goes into the **Audit Log**.
A scan that hits one blocked target is halted completely (`ScanGuard`).

## Rule types

| Type | Example | Matches |
|---|---|---|
| `domain` | `api.example.com` | exactly that host (not its subdomains) |
| `wildcard` | `*.example.com` | any subdomain, **not** `example.com` itself |
| `url` | `https://example.com/app` | that host and path prefix (`/app`, `/app/x`, not `/apple`) |
| `path` | `/logout` | exclusion on every host (out-of-scope only) |
| `ip` | `203.0.113.5` | that address |
| `cidr` | `203.0.113.0/24` | any address in the range (max /16) |

In-scope rules only cover ports 80 and 443. To allow another port, use a `url`
rule such as `https://api.example.com:8443/`. Out-of-scope rules apply to every
port and ignore letter case, so they cannot be dodged.

Before matching, targets are cleaned up so tricks cannot bypass exclusions:
`%2e%2e`, double encoding, `/a/../logout`, `//logout`, `;jsessionid=`,
trailing dots, upper case, `user@host` URLs, backslashes, and non-http schemes
are all handled (the last three are simply blocked).

## Importing scope

Open **Scope Manager**, choose the program, paste into **Import scope**:

**Plain text** (works for copy-paste from any program page):
```
In scope:
*.example.com      Main web apps
api.example.com
Out of scope:
blog.example.com
!/logout
```
`!` before a line = out of scope. `#` = comment. Text after the target is kept as a note.

**HackerOne CSV** – on the program's Scope page click *Download CSV*, then
load the file with the file picker. Assets with `eligible_for_submission=false`
become out-of-scope rules; non-web assets (mobile apps, hardware) are skipped
with a warning.

**HackerOne JSON** – the `structured_scopes` response from the HackerOne API.

**JSON (use for Bugcrowd)**:
```json
{"in_scope": ["*.example.com", {"target": "https://api.example.com/v2"}],
 "out_of_scope": ["status.example.com"]}
```

Entries the parser does not understand (for example `*.example.*`) are listed
as warnings and **not** added. Because the engine is default-deny, a skipped
entry can never make the scope wider. Read the warnings and add explicit rules
if needed.

## Test a target

The **Test a target** box asks the engine without sending any traffic, so you
can confirm your rules before any scanning starts.

## Using the engine from code (for later phases)

```python
guard = enforcer.guard(program_id, actor="recon")
guard.check("https://app.example.com/login")  # raises ScopeViolation if blocked
guard.wait_turn("app.example.com")            # waits for the per-host rate limit
```

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/programs/{id}/scope` | list rules |
| POST | `/api/programs/{id}/scope/rules` | add one rule |
| DELETE | `/api/programs/{id}/scope/rules/{rule_id}` | remove a rule |
| POST | `/api/programs/{id}/scope/import` | import scope text/CSV/JSON |
| POST | `/api/programs/{id}/scope/check` | test a target (no traffic) |
| PATCH | `/api/programs/{id}` | active flag, rate limit, allowed methods |
| GET | `/api/scope/status` | emergency stop state and global limits |
| POST | `/api/scope/emergency-stop` | `{"active": true}` blocks everything |

## Verify Phase 2

```bash
bash scripts/test.sh
```
All tests must pass (95 at the end of Phase 2).

## Import preview, CSV and history

- **Preview** parses the data and shows every rule (new / already present) plus warnings
  before anything is saved. Nothing is stored until you click **Save**.
- **CSV (Bugcrowd / generic)**: a target column (`target`, `identifier`, `asset`, `uri`,
  `url`, `name`, `value`) **and** an explicit scope column (`in_scope`, `scope`,
  `eligible`, `eligible_for_submission`, `status`) with values such as in/out, yes/no or
  true/false. Without a scope column nothing is imported, so a CSV can never widen the
  scope by accident.
- Single-label hostnames (e.g. a word copied from the policy text) are flagged.
- Every saved import keeps its **original data** (Import history → *view original*).
- Excluding an asset from the inventory adds an exact out-of-scope rule.
- API: `POST /api/programs/{id}/scope/import` (`dry_run`, `source_name`),
  `GET /api/programs/{id}/scope/imports[/{import_id}]`.
