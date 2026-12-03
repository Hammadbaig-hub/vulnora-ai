# Phase 3 – Reconnaissance

Recon maps the attack surface of a program, **passive first**, and only ever
contacts hosts that the Scope Enforcement Engine allows.

## What a recon scan does

| Stage | What happens | Traffic to the target? |
|---|---|---|
| 1. Seeds | Hosts and URLs written in your in-scope rules | none |
| 2. Passive | crt.sh (certificate logs), Wayback Machine (archived URLs), subfinder if installed. Run for every in-scope wildcard such as `*.example.com` | **none** (public third-party data) |
| 3. Classify | Every discovered host/URL is checked against scope. Out-of-scope items are saved as "out", **never contacted** | none |
| 4. Active | For in-scope hosts only: is it live? page title, technologies, links on the home page, login/registration forms, and well-known files | read-only `GET` |

Well-known files checked in stage 4:
`robots.txt`, `sitemap.xml`, `.well-known/security.txt`, `swagger.json`,
`openapi.json`, `v2/api-docs`, `v3/api-docs`, `swagger-ui/`, `swagger-ui.html`,
`api-docs`, `redoc`, `graphql`. A file only counts as found if its **content**
looks right, so sites that answer "200 OK" to everything don't create fake results.

## Safety guarantees (all covered by automated tests)

- Every request passes the `ScanGuard`: scope, program active, method allowed, emergency stop.
- Every request waits for its slot in the per-host rate limit (default 2 requests/second).
- Only `GET`. Redirects are followed only if the new location is in scope; otherwise they are noted.
- Each scan has a request budget (default 2000). When it runs out the scan stops.
- If anything is blocked mid-scan (scope changed, program deactivated, emergency
  stop pressed), the whole scan halts immediately.
- IP ranges (CIDR) are never swept. Add individual IPs as rules if you need them tested.
- Response bodies are read up to 1 MB only.
- Your program's required headers (e.g. `X-Bug-Bounty: username`) are sent on every request.

## How to run a scan

1. **Programs** → add the program.
2. **Scope Manager** → import the scope. In **Testing policy** add any headers the
   program requires (e.g. `X-Bug-Bounty: your-h1-username`) and save.
3. **Reconnaissance** → choose the program → **Start recon**.
   - *Passive discovery*: always safe to leave on.
   - *Active checks* / *Well-known files*: sends read-only requests to in-scope hosts.
   - *Max hosts* / *Max requests*: start small (e.g. 20 hosts / 500 requests) on a new program.
4. Watch progress in **Scan history**. **Stop** ends the scan at once.
5. Review **Assets** (tick *Show out-of-scope* to see what was found but not touched)
   and **Attack surface** (filter by Login, Registration, API docs, …).

Typical duration: each in-scope host needs about 13 requests, i.e. ~7 seconds at
2 requests/second. Up to 4 hosts are probed in parallel (each host keeps its own limit).

## Optional: install subfinder (more subdomains)

```bash
sudo apt install -y subfinder
```
Installs ProjectDiscovery's passive subdomain finder. The Recon page shows
whether it was found. It only queries public sources, not your target.

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/programs/{id}/recon` | start a scan (options in body) |
| GET | `/api/scans?program_id=` | scan history |
| GET | `/api/scans/{id}` | progress and summary |
| POST | `/api/scans/{id}/stop` | stop a running scan |
| GET | `/api/programs/{id}/assets` | discovered hosts |
| GET | `/api/programs/{id}/endpoints?category=` | discovered URLs |
| GET | `/api/integrations` | installed external tools |
| GET | `/api/audit?important=true` | audit log without routine "allowed" entries |

## Verify Phase 3

```bash
bash scripts/test.sh
```
All tests must pass (128 at the end of Phase 3). The recon tests use a fake
internet, so running them sends no real traffic.
