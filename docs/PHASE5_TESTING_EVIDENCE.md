# Phase 5 – Controlled testing, Findings and Evidence

Phase 5 turns reconnaissance results into **potential findings** backed by
**redacted evidence**. Everything stays inside the program's scope.

## Safety rules (always on)

- **Network features are off by default.** Enable them on the Reconnaissance page first
  (audited). While they are off, the enforcement engine blocks every request.
- Safe checks only use targets that recon stored as **in scope** (live hosts and endpoints).
- Each request is checked by the Scope Enforcement Engine and written to the audit log.
  A target that the scope rules do not allow is **skipped and never sent**.
- Requests are plain `GET`s that never follow redirects. They respect the program's rate
  limit, a request budget, the **Emergency stop** and the scan's **Stop** button.
- You must tick *"I confirm this program's policy authorizes testing"* before a run starts
  (the API refuses without `confirm_authorized: true`).
- Nothing is exploited, nothing is written, no data is extracted, no denial of service.
- Only **you** can confirm a finding, and only once it has evidence attached.

## The safe checks

| Check | What it sends | What it reports |
|---|---|---|
| `headers` | 1 GET of each live host's home page | Missing security headers, session cookies without `HttpOnly`/`Secure`/`SameSite`, version banners |
| `cors` | 1 GET with `Origin: https://bh-cors-check.invalid` | The server trusts arbitrary origins (high severity if it also allows credentials) |
| `open_redirect` | Redirect-like parameters set to `https://bh-redirect-check.invalid/` | A 3xx `Location` pointing at that host. The `.invalid` domain can never resolve and is never contacted. |
| `reflection` | An inert marker such as `bh1a2b3c4d"'<bhx>` in query parameters | Quotes and angle brackets reflected **unencoded** into HTML, which is a strong XSS indicator. No script is ever sent. |
| `git_exposure` | 1 GET of `/.git/HEAD` | The `.git` folder is readable. Only the one-line HEAD pointer is read. |

Results are **potential** findings with a confidence score. Running the checks again
adds new evidence to the existing finding instead of creating a duplicate. A finding you
marked **false positive** is never re-opened.

## Using it

1. **Reconnaissance** → *Enable network features* → run a recon scan for the program
   (or import approved assets).
2. In the same page, open **Controlled testing · safe checks**, pick checks, tick the
   authorization box, then click **Run safe checks**.
3. Open **Findings** (or click *Review findings →*).

## Findings

- Create findings manually (**New finding**), import them (**Import findings**, JSON or
  CSV), accept an AI hypothesis (**AI Analysis** → *Accept as unverified finding*), or
  from safe checks.
- Each finding shows its current **scope status**, re-evaluated against today's rules.
- The affected URL must be **in scope**. Out-of-scope URLs are refused.
- Status: `new` (manual / imported) · `needs_review` (accepted AI hypothesis) · `potential`
  (safe check) → `confirmed` (by **human** review) → `submitted` → `resolved`, or
  `false_positive` / `duplicate`.
  - `confirmed`, `submitted` and `resolved` require at least one evidence item.
  - `submitted` and `resolved` require the finding to be confirmed first.
  - `duplicate` requires choosing the original finding of the same program. The app
    suggests likely duplicates (same category, host and path).
- Classification: category (with CWE), severity, confidence, description, steps to
  reproduce, impact, remediation.
- Text is redacted on save (tokens, keys, cookies, emails, card numbers).

## Evidence Manager

Three kinds of evidence per finding:

| Kind | Content | Storage |
|---|---|---|
| HTTP | Request / response (captured by checks, or pasted by you) | Redacted text in the database. The URL must be in scope. |
| Note | Your observation | Redacted text in the database |
| File | Screenshot (PNG/JPEG/GIF/WebP), text/JSON log, PDF, MP4 | `data/evidence/<hash>.<ext>`, mode `0600` |

Security details:

- Every item gets a **SHA-256**. **Verify integrity** recomputes it and shows *MODIFIED*
  if the stored content changed later.
- Files are checked against an allow-list and their magic bytes. SVG and HTML are refused.
  The size limit is 8 MB (`BUGHUNTER_MAX_EVIDENCE_BYTES`).
- File names you upload never touch the disk. Files are stored by hash, so path tricks
  like `../../etc/passwd` do nothing.
- Text files are redacted. **Images cannot be redacted automatically**: crop or blur
  secrets before uploading (the app shows a warning).
- Downloads are served with `nosniff` and a sandboxing CSP.
- Deleting a finding or a program also removes its stored files, unless another evidence
  item still uses the same file.

## Practice on the local lab first

```bash
bash scripts/run_lab.sh
```
Starts a deliberately vulnerable app on http://127.0.0.1:8081. It listens on loopback
only, so it is unreachable from your network. Then:

1. **Programs** → add "Local Practice Lab" (platform *Custom*).
2. **Scope Manager** → import (Preview, then Save):
   ```
   http://127.0.0.1:8081/
   !/admin
   ```
3. **Reconnaissance** → *Enable network features* → *Start recon*, then *Run safe checks*.

Expected: 7 potential findings (exposed .git, CORS with credentials, reflected input on
`/search`, open redirect on `/go`, cookie flags, missing headers, version banner).
`/safe-search` (encoded output) and `/api/public` (`*` without credentials) must **not**
be reported. They exist to prove that the checks avoid false positives.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/checks` | List the safe checks |
| POST | `/api/programs/{id}/checks` | Start a safe-check scan (`checks`, `max_requests`, `max_targets`, `confirm_authorized`) |
| GET | `/api/scans?scan_type=safe_checks` | Runs and their progress; stop with `POST /api/scans/{id}/stop` |
| GET | `/api/findings` | List (`program_id`, `status`, `severity`, `category`, `source`, `search`, `limit`, `offset`) |
| POST | `/api/programs/{id}/findings` | Create a finding |
| POST | `/api/programs/{id}/findings/import` | Import findings (`format`: `json` / `csv`) |
| GET / PATCH / DELETE | `/api/findings/{id}` | Detail (with evidence and possible duplicates) / classify / delete |
| GET / POST | `/api/findings/{id}/evidence` | List / add evidence (`kind`: `http`, `note`, `file` as base64) |
| GET | `/api/evidence/{id}/file` | Download an attachment |
| GET | `/api/evidence/{id}/verify` | Integrity check |
| DELETE | `/api/evidence/{id}` | Delete evidence |
