# Phase 7 – Reports

Generate a report **draft** from a finding, review and edit it, **approve** it, export it
and submit it on HackerOne or Bugcrowd **yourself**. The tool never submits anything.

## Formats

| Platform | Structure |
|---|---|
| HackerOne | Asset, Weakness (CWE), Category, Severity · Summary · Steps To Reproduce · Supporting Material/References · Impact · Suggested Remediation · References |
| Bugcrowd | Target, Category, VRT category, suggested priority (P1–P5), CWE · Description · Proof of Concept / Steps to Reproduce · Impact · Evidence · Suggested Fix · References |
| Generic | Summary table (incl. verification status) · Description · Steps · Impact · Evidence · Remediation · References |

The program's platform is used by default; you can pick another one when generating.
Severity maps to Bugcrowd priority as critical → P1, high → P2, medium → P3,
low → P4, info → P5. Treat the VRT category and priority as suggestions and adjust them
to the program's own rating rules.

## Workflow

1. **Findings** → open the finding → **Generate report draft**.
2. The **Reports** page opens with warnings (not confirmed, no evidence, no impact, …).
   If the finding is not confirmed by human review, the draft starts with an
   **UNVERIFIED DRAFT** banner.
3. Edit the Markdown. **Preview** shows the HTML version (sandboxed; not an export).
4. **Approve** – only possible when the finding is *confirmed*, *submitted* or *resolved*.
   Approval removes the UNVERIFIED banner.
5. **Download .md / .html / .pdf** or **Copy Markdown** – all disabled while the report is a draft.
6. Submit it yourself on the platform, then **Mark submitted (by me)**. A confirmed
   finding then moves to *submitted*.

## Safety

- Reports are refused for findings marked *false positive* or *duplicate*.
- Approval and export require a finding confirmed by human review; unverified drafts are labelled.
- All content is redacted again when the report is generated **and** every time you save
  your edits, so a pasted token never ends up in a report.
- Evidence is put in code fences that the evidence content cannot close.
- The HTML export escapes everything, never creates links, and carries a
  `default-src 'none'` Content-Security-Policy.

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/findings/{id}/reports` | `{"platform": "hackerone" \| "bugcrowd" \| "generic"}` (optional) |
| GET | `/api/reports` | List (`program_id`, `finding_id`) |
| GET / PATCH / DELETE | `/api/reports/{id}` | Read / edit `title`, `content_markdown`, `status` / delete |
| GET | `/api/reports/{id}/preview` | Sandboxed HTML preview (any status) |
| GET | `/api/reports/{id}/export?format=markdown\|html\|pdf` | Download (approved / submitted reports only) |
