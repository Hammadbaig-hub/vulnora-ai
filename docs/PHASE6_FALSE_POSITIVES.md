# Phase 6 – False-positive review, duplicates and confidence

Open a finding and click **Run review**. The review **never changes the status**. It
scores the evidence, explains why, and lists likely duplicates. You decide what to do.

## Verdicts

| Verdict | Meaning |
|---|---|
| Likely valid | The evidence supports the finding |
| Needs more evidence | Plausible, but evidence, steps to reproduce or impact are missing or weak |
| Likely false positive | Evidence contradicts it (e.g. a re-check did not reproduce it) |
| Informational | Real, but usually out of scope on its own (missing headers, version banners, CORS without credentials) |

## What the rule-based reviewer checks

- No evidence → *needs more evidence*, confidence capped at 30 %.
- Only error pages (404/410/5xx) as evidence → weak.
- Manual / AI-hypothesis findings without steps to reproduce → *needs more evidence*.
- AI-hypothesis findings without evidence → confidence capped at 20 %.
- Reflection findings whose response sets a Content-Security-Policy → lower confidence.
- The last **re-check** result (see below).
- Other open findings with the same category, host and path → possible duplicates.

## Optional AI review

If an AI model is configured (**AI Settings**) and *use AI model* is ticked:

- Only **redacted**, size-limited finding data is sent, wrapped as untrusted data. The
  model is told to ignore instructions inside it (prompt-injection defence).
- The answer must match a strict schema.
- The model **cannot upgrade** a finding that the evidence checks rate as *needs more
  evidence* or *likely false positive*.
- If the model is down, the rule-based review is shown with a note.

## Re-check

For findings produced by a safe check, **Re-check now** re-runs that check against the
same in-scope URL (a few guarded GET requests, refused during an emergency stop or for
inactive programs).

- Reproduced → new evidence is added and confidence goes up.
- Not reproduced → confidence drops to 15 % or less and the review says *likely false positive*.

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/findings/{id}/review` | `{"use_ai": true}` → verdict, confidence, reasons, duplicate candidates |
| POST | `/api/findings/{id}/recheck` | Re-run the originating safe check |
