"""Program-level analysis reports: technical report and executive summary.

Exports: Markdown, HTML, PDF (via the existing converters), JSON and CSV.
Every report states the evidence classification of each finding; nothing unverified is
presented as a confirmed vulnerability. These are working documents for the researcher,
not platform submissions (per-finding drafts in Reports still need human approval).
"""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime

from database.enums import FindingClassification as FC
from database.models import AnalysisRun, Finding, Program
from report_generator.generator import _fence

CLASS_LABEL = {
    "verified_local_lab": "Verified in Local Lab", "needs_review": "Needs Review", "potential": "Potential",
    "hypothesis": "Hypothesis", "informational": "Informational", "false_positive": "False Positive",
}
CLASS_ORDER = ["verified_local_lab", "needs_review", "potential", "hypothesis", "informational", "false_positive"]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
DISCLAIMER = ("> Evidence classification matters: only *Verified in Local Lab* results were reproduced, and only "
              "against the synthetic local lab. *Needs Review*, *Potential* and *Hypothesis* items are NOT "
              "confirmed vulnerabilities and must be reproduced manually, within the program's rules, before "
              "anything is reported.")


def finding_id(f: Finding) -> str:
    return f"VUL-{f.id:06d}"


def _sorted(findings: list[Finding]) -> list[Finding]:
    rank = {c: i for i, c in enumerate(CLASS_ORDER)}
    return sorted(findings, key=lambda f: (rank.get(f.classification or "", 9), SEV_ORDER.get(f.severity, 9),
                                           -(f.confidence or 0), f.id))


def _counts(findings: list[Finding], attr: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        key = getattr(f, attr) or "unknown"
        out[key] = out.get(key, 0) + 1
    return out


def _table(counts: dict[str, int], label: str, names: dict | None = None) -> str:
    if not counts:
        return "_none_\n"
    rows = [f"| {label} | Count |", "|---|---|"]
    rows += [f"| {(names or {}).get(k, k)} | {v} |" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])]
    return "\n".join(rows) + "\n"


def technical(program: Program, findings: list[Finding], run: AnalysisRun | None) -> str:
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    findings = _sorted(findings)
    lines = [f"# Technical security analysis: {program.name}", "",
             f"Generated {now}. Program platform: {program.platform}. "
             + (f"Program URL: {program.program_url}." if program.program_url else ""), "", DISCLAIMER, ""]
    if run is not None:
        lines += ["## Analysis run", "", f"Run #{run.id}, status **{run.status}**.", "", run.summary or "", ""]
        ctx = (run.stats or {}).get("context", {})
        if ctx:
            lines += [f"- URLs/endpoints analysed: {ctx.get('endpoints', 0)} ({ctx.get('parameters', 0)} parameters)",
                      f"- Evidence exchanges analysed: {ctx.get('exchanges', 0)}",
                      f"- Rejected as not in scope: {ctx.get('rejected', {})}", ""]
    lines += ["## Summary by classification", "", _table(_counts(findings, "classification"), "Classification",
                                                         CLASS_LABEL),
              "## Summary by severity", "", _table(_counts(findings, "severity"), "Severity"),
              "## Findings", ""]
    if not findings:
        lines.append("_No findings._")
    for f in findings:
        lines += [f"### {finding_id(f)}: {f.title}", "",
                  f"- **Category:** {f.category}  ·  **CWE:** {f.cwe or '-'}",
                  f"- **Classification:** {CLASS_LABEL.get(f.classification or '', f.classification)}  ·  "
                  f"**Status:** {f.status}",
                  f"- **Severity:** {f.severity}  ·  **Confidence:** {round((f.confidence or 0) * 100)}%",
                  f"- **Affected asset:** `{f.affected_url or '-'}`",
                  f"- **Evidence references:** {', '.join(f.evidence_refs or []) or 'none'} "
                  f"({len(f.evidence)} attached item(s))", "",
                  "**Technical explanation**", "", f.description or "-", "",
                  "**Impact**", "", f.impact or "-", ""]
        if f.fp_warnings or f.fp_reasoning:
            lines += ["**False-positive warnings**", ""]
            lines += [f"- {w}" for w in (f.fp_warnings or [])]
            if f.fp_reasoning:
                lines.append(f"- {f.fp_reasoning}")
            lines.append("")
        lines += ["**Reproducibility**", "", _fence(f.steps_to_reproduce or "Not reproducible from stored data yet."),
                  "", "**Remediation**", "", f.remediation or "-", ""]
    return "\n".join(lines)


def executive(program: Program, findings: list[Finding], run: AnalysisRun | None) -> str:
    active = [f for f in findings if f.classification != FC.FALSE_POSITIVE]
    by_class = _counts(findings, "classification")
    serious = [f for f in _sorted(active) if f.severity in ("critical", "high")
               and f.classification in (FC.VERIFIED_LOCAL_LAB, FC.NEEDS_REVIEW, FC.POTENTIAL)][:10]
    lines = [f"# Executive summary: {program.name}", "",
             f"Generated {datetime.now(UTC).strftime('%Y-%m-%d')}.", "", DISCLAIMER, "",
             "## At a glance", "",
             f"- Results needing human review: **{by_class.get('needs_review', 0)}**",
             f"- Potential issues (indicator observed): **{by_class.get('potential', 0)}**",
             f"- Verified in the local lab: **{by_class.get('verified_local_lab', 0)}**",
             f"- Hypotheses (patterns only): **{by_class.get('hypothesis', 0)}**",
             f"- Filtered as false positives: **{by_class.get('false_positive', 0)}**", ""]
    if run is not None and run.summary:
        lines += ["## Latest analysis", "", run.summary, ""]
    lines += ["## Highest-priority items", ""]
    lines += [f"1. **{finding_id(f)}** {f.title} ({f.severity}, {CLASS_LABEL.get(f.classification or '', '')}) "
              f"on `{f.affected_url or '-'}`" for f in serious] or ["_No high-severity item with observed evidence._"]
    lines += ["", "## Exposure by category", "", _table(_counts(active, "category"), "Category"),
              "## Recommended next steps", "",
              "1. Manually reproduce every *Needs Review* item with your own test accounts.",
              "2. Collect evidence for *Potential* items or dismiss them.",
              "3. Treat *Hypothesis* items as a test plan, not as findings.",
              "4. Report only reproduced issues, following the program's policy."]
    return "\n".join(lines)


def to_json(program: Program, findings: list[Finding], run: AnalysisRun | None) -> str:
    return json.dumps({
        "program": {"id": program.id, "name": program.name, "platform": program.platform,
                    "program_url": program.program_url},
        "generated_at": datetime.now(UTC).isoformat(),
        "analysis_run": {"id": run.id, "status": run.status, "summary": run.summary,
                         "stats": run.stats} if run else None,
        "findings": [{
            "finding_id": finding_id(f), "id": f.id, "title": f.title, "category": f.category, "cwe": f.cwe,
            "classification": f.classification, "status": f.status, "severity": f.severity,
            "confidence": f.confidence, "affected_asset": f.affected_url, "explanation": f.description,
            "impact": f.impact, "evidence_references": f.evidence_refs or [], "evidence_items": len(f.evidence),
            "false_positive_warnings": f.fp_warnings or [], "false_positive_reasoning": f.fp_reasoning,
            "reproducibility": f.steps_to_reproduce, "remediation": f.remediation, "source": f.source,
        } for f in _sorted(findings)],
    }, indent=2, default=str)


def _cell(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["finding_id", "title", "category", "cwe", "classification", "status", "severity", "confidence",
                "affected_asset", "evidence_items", "evidence_references", "false_positive_warnings", "remediation"])
    for f in _sorted(findings):
        w.writerow([_cell(x) for x in (finding_id(f), f.title, f.category, f.cwe, f.classification, f.status,
                                       f.severity, f.confidence, f.affected_url, len(f.evidence),
                                       "; ".join(f.evidence_refs or []), " | ".join(f.fp_warnings or []),
                                       f.remediation)])
    return buf.getvalue()
