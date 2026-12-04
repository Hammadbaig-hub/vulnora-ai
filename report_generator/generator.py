"""Builds HackerOne / Bugcrowd style reports from a finding and its evidence.

Reports are DRAFTS for the researcher to review and paste into the platform
themselves. Nothing is ever submitted automatically.

Everything put into a report is redacted again here (defence in depth), and
the HTML export escapes all content and ships with a restrictive CSP.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from database.enums import FindingStatus
from database.models import Evidence, Finding, Program
from evidence_collector.redaction import redact_text, redact_url

SEVERITY_LABEL = {"info": "None (informational)", "low": "Low", "medium": "Medium", "high": "High",
                  "critical": "Critical"}
# Bugcrowd's Vulnerability Rating Taxonomy uses P1 (most severe) .. P5 (informational).
BUGCROWD_PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"}
# Closest top-level Bugcrowd VRT category for each internal category.
BUGCROWD_VRT = {
    "sqli": "Server-Side Injection",
    "xss": "Cross-Site Scripting (XSS)",
    "idor": "Broken Access Control (BAC) > Insecure Direct Object References (IDOR)",
    "broken_access_control": "Broken Access Control (BAC)",
    "authentication": "Broken Authentication and Session Management",
    "authorization": "Broken Access Control (BAC)",
    "ssrf": "Server Security Misconfiguration > Server-Side Request Forgery (SSRF)",
    "csrf": "Cross-Site Request Forgery (CSRF)",
    "open_redirect": "Unvalidated Redirects and Forwards > Open Redirect",
    "security_misconfiguration": "Server Security Misconfiguration",
    "information_disclosure": "Sensitive Data Exposure",
    "api_security": "Broken Access Control (BAC)",
    "business_logic": "Broken Access Control (BAC)",
    "file_upload": "Server-Side Injection > File Upload",
    "session_management": "Broken Authentication and Session Management",
    "cors_misconfiguration": "Server Security Misconfiguration",
    "server_side": "Server-Side Injection",
}
CATEGORY_NAME = {
    "sqli": "SQL Injection", "xss": "Cross-Site Scripting", "idor": "Insecure Direct Object Reference",
    "broken_access_control": "Broken Access Control", "authentication": "Authentication",
    "authorization": "Authorization", "ssrf": "Server-Side Request Forgery", "csrf": "Cross-Site Request Forgery",
    "open_redirect": "Open Redirect", "security_misconfiguration": "Security Misconfiguration",
    "information_disclosure": "Information Disclosure", "api_security": "API Security",
    "business_logic": "Business Logic", "file_upload": "File Upload", "session_management": "Session Management",
    "cors_misconfiguration": "CORS Misconfiguration", "server_side": "Server-side",
}
PLATFORMS = ("hackerone", "bugcrowd", "generic")


class ReportRefused(ValueError):
    pass


@dataclass
class Draft:
    title: str
    platform: str
    markdown: str
    warnings: list[str] = field(default_factory=list)


def _fence(text: str) -> str:
    """Code fence that cannot be closed by the content itself."""
    longest = max((len(m) for m in re.findall(r"`{3,}", text)), default=2)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}http\n{text.rstrip()}\n{ticks}"


def _steps(text: str | None) -> str:
    text = redact_text(text or "").strip()
    if not text:
        return "_Add the exact steps to reproduce before submitting._"
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if all(re.match(r"^(\d+[.)]|[-*])\s", ln) for ln in lines):
        return "\n".join(lines)
    return "\n".join(f"{i}. {ln}" for i, ln in enumerate(lines, 1))


def _evidence_md(evidence: list[Evidence]) -> str:
    if not evidence:
        return "_No evidence attached._"
    blocks = []
    for i, e in enumerate(evidence, 1):
        when = e.captured_at.strftime("%Y-%m-%d %H:%M UTC") if e.captured_at else "?"
        head = f"**Evidence {i}** ({e.kind}, captured {when}, SHA-256 `{(e.sha256 or '')[:16]}…`)"
        if e.summary:
            head += f" – {redact_text(e.summary, 500)}"
        parts = [head]
        if e.kind == "http":
            if e.request_text:
                parts.append("Request:\n" + _fence(redact_text(e.request_text, 6000)))
            if e.response_text:
                parts.append("Response (truncated):\n" + _fence(redact_text(e.response_text, 3000)))
        elif e.kind == "note":
            parts.append(redact_text(e.response_text, 4000))
        elif e.kind == "file":
            parts.append(f"Attachment: `{e.file_name}` ({e.content_type}, {e.file_size} bytes) – "
                         "upload this file with the report.")
        blocks.append("\n\n".join(parts))
    return "\n\n".join(blocks)


def build(finding: Finding, evidence: list[Evidence], program: Program, platform: str | None = None) -> Draft:
    platform = platform or (program.platform if program.platform in PLATFORMS else "generic")
    if platform == "custom":
        platform = "generic"
    if platform not in PLATFORMS:
        raise ReportRefused(f"unknown platform {platform!r}")
    if finding.status in (FindingStatus.FALSE_POSITIVE, FindingStatus.DUPLICATE):
        raise ReportRefused(f"finding is marked {finding.status}; reports are not generated for it")

    warnings: list[str] = []
    if finding.status == FindingStatus.POTENTIAL:
        warnings.append("Finding is still POTENTIAL: confirm it manually before submitting this report.")
    if not evidence:
        warnings.append("No evidence attached; triagers will likely close the report as not reproducible.")
    if not (finding.steps_to_reproduce or "").strip():
        warnings.append("Steps to reproduce are empty.")
    if not (finding.impact or "").strip():
        warnings.append("Impact is empty; describe what an attacker gains.")
    if finding.severity == "info":
        warnings.append("Severity is informational; many programs do not accept informational reports.")

    title = redact_text(finding.title, 300)
    url = redact_url(finding.affected_url or "") or "_not set_"
    category = CATEGORY_NAME.get(finding.category, finding.category)
    description = redact_text(finding.description, 10_000).strip() or "_Describe the vulnerability._"
    impact = redact_text(finding.impact, 5000).strip() or "_Describe the security impact._"
    fix = redact_text(finding.remediation, 5000).strip()
    steps = _steps(finding.steps_to_reproduce)
    ev = _evidence_md(evidence)
    generated = datetime.now(UTC).strftime("%Y-%m-%d")
    footer = (f"\n\n---\n_Prepared {generated} for {redact_text(program.name, 200)}. Tested only within the "
              "program's published scope, with read-only requests at a limited rate. "
              "Sensitive values in this report are redacted._\n")

    if platform == "hackerone":
        weakness = f"{finding.cwe}: {category}" if finding.cwe else category
        md = (
            f"# {title}\n\n"
            f"**Asset:** `{url}`  \n**Weakness:** {weakness}  \n"
            f"**Severity:** {SEVERITY_LABEL.get(finding.severity, finding.severity)}\n\n"
            f"## Summary\n\n{description}\n\n"
            f"## Steps To Reproduce\n\n{steps}\n\n"
            f"## Supporting Material/References\n\n{ev}\n\n"
            f"## Impact\n\n{impact}\n"
            + (f"\n## Suggested Remediation\n\n{fix}\n" if fix else "")
            + footer
        )
    elif platform == "bugcrowd":
        md = (
            f"# {title}\n\n"
            f"**Target:** `{url}`  \n"
            f"**VRT:** {BUGCROWD_VRT.get(finding.category, category)}  \n"
            f"**Suggested priority:** {BUGCROWD_PRIORITY.get(finding.severity, 'P5')}"
            + (f"  \n**Weakness:** {finding.cwe}" if finding.cwe else "") + "\n\n"
            f"## Description\n\n{description}\n\n"
            f"## Proof of Concept / Steps to Reproduce\n\n{steps}\n\n"
            f"## Impact\n\n{impact}\n\n"
            f"## Evidence\n\n{ev}\n"
            + (f"\n## Suggested Fix\n\n{fix}\n" if fix else "")
            + footer
        )
    else:
        md = (
            f"# {title}\n\n"
            f"| | |\n|---|---|\n| Affected URL | `{url}` |\n| Category | {category} |\n"
            f"| Severity | {SEVERITY_LABEL.get(finding.severity, finding.severity)} |\n"
            f"| CWE | {finding.cwe or 'n/a'} |\n| Confidence | {round((finding.confidence or 0) * 100)}% |\n\n"
            f"## Description\n\n{description}\n\n## Steps to reproduce\n\n{steps}\n\n"
            f"## Impact\n\n{impact}\n\n## Evidence\n\n{ev}\n"
            + (f"\n## Remediation\n\n{fix}\n" if fix else "")
            + footer
        )
    return Draft(title=title, platform=platform, markdown=md, warnings=warnings)


# ------------------------------------------------------------ Markdown -> HTML
_INLINE_CODE = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_ITALIC = re.compile(r"(?<![\w*])_(.+?)_(?![\w])")


def _inline(text: str) -> str:
    """Escape first, then apply a few inline styles. No links or raw HTML are ever emitted."""
    out = []
    pos = 0
    for m in _INLINE_CODE.finditer(text):
        out.append(_style(html.escape(text[pos:m.start()])))
        out.append(f"<code>{html.escape(m.group(1))}</code>")
        pos = m.end()
    out.append(_style(html.escape(text[pos:])))
    return "".join(out)


def _style(escaped: str) -> str:
    escaped = _BOLD.sub(r"<strong>\1</strong>", escaped)
    return _ITALIC.sub(r"<em>\1</em>", escaped)


def markdown_to_html(md: str) -> str:
    lines = md.split("\n")
    out: list[str] = []
    i = 0
    para: list[str] = []
    list_tag: str | None = None

    def flush_para():
        nonlocal para
        if para:
            out.append("<p>" + "<br>".join(_inline(p.rstrip(" ")) for p in para) + "</p>")
            para = []

    def close_list():
        nonlocal list_tag
        if list_tag:
            out.append(f"</{list_tag}>")
            list_tag = None

    while i < len(lines):
        line = lines[i]
        fence = re.match(r"^(`{3,})(\w*)\s*$", line)
        if fence:
            flush_para()
            close_list()
            ticks = fence.group(1)
            body = []
            i += 1
            while i < len(lines) and lines[i].strip() != ticks:
                body.append(lines[i])
                i += 1
            out.append("<pre><code>" + html.escape("\n".join(body)) + "</code></pre>")
            i += 1
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", line)
        if heading:
            flush_para()
            close_list()
            level = len(heading.group(1))
            out.append(f"<h{level}>{_inline(heading.group(2))}</h{level}>")
        elif re.match(r"^\s*---+\s*$", line):
            flush_para()
            close_list()
            out.append("<hr>")
        elif line.startswith("|") and line.rstrip().endswith("|"):
            flush_para()
            close_list()
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-+:?", c) for c in cells if c):
                    rows.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in cells) + "</tr>")
                i += 1
            out.append("<table>" + "".join(rows) + "</table>")
            continue
        elif m := re.match(r"^\s*(\d+)[.)]\s+(.*)$", line):
            flush_para()
            if list_tag != "ol":
                close_list()
                out.append("<ol>")
                list_tag = "ol"
            out.append(f"<li>{_inline(m.group(2))}</li>")
        elif m := re.match(r"^\s*[-*]\s+(.*)$", line):
            flush_para()
            if list_tag != "ul":
                close_list()
                out.append("<ul>")
                list_tag = "ul"
            out.append(f"<li>{_inline(m.group(1))}</li>")
        elif not line.strip():
            flush_para()
            close_list()
        else:
            close_list()
            para.append(line)
        i += 1
    flush_para()
    close_list()
    return "\n".join(out)


def to_html_document(title: str, md: str) -> str:
    body = markdown_to_html(md)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;
color:#1f2937;line-height:1.55}}
h1{{font-size:1.6rem;border-bottom:2px solid #e5e7eb;padding-bottom:.4rem}} h2{{font-size:1.2rem;margin-top:1.8rem}}
code{{background:#f3f4f6;padding:.1rem .3rem;border-radius:3px;font-size:.9em}}
pre{{background:#111827;color:#e5e7eb;padding:1rem;border-radius:6px;overflow-x:auto;white-space:pre-wrap;
word-break:break-all}} pre code{{background:none;color:inherit;padding:0}}
table{{border-collapse:collapse}} td{{border:1px solid #e5e7eb;padding:.3rem .6rem}} hr{{margin-top:2rem}}
@media print{{pre{{white-space:pre-wrap}} body{{margin:0}}}}
</style></head><body>
{body}
</body></html>
"""
