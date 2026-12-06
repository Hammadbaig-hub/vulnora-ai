"""Report generator (Phase 7).

Builds HackerOne / Bugcrowd / generic report drafts and exports Markdown, HTML
and PDF after the researcher approves them. Reports are never submitted automatically.
"""

from report_generator.generator import (
    PLATFORMS,
    Draft,
    ReportRefused,
    build,
    markdown_to_html,
    to_html_document,
    to_pdf,
)

__all__ = ["PLATFORMS", "Draft", "ReportRefused", "build", "markdown_to_html", "to_html_document", "to_pdf"]
