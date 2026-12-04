"""Report generator (Phase 7).

Builds HackerOne / Bugcrowd style report drafts and exports Markdown and
print-ready HTML (use the browser's "Print -> Save as PDF" for a PDF).
Reports are never submitted automatically.
"""

from report_generator.generator import PLATFORMS, Draft, ReportRefused, build, markdown_to_html, to_html_document

__all__ = ["PLATFORMS", "Draft", "ReportRefused", "build", "markdown_to_html", "to_html_document"]
