"""Evidence collection (Phase 5) and redaction (used from Phase 4).

Stores request/response pairs, headers, timestamps and scope-check results for
every potential finding, with credentials/tokens/PII redacted.
"""

from evidence_collector.redaction import MASK, redact_headers, redact_text, redact_url

__all__ = ["MASK", "redact_headers", "redact_text", "redact_url"]
