"""Evidence collection and redaction.

Stores request/response pairs, notes and attachments for findings with
credentials/tokens/PII redacted and a SHA-256 for integrity.
"""

from evidence_collector.redaction import MASK, redact_headers, redact_text, redact_url

__all__ = ["MASK", "redact_headers", "redact_text", "redact_url"]
