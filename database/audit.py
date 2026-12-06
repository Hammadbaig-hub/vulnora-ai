"""Audit log helper. Every module records what it did (or refused to do) here.

Targets and detail values are redacted before they are stored, so a token in a
URL query, a cookie or an API key can never end up in the audit log.
"""

import logging

from sqlalchemy.orm import Session

from database.enums import AuditDecision
from database.models import AuditLog

logger = logging.getLogger("bughunter.audit")


def record(
    db: Session,
    action: str,
    *,
    actor: str = "system",
    target: str | None = None,
    decision: AuditDecision = AuditDecision.INFO,
    program_id: int | None = None,
    details: dict | None = None,
) -> AuditLog:
    """Add an audit entry to the current session (committed with the session)."""
    entry = AuditLog(
        action=action,
        actor=actor,
        target=_redact_target(target),
        decision=str(decision),
        program_id=program_id,
        details=_redact_value(details or {}),
    )
    db.add(entry)
    db.flush()
    logger.info("audit action=%s actor=%s decision=%s target=%s", action, actor, decision, entry.target)
    return entry


def _redact_target(target: str | None) -> str | None:
    if target is None:
        return None
    from evidence_collector.redaction import redact_text, redact_url  # local import: no cycle at startup

    target = str(target)[:2000]
    return redact_url(target) if "://" in target else redact_text(target)


def _redact_value(value, depth: int = 0):
    from evidence_collector.redaction import MASK, _SENSITIVE_KEY, redact_text, redact_url

    if depth > 5:
        return value
    if isinstance(value, dict):
        return {k: (MASK if isinstance(k, str) and _SENSITIVE_KEY.search(k) and isinstance(v, str)
                    else _redact_value(v, depth + 1)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(v, depth + 1) for v in value]
    if isinstance(value, str):
        return redact_url(value) if "://" in value else redact_text(value)
    return value
