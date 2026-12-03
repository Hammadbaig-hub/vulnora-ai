"""Audit log helper. Every module records what it did (or refused to do) here."""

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
        target=target,
        decision=str(decision),
        program_id=program_id,
        details=details or {},
    )
    db.add(entry)
    db.flush()
    logger.info("audit action=%s actor=%s decision=%s target=%s", action, actor, decision, target)
    return entry
