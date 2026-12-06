"""Findings, evidence, false-positive review and re-check endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from pydantic import ValidationError
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from ai_engine.providers import make_provider
from ai_engine.service import load_config
from backend.config import get_settings
from backend.deps import get_database, get_db, get_enforcer
from backend.schemas import (
    EvidenceCreate,
    EvidenceOut,
    EvidenceVerifyOut,
    FindingCreate,
    FindingDetailOut,
    FindingImportIn,
    FindingImportOut,
    FindingOut,
    FindingPage,
    FindingUpdate,
    RecheckOut,
    ReviewIn,
    ReviewOut,
)
from database import audit
from database.enums import FindingClassification, HUMAN_CONFIRMED, EvidenceKind, FindingSource, FindingStatus
from database.models import Evidence, Finding, Program
from database.session import Database
from evidence_collector import store as evidence_store
from evidence_collector.redaction import redact_text, redact_url
from false_positive_analyzer.analyzer import fingerprint, review, similar_findings
from false_positive_analyzer.importer import parse_finding_rows
from scope_manager.enforcer import ScopeEnforcer, ScopeViolation, load_rules
from scope_manager.rules import evaluate
from vulnerability_analyzer.checks import CHECKS, CWE

router = APIRouter(prefix="/api", tags=["findings"])

NEEDS_EVIDENCE = set(HUMAN_CONFIRMED)
# Allowed previous statuses for the "late" workflow steps.
REQUIRES_PREVIOUS = {
    FindingStatus.SUBMITTED: {FindingStatus.CONFIRMED, FindingStatus.SUBMITTED, FindingStatus.RESOLVED},
    FindingStatus.RESOLVED: {FindingStatus.CONFIRMED, FindingStatus.SUBMITTED, FindingStatus.RESOLVED},
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def evidence_dir(request: Request) -> Path:
    return request.app.state.evidence_dir


def _program_or_404(db: Session, program_id: int) -> Program:
    program = db.get(Program, program_id)
    if program is None:
        raise HTTPException(status_code=404, detail="Program not found")
    return program


def finding_or_404(db: Session, finding_id: int) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


def _evidence_counts(db: Session, ids: list[int]) -> dict[int, int]:
    if not ids:
        return {}
    rows = db.execute(
        select(Evidence.finding_id, func.count()).where(Evidence.finding_id.in_(ids)).group_by(Evidence.finding_id)
    ).all()
    return dict(rows)


def _rules_for(db: Session, program_id: int, cache: dict) -> list | None:
    if program_id not in cache:
        try:
            cache[program_id] = load_rules(db, program_id)
        except ValueError:
            cache[program_id] = None
    return cache[program_id]


def to_out(finding: Finding, count: int | None = None, db: Session | None = None,
           rules_cache: dict | None = None) -> FindingOut:
    out = FindingOut.model_validate(finding)
    out.evidence_count = len(finding.evidence) if count is None else count
    if db is not None and finding.affected_url:
        rules = _rules_for(db, finding.program_id, rules_cache if rules_cache is not None else {})
        if rules is None:
            out.scope_status, out.scope_reason = "unknown", "a stored out-of-scope rule is invalid"
        else:
            decision = evaluate(finding.affected_url, rules)
            out.scope_status = "in_scope" if decision.allowed else "out_of_scope"
            out.scope_reason = decision.reason
    return out


def _require_in_scope(db: Session, program_id: int, url: str, what: str = "affected URL") -> str:
    """Findings and evidence must point at an in-scope target (no traffic is sent)."""
    try:
        rules = load_rules(db, program_id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail="A stored out-of-scope rule is invalid; fix scope first") from exc
    decision = evaluate(url, rules)
    if not decision.allowed:
        raise HTTPException(status_code=422, detail=f"The {what} is not in scope: {decision.reason}")
    return redact_url(url)[:2000]


# ------------------------------------------------------------------ findings
@router.get("/findings", response_model=FindingPage)
def list_findings(
    program_id: int | None = None,
    status_: FindingStatus | None = Query(default=None, alias="status"),
    severity: str | None = None,
    category: str | None = None,
    source: FindingSource | None = None,
    classification: FindingClassification | None = None,
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> FindingPage:
    query = select(Finding)
    if program_id is not None:
        query = query.where(Finding.program_id == program_id)
    if status_ is not None:
        query = query.where(Finding.status == status_)
    if severity:
        query = query.where(Finding.severity == severity)
    if category:
        query = query.where(Finding.category == category)
    if source is not None:
        query = query.where(Finding.source == source)
    if classification is not None:
        query = query.where(Finding.classification == classification)
    if search:
        like = f"%{search}%"
        query = query.where(or_(Finding.title.ilike(like), Finding.affected_url.ilike(like)))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    severity_rank = case(SEVERITY_ORDER, value=Finding.severity, else_=99)
    rows = list(db.scalars(query.order_by(severity_rank, Finding.id.desc()).limit(limit).offset(offset)))
    counts = _evidence_counts(db, [f.id for f in rows])
    cache: dict = {}
    return FindingPage(total=total, items=[to_out(f, counts.get(f.id, 0), db, cache) for f in rows])


@router.post("/programs/{program_id}/findings", response_model=FindingDetailOut, status_code=status.HTTP_201_CREATED)
def create_finding(program_id: int, payload: FindingCreate, db: Session = Depends(get_db)) -> FindingDetailOut:
    _program_or_404(db, program_id)
    url = _require_in_scope(db, program_id, payload.affected_url)
    finding = Finding(
        program_id=program_id,
        title=redact_text(payload.title.strip(), 300),
        category=str(payload.category),
        severity=str(payload.severity),
        status=FindingStatus.NEEDS_REVIEW if payload.source == "ai_hypothesis" else FindingStatus.NEW,
        confidence=min(payload.confidence, 0.3) if payload.source == "ai_hypothesis" else payload.confidence,
        affected_url=url,
        description=redact_text(payload.description),
        impact=redact_text(payload.impact),
        steps_to_reproduce=redact_text(payload.steps_to_reproduce),
        remediation=redact_text(payload.remediation),
        reference_links=redact_text(payload.references),
        cwe=CWE.get(payload.category),
        source=payload.source,
        fingerprint=fingerprint(program_id, str(payload.category), url),
        details={},
    )
    db.add(finding)
    db.flush()
    audit.record(db, "finding.created", actor="user", target=url, program_id=program_id,
                 details={"finding_id": finding.id, "source": payload.source, "severity": finding.severity})
    return get_finding(finding.id, db)


@router.post("/programs/{program_id}/findings/import", response_model=FindingImportOut)
def import_findings(program_id: int, payload: FindingImportIn, db: Session = Depends(get_db)) -> FindingImportOut:
    """Import findings (JSON list or CSV). Each row is validated and scope-checked; all start as 'new'."""
    _program_or_404(db, program_id)
    rows, errors = parse_finding_rows(payload.content, payload.format)
    created: list[int] = []
    try:
        rules = load_rules(db, program_id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail="A stored out-of-scope rule is invalid; fix scope first") from exc
    for line, row in rows:
        try:
            data = FindingCreate.model_validate({**row, "source": "manual"})
        except ValidationError as exc:
            errors.append(f"row {line}: " + "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}"
                                                       for e in exc.errors())[:300])
            continue
        decision = evaluate(data.affected_url, rules)
        if not decision.allowed:
            errors.append(f"row {line}: affected URL not in scope ({decision.reason})")
            continue
        url = redact_url(data.affected_url)[:2000]
        finding = Finding(
            program_id=program_id, title=redact_text(data.title, 300), category=str(data.category),
            severity=str(data.severity), status=FindingStatus.NEW, confidence=data.confidence, affected_url=url,
            description=redact_text(data.description), impact=redact_text(data.impact),
            steps_to_reproduce=redact_text(data.steps_to_reproduce), remediation=redact_text(data.remediation),
            reference_links=redact_text(data.references), cwe=CWE.get(data.category), source=FindingSource.IMPORT,
            fingerprint=fingerprint(program_id, str(data.category), url), details={"imported": True},
        )
        db.add(finding)
        db.flush()
        created.append(finding.id)
    if not created:
        raise HTTPException(status_code=422, detail="No finding imported: " + ("; ".join(errors[:5]) or "empty"))
    audit.record(db, "findings.imported", actor="user", program_id=program_id,
                 details={"created": len(created), "errors": len(errors), "format": payload.format})
    return FindingImportOut(created=created, errors=errors[:200])


@router.get("/findings/{finding_id}", response_model=FindingDetailOut)
def get_finding(finding_id: int, db: Session = Depends(get_db)) -> FindingDetailOut:
    finding = finding_or_404(db, finding_id)
    evidence = sorted(finding.evidence, key=lambda e: e.id)
    out = FindingDetailOut(
        **to_out(finding, len(evidence), db).model_dump(),
        evidence=[EvidenceOut.model_validate(e) for e in evidence],
        similar=[f.id for f in similar_findings(db, finding)],
    )
    return out


@router.patch("/findings/{finding_id}", response_model=FindingDetailOut)
def update_finding(finding_id: int, payload: FindingUpdate, db: Session = Depends(get_db)) -> FindingDetailOut:
    finding = finding_or_404(db, finding_id)
    changes = payload.model_dump(exclude_unset=True)

    new_status = changes.get("status")
    if "duplicate_of_id" in changes and changes["duplicate_of_id"] is not None:
        original = db.get(Finding, changes["duplicate_of_id"])
        if original is None or original.program_id != finding.program_id or original.id == finding.id:
            raise HTTPException(status_code=422, detail="duplicate_of_id must be another finding of the same program")
        new_status = new_status or FindingStatus.DUPLICATE
        if new_status != FindingStatus.DUPLICATE:
            raise HTTPException(status_code=422, detail="duplicate_of_id is only valid with status 'duplicate'")
        finding.duplicate_of_id = original.id
    if new_status == FindingStatus.DUPLICATE and finding.duplicate_of_id is None:
        raise HTTPException(status_code=422, detail="Choose which finding this duplicates (duplicate_of_id)")
    if new_status in NEEDS_EVIDENCE and not finding.evidence:
        raise HTTPException(status_code=409, detail=f"Add evidence before marking a finding as {new_status}")
    if new_status in REQUIRES_PREVIOUS and finding.status not in REQUIRES_PREVIOUS[new_status]:
        raise HTTPException(status_code=409,
                            detail=f"A finding must be confirmed by human review before it can be {new_status}")
    if new_status is not None:
        if new_status != FindingStatus.DUPLICATE:
            finding.duplicate_of_id = None
        finding.status = str(new_status)
        # A human decision is final for the analysis engine, and keeps the classification consistent.
        finding.details = {k: v for k, v in (finding.details or {}).items() if k != "analysis_fp"}
        if new_status == FindingStatus.FALSE_POSITIVE:
            finding.classification = FindingClassification.FALSE_POSITIVE
        elif finding.classification == FindingClassification.FALSE_POSITIVE:
            finding.classification = FindingClassification.NEEDS_REVIEW

    if changes.get("affected_url"):
        finding.affected_url = _require_in_scope(db, finding.program_id, changes["affected_url"])
    for field in ("title", "description", "impact", "steps_to_reproduce", "remediation", "fp_reasoning"):
        if field in changes:
            finding.__setattr__(field, redact_text(changes[field]) if changes[field] is not None else None)
    if "references" in changes:
        finding.reference_links = redact_text(changes["references"]) if changes["references"] else None
    if changes.get("category"):
        finding.category = str(changes["category"])
        finding.cwe = CWE.get(changes["category"])
    if changes.get("severity"):
        finding.severity = str(changes["severity"])
    if changes.get("confidence") is not None:
        finding.confidence = changes["confidence"]
    if finding.source != FindingSource.SAFE_CHECK and ({"category", "affected_url"} & changes.keys()):
        finding.fingerprint = fingerprint(finding.program_id, finding.category, finding.affected_url)

    audit.record(db, "finding.updated", actor="user", target=finding.affected_url, program_id=finding.program_id,
                 details={"finding_id": finding.id, "fields": sorted(changes),
                          **({"status": str(new_status)} if new_status else {})})
    db.flush()
    return get_finding(finding.id, db)


@router.delete("/findings/{finding_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_finding(finding_id: int, request: Request, db: Session = Depends(get_db)) -> None:
    finding = finding_or_404(db, finding_id)
    paths = {e.storage_path for e in finding.evidence if e.storage_path}
    audit.record(db, "finding.deleted", actor="user", target=finding.affected_url, program_id=finding.program_id,
                 details={"finding_id": finding.id, "title": finding.title[:200]})
    db.delete(finding)
    db.flush()
    evidence_store.delete_unused_files(db, evidence_dir(request), paths)


# ------------------------------------------------------------------ evidence
@router.get("/findings/{finding_id}/evidence", response_model=list[EvidenceOut])
def list_evidence(finding_id: int, db: Session = Depends(get_db)) -> list[Evidence]:
    return sorted(finding_or_404(db, finding_id).evidence, key=lambda e: e.id)


@router.post("/findings/{finding_id}/evidence", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
def add_evidence(finding_id: int, payload: EvidenceCreate, request: Request, db: Session = Depends(get_db)) -> Evidence:
    finding = finding_or_404(db, finding_id)
    try:
        if payload.kind == EvidenceKind.HTTP:
            if not payload.url or not (payload.request_text or payload.response_text):
                raise HTTPException(status_code=422, detail="HTTP evidence needs a URL and a request or response")
            url = _require_in_scope(db, finding.program_id, payload.url, "evidence URL")
            evidence = evidence_store.manual_http(
                url=url, method=payload.method, request_text=payload.request_text,
                response_text=payload.response_text, status_code=payload.status_code, summary=payload.summary,
                reproduction_steps=payload.reproduction_steps)
        elif payload.kind == EvidenceKind.NOTE:
            if not (payload.text or payload.summary).strip():
                raise HTTPException(status_code=422, detail="A note needs some text")
            evidence = evidence_store.note(summary=payload.summary, text=payload.text)
        else:
            if not (payload.file_name and payload.content_type and payload.content_base64):
                raise HTTPException(status_code=422, detail="A file needs file_name, content_type and content_base64")
            evidence = evidence_store.store_file(
                evidence_dir(request), file_name=payload.file_name, content_type=payload.content_type,
                content_base64=payload.content_base64, max_bytes=get_settings().max_evidence_bytes,
                summary=payload.summary)
    except evidence_store.EvidenceError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    evidence.finding_id = finding.id
    db.add(evidence)
    db.flush()
    audit.record(db, "evidence.added", actor="user", target=evidence.url or evidence.file_name,
                 program_id=finding.program_id,
                 details={"finding_id": finding.id, "evidence_id": evidence.id, "kind": evidence.kind,
                          "sha256": evidence.sha256, "redacted": evidence.redacted})
    return evidence


def _evidence_or_404(db: Session, evidence_id: int) -> Evidence:
    evidence = db.get(Evidence, evidence_id)
    if evidence is None:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return evidence


@router.get("/evidence/{evidence_id}/file")
def download_evidence_file(evidence_id: int, request: Request, db: Session = Depends(get_db)) -> FileResponse:
    evidence = _evidence_or_404(db, evidence_id)
    path = evidence_store.file_path(evidence_dir(request), evidence)
    if evidence.kind != EvidenceKind.FILE or path is None:
        raise HTTPException(status_code=404, detail="No file stored for this evidence")
    inline = (evidence.content_type or "").startswith("image/")
    return FileResponse(
        path,
        media_type=evidence.content_type or "application/octet-stream",
        filename=evidence.file_name or path.name,
        content_disposition_type="inline" if inline else "attachment",
        headers={"X-Content-Type-Options": "nosniff",
                 "Content-Security-Policy": "default-src 'none'; img-src 'self'; sandbox",
                 "Cache-Control": "no-store"},
    )


@router.get("/evidence/{evidence_id}/verify", response_model=EvidenceVerifyOut)
def verify_evidence(evidence_id: int, request: Request, db: Session = Depends(get_db)) -> EvidenceVerifyOut:
    evidence = _evidence_or_404(db, evidence_id)
    return EvidenceVerifyOut(evidence_id=evidence.id, intact=evidence_store.verify(evidence_dir(request), evidence))


@router.delete("/evidence/{evidence_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_evidence(evidence_id: int, request: Request, db: Session = Depends(get_db)) -> None:
    evidence = _evidence_or_404(db, evidence_id)
    finding = db.get(Finding, evidence.finding_id)
    if finding.status in NEEDS_EVIDENCE and len(finding.evidence) <= 1:
        raise HTTPException(status_code=409, detail=f"A {finding.status} finding must keep at least one evidence item")
    path = evidence.storage_path
    audit.record(db, "evidence.deleted", actor="user", program_id=finding.program_id,
                 details={"finding_id": finding.id, "evidence_id": evidence.id, "sha256": evidence.sha256})
    db.delete(evidence)
    db.flush()
    if path:
        evidence_store.delete_unused_files(db, evidence_dir(request), {path})


# ------------------------------------------------------- review and re-check
@router.post("/findings/{finding_id}/review", response_model=ReviewOut)
def review_finding(finding_id: int, payload: ReviewIn, request: Request, db: Session = Depends(get_db)) -> ReviewOut:
    """False-positive / duplicate review. Never changes the finding's status."""
    finding = finding_or_404(db, finding_id)
    provider = make_provider(load_config(db), getattr(request.app.state, "http_transport", None)) \
        if payload.use_ai else None
    evidence = sorted(finding.evidence, key=lambda e: e.id)
    assessment, notes = review(finding, evidence, similar_findings(db, finding), provider)
    finding.confidence = assessment.confidence
    finding.fp_reasoning = "\n".join(f"- {r}" for r in assessment.reasons)[:10_000]
    finding.reviewed_at = datetime.now(UTC)
    finding.details = {**(finding.details or {}), "review": {**assessment.as_dict(), "notes": notes}}
    audit.record(db, "finding.reviewed", actor="ai" if provider else "rules", target=finding.affected_url,
                 program_id=finding.program_id,
                 details={"finding_id": finding.id, "verdict": assessment.verdict,
                          "confidence": assessment.confidence, "engine": assessment.engine})
    db.flush()
    return ReviewOut(**assessment.as_dict(), notes=notes, finding=to_out(finding))


@router.post("/findings/{finding_id}/recheck", response_model=RecheckOut)
def recheck_finding(
    finding_id: int,
    request: Request,
    database: Database = Depends(get_database),
    enforcer: ScopeEnforcer = Depends(get_enforcer),
) -> RecheckOut:
    """Re-run the safe check that produced this finding (a few guarded GET requests)."""
    with database.session() as db:
        finding = finding_or_404(db, finding_id)
        if finding.source != FindingSource.SAFE_CHECK or finding.check_id not in CHECKS:
            raise HTTPException(status_code=409, detail="Only findings produced by a safe check can be re-checked")
        program = db.get(Program, finding.program_id)
        if enforcer.is_stopped(db):
            raise HTTPException(status_code=409, detail="Emergency stop is active")
        if not enforcer.network_enabled(db):
            raise HTTPException(status_code=409, detail="Network features are disabled; enable them first")
        if program.archived or not program.is_active:
            raise HTTPException(status_code=409, detail="Program is inactive")
    try:
        info = request.app.state.check_engine.recheck(finding_id)
    except ScopeViolation as exc:
        raise HTTPException(status_code=409, detail=f"Blocked by scope enforcement: {exc.decision.reason}") from exc
    with database.session() as db:
        return RecheckOut(**info, finding=to_out(db.get(Finding, finding_id)))
