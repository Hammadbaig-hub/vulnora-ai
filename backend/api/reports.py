"""Report drafts: generate from a finding, edit, list, export. Never submitted automatically."""

import re

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.api.findings import finding_or_404
from backend.deps import get_db
from backend.schemas import ReportCreate, ReportOut, ReportUpdate
from database import audit
from database.enums import HUMAN_CONFIRMED, FindingStatus, ReportStatus
from database.models import Finding, Program, Report
from evidence_collector.redaction import redact_text
from report_generator.generator import ReportRefused, build, strip_unverified_banner, to_html_document, to_pdf

router = APIRouter(prefix="/api", tags=["reports"])


def _out(report: Report, warnings: list[str] | None = None) -> ReportOut:
    out = ReportOut.model_validate(report)
    out.program_id = report.finding.program_id if report.finding else None
    out.warnings = warnings or []
    return out


def _report_or_404(db: Session, report_id: int) -> Report:
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@router.post("/findings/{finding_id}/reports", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def generate_report(finding_id: int, payload: ReportCreate, db: Session = Depends(get_db)) -> ReportOut:
    finding = finding_or_404(db, finding_id)
    program = db.get(Program, finding.program_id)
    try:
        draft = build(finding, sorted(finding.evidence, key=lambda e: e.id), program, payload.platform)
    except ReportRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    report = Report(finding_id=finding.id, title=draft.title, platform=draft.platform,
                    content_markdown=draft.markdown, status=ReportStatus.DRAFT)
    db.add(report)
    db.flush()
    audit.record(db, "report.generated", actor="user", target=draft.title, program_id=finding.program_id,
                 details={"report_id": report.id, "finding_id": finding.id, "platform": draft.platform,
                          "warnings": len(draft.warnings)})
    return _out(report, draft.warnings)


@router.get("/reports", response_model=list[ReportOut])
def list_reports(
    program_id: int | None = None,
    finding_id: int | None = None,
    limit: int = Query(default=200, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[ReportOut]:
    query = select(Report).join(Finding).order_by(Report.id.desc()).limit(limit)
    if program_id is not None:
        query = query.where(Finding.program_id == program_id)
    if finding_id is not None:
        query = query.where(Report.finding_id == finding_id)
    return [_out(r) for r in db.scalars(query)]


@router.get("/reports/{report_id}", response_model=ReportOut)
def get_report(report_id: int, db: Session = Depends(get_db)) -> ReportOut:
    return _out(_report_or_404(db, report_id))


@router.patch("/reports/{report_id}", response_model=ReportOut)
def update_report(report_id: int, payload: ReportUpdate, db: Session = Depends(get_db)) -> ReportOut:
    report = _report_or_404(db, report_id)
    changes = payload.model_dump(exclude_unset=True)
    if changes.get("title"):
        report.title = redact_text(changes["title"], 300)
    if changes.get("content_markdown"):
        # Re-redacted on every save so pasted secrets never end up in a report.
        report.content_markdown = redact_text(changes["content_markdown"])
    new_status = changes.get("status")
    finding = report.finding
    if new_status in (ReportStatus.APPROVED, ReportStatus.SUBMITTED):
        # Human approval: only for findings a human confirmed (never for unverified hypotheses).
        if finding.status not in HUMAN_CONFIRMED:
            raise HTTPException(status_code=409, detail=f"The finding is '{finding.status}'. Confirm it by human "
                                                        "review (with evidence) before approving the report.")
        if new_status == ReportStatus.SUBMITTED and report.status == ReportStatus.DRAFT:
            raise HTTPException(status_code=409, detail="Approve the report before marking it as submitted")
        report.content_markdown = strip_unverified_banner(report.content_markdown)
    if new_status:
        report.status = str(new_status)
        # The researcher submitted it by hand on the platform: reflect that on the finding.
        if new_status == ReportStatus.SUBMITTED and finding.status == FindingStatus.CONFIRMED:
            finding.status = FindingStatus.SUBMITTED
    audit.record(db, "report.updated", actor="user", target=report.title, program_id=report.finding.program_id,
                 details={"report_id": report.id, "fields": sorted(changes),
                          **({"status": str(changes["status"])} if changes.get("status") else {})})
    db.flush()
    return _out(report)


@router.delete("/reports/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_report(report_id: int, db: Session = Depends(get_db)) -> None:
    report = _report_or_404(db, report_id)
    audit.record(db, "report.deleted", actor="user", target=report.title, program_id=report.finding.program_id,
                 details={"report_id": report.id})
    db.delete(report)


@router.get("/reports/{report_id}/preview")
def preview_report(report_id: int, db: Session = Depends(get_db)) -> Response:
    """Rendered HTML for on-screen review (any status). Not a download, not an export."""
    report = _report_or_404(db, report_id)
    return Response(content=to_html_document(report.title, report.content_markdown),
                    media_type="text/html; charset=utf-8",
                    headers={"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; "
                             "style-src 'unsafe-inline'; sandbox", "Cache-Control": "no-store"})


@router.get("/reports/{report_id}/export")
def export_report(
    report_id: int,
    format: str = Query(default="markdown", pattern="^(markdown|html|pdf)$"),
    db: Session = Depends(get_db),
) -> Response:
    report = _report_or_404(db, report_id)
    if report.status == ReportStatus.DRAFT:
        raise HTTPException(status_code=409, detail="Approve the report before exporting it (human approval step)")
    slug = re.sub(r"[^a-z0-9]+", "-", report.title.lower()).strip("-")[:60] or "report"
    audit.record(db, "report.exported", actor="user", target=report.title, program_id=report.finding.program_id,
                 details={"report_id": report.id, "format": format})
    if format == "html":
        body = to_html_document(report.title, report.content_markdown)
        media, ext = "text/html; charset=utf-8", "html"
    elif format == "pdf":
        body, media, ext = to_pdf(report.title, report.content_markdown), "application/pdf", "pdf"
    else:
        body, media, ext = report.content_markdown, "text/markdown; charset=utf-8", "md"
    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="report-{report.id}-{slug}.{ext}"',
                 "X-Content-Type-Options": "nosniff"},
    )


# ------------------------------------------------------------- program-level analysis reports
@router.get("/programs/{program_id}/analysis-report")
def program_analysis_report(
    program_id: int,
    kind: str = Query(default="technical", pattern="^(technical|executive)$"),
    format: str = Query(default="markdown", pattern="^(markdown|html|pdf|json|csv)$"),
    include_false_positives: bool = False,
    db: Session = Depends(get_db),
) -> Response:
    """Technical report / executive summary of a program's findings (a working document, not a submission)."""
    from database.models import AnalysisRun
    from report_generator import program_report

    program = db.get(Program, program_id)
    if program is None:
        raise HTTPException(status_code=404, detail="Program not found")
    query = select(Finding).where(Finding.program_id == program_id)
    if not include_false_positives:
        query = query.where(Finding.status != FindingStatus.FALSE_POSITIVE)
    findings = list(db.scalars(query))
    run = db.scalar(select(AnalysisRun).where(AnalysisRun.program_id == program_id)
                    .order_by(AnalysisRun.id.desc()).limit(1))
    title = f"{'Technical report' if kind == 'technical' else 'Executive summary'}: {program.name}"
    slug = re.sub(r"[^a-z0-9]+", "-", program.name.lower()).strip("-")[:40] or "program"
    audit.record(db, "report.program_exported", actor="user", target=title, program_id=program_id,
                 details={"kind": kind, "format": format, "findings": len(findings)})
    if format == "json":
        body, media, ext = program_report.to_json(program, findings, run), "application/json", "json"
    elif format == "csv":
        body, media, ext = program_report.to_csv(findings), "text/csv; charset=utf-8", "csv"
    else:
        md = (program_report.technical if kind == "technical" else program_report.executive)(program, findings, run)
        if format == "html":
            body, media, ext = to_html_document(title, md), "text/html; charset=utf-8", "html"
        elif format == "pdf":
            body, media, ext = to_pdf(title, md), "application/pdf", "pdf"
        else:
            body, media, ext = md, "text/markdown; charset=utf-8", "md"
    return Response(content=body, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{kind}-{slug}.{ext}"',
                             "X-Content-Type-Options": "nosniff"})
