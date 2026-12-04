"""ORM models (database tables).

Program 1--* ScopeRule
Program 1--* Asset
Program 1--* Scan
Program 1--* Finding 1--* Evidence
Finding 1--* Report
AuditLog stands alone so log entries survive even if a program is deleted.
"""

from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.enums import AuditDecision, FindingStatus, ScanStatus, Severity
from database.session import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class Program(TimestampMixin, Base):
    __tablename__ = "programs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    platform: Mapped[str] = mapped_column(String(20))
    program_url: Mapped[str | None] = mapped_column(String(500))
    policy_notes: Mapped[str | None] = mapped_column(Text)
    max_requests_per_second: Mapped[float] = mapped_column(Float, default=2.0)
    # Comma-separated HTTP methods testing modules may use. Read-only by default.
    allowed_methods: Mapped[str] = mapped_column(String(100), default="GET,HEAD,OPTIONS")
    # Headers some programs require on every request, e.g. {"X-Bug-Bounty": "my-username"}.
    extra_headers: Mapped[dict] = mapped_column(JSON, default=dict)
    # Program handle on the platform, e.g. "acme" for hackerone.com/acme or bugcrowd.com/acme.
    platform_handle: Mapped[str | None] = mapped_column(String(200))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    scope_rules: Mapped[list["ScopeRule"]] = relationship(back_populates="program", cascade="all, delete-orphan")
    assets: Mapped[list["Asset"]] = relationship(back_populates="program", cascade="all, delete-orphan")
    scans: Mapped[list["Scan"]] = relationship(back_populates="program", cascade="all, delete-orphan")
    findings: Mapped[list["Finding"]] = relationship(back_populates="program", cascade="all, delete-orphan")
    endpoints: Mapped[list["Endpoint"]] = relationship(back_populates="program", cascade="all, delete-orphan")


class ScopeRule(TimestampMixin, Base):
    __tablename__ = "scope_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id", ondelete="CASCADE"), index=True)
    rule_type: Mapped[str] = mapped_column(String(20))      # RuleType
    target_type: Mapped[str] = mapped_column(String(20))    # TargetType
    value: Mapped[str] = mapped_column(String(500))
    notes: Mapped[str | None] = mapped_column(Text)

    program: Mapped[Program] = relationship(back_populates="scope_rules")


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id", ondelete="CASCADE"), index=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    url: Mapped[str | None] = mapped_column(String(1000))
    asset_type: Mapped[str] = mapped_column(String(30), default="web")
    source: Mapped[str] = mapped_column(String(50), default="manual")   # which recon source found it
    in_scope: Mapped[bool] = mapped_column(Boolean, default=False)       # default deny
    scope_reason: Mapped[str | None] = mapped_column(Text)
    is_live: Mapped[bool | None] = mapped_column(Boolean)
    technologies: Mapped[list] = mapped_column(JSON, default=list)
    http_status: Mapped[int | None] = mapped_column(Integer)
    title: Mapped[str | None] = mapped_column(String(300))
    web_server: Mapped[str | None] = mapped_column(String(200))
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    program: Mapped[Program] = relationship(back_populates="assets")


class Endpoint(Base):
    """A URL / route discovered during recon (passive archives, sitemap, links, ...)."""

    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("program_id", "url", name="uq_endpoint_program_url"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(2000))
    host: Mapped[str] = mapped_column(String(255), index=True)
    path: Mapped[str] = mapped_column(String(2000))
    # page | login | register | api | api_doc | robots | sitemap | security_txt | script | static
    category: Mapped[str] = mapped_column(String(30), default="page", index=True)
    source: Mapped[str] = mapped_column(String(50))
    status_code: Mapped[int | None] = mapped_column(Integer)
    content_type: Mapped[str | None] = mapped_column(String(100))
    in_scope: Mapped[bool] = mapped_column(Boolean, default=False)
    scope_reason: Mapped[str | None] = mapped_column(Text)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    program: Mapped[Program] = relationship(back_populates="endpoints")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id", ondelete="CASCADE"), index=True)
    scan_type: Mapped[str] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(20), default=ScanStatus.PENDING)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    summary: Mapped[str | None] = mapped_column(Text)
    options: Mapped[dict] = mapped_column(JSON, default=dict)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)     # live progress counters
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    program: Mapped[Program] = relationship(back_populates="scans")


class Finding(TimestampMixin, Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[int | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    title: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(60))
    severity: Mapped[str] = mapped_column(String(20), default=Severity.INFO)
    status: Mapped[str] = mapped_column(String(20), default=FindingStatus.POTENTIAL)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)   # 0.0 - 1.0
    description: Mapped[str | None] = mapped_column(Text)
    fp_reasoning: Mapped[str | None] = mapped_column(Text)
    duplicate_of_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id", ondelete="SET NULL"))
    affected_url: Mapped[str | None] = mapped_column(String(2000))
    impact: Mapped[str | None] = mapped_column(Text)
    steps_to_reproduce: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    cwe: Mapped[str | None] = mapped_column(String(20))
    source: Mapped[str] = mapped_column(String(30), default="manual")         # FindingSource
    check_id: Mapped[str | None] = mapped_column(String(60))                    # safe check that produced it
    fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)     # duplicate detection
    details: Mapped[dict] = mapped_column(JSON, default=dict)                   # check data + review result
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    program: Mapped[Program] = relationship(back_populates="findings")
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="finding", cascade="all, delete-orphan")
    reports: Mapped[list["Report"]] = relationship(back_populates="finding", cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(20), default="http")   # EvidenceKind
    url: Mapped[str] = mapped_column(String(2000), default="")
    method: Mapped[str] = mapped_column(String(10), default="")
    request_text: Mapped[str | None] = mapped_column(Text)     # redacted
    response_text: Mapped[str | None] = mapped_column(Text)    # redacted / truncated
    status_code: Mapped[int | None] = mapped_column(Integer)
    response_headers: Mapped[dict] = mapped_column(JSON, default=dict)
    summary: Mapped[str | None] = mapped_column(Text)
    reproduction_steps: Mapped[str | None] = mapped_column(Text)
    scope_check: Mapped[str | None] = mapped_column(Text)
    # Integrity + attachments. Files live under the evidence folder, named by hash.
    sha256: Mapped[str | None] = mapped_column(String(64))
    file_name: Mapped[str | None] = mapped_column(String(255))
    content_type: Mapped[str | None] = mapped_column(String(100))
    file_size: Mapped[int | None] = mapped_column(Integer)
    storage_path: Mapped[str | None] = mapped_column(String(500))
    redacted: Mapped[bool] = mapped_column(Boolean, default=True)   # False only for binary files (images)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    finding: Mapped[Finding] = relationship(back_populates="evidence")


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    platform: Mapped[str] = mapped_column(String(20))
    content_markdown: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="draft")   # ReportStatus
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    finding: Mapped[Finding] = relationship(back_populates="reports")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(50), default="system")     # module or "user"
    action: Mapped[str] = mapped_column(String(100))
    target: Mapped[str | None] = mapped_column(String(2000))
    decision: Mapped[str] = mapped_column(String(20), default=AuditDecision.INFO)
    program_id: Mapped[int | None] = mapped_column(Integer, index=True)  # no FK on purpose
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class AppSetting(Base):
    """Small key/value store for platform-wide state (e.g. the emergency stop)."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AIAnalysis(Base):
    """One AI (or rule-based) analysis run and its structured result."""

    __tablename__ = "ai_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(50), default="attack_surface")
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|running|completed|failed
    engine: Mapped[str | None] = mapped_column(String(200))             # "rules" or "ollama:llama3.2:3b"
    summary: Mapped[str | None] = mapped_column(Text)
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    notes: Mapped[list] = mapped_column(JSON, default=list)
    input_stats: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
