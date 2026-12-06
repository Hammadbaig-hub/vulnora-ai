"""Request/response shapes for the API (validated by Pydantic)."""

import re
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, AliasChoices, BaseModel, ConfigDict, Field, HttpUrl, field_validator

from database.enums import (
    AuditDecision,
    EvidenceKind,
    FindingSource,
    FindingStatus,
    Platform,
    ReportStatus,
    RuleType,
    Severity,
    TargetType,
    VulnCategory,
)


def _as_utc(value: datetime) -> datetime:
    # SQLite drops timezone info; every stored time is UTC, so mark it as such.
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


UTCDatetime = Annotated[datetime, AfterValidator(_as_utc)]

_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}")
# Hop-by-hop / framing headers and credentials are never set from program settings.
_BLOCKED_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "cookie", "authorization"}
_HANDLE = r"^[A-Za-z0-9_.-]{1,200}$"


class HealthOut(BaseModel):
    status: str
    app: str
    version: str
    environment: str
    database: str
    ai_provider: str


class ProgramCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    platform: Platform = Platform.CUSTOM
    program_url: HttpUrl | None = None
    policy_notes: str | None = Field(default=None, max_length=50_000)
    # Hard upper bound of 20 rps: this tool is not a load generator.
    max_requests_per_second: float = Field(default=2.0, gt=0, le=20)
    platform_handle: str | None = Field(default=None, pattern=_HANDLE)
    description: str | None = Field(default=None, max_length=10_000)


class ProgramOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    platform: Platform
    program_url: str | None
    policy_notes: str | None
    max_requests_per_second: float
    allowed_methods: list[str]
    extra_headers: dict[str, str] = {}
    platform_handle: str | None = None
    description: str | None = None
    archived: bool = False
    is_active: bool
    created_at: UTCDatetime

    @field_validator("allowed_methods", mode="before")
    @classmethod
    def _split_methods(cls, value):
        return [m for m in value.split(",") if m] if isinstance(value, str) else value


class ProgramUpdate(BaseModel):
    """Only the fields you send are changed."""

    name: str | None = Field(default=None, min_length=2, max_length=200)
    platform: Platform | None = None
    program_url: HttpUrl | None = None
    platform_handle: str | None = Field(default=None, pattern=_HANDLE)
    description: str | None = Field(default=None, max_length=10_000)
    policy_notes: str | None = Field(default=None, max_length=50_000)
    max_requests_per_second: float | None = Field(default=None, gt=0, le=20)
    allowed_methods: list[Literal["GET", "HEAD", "OPTIONS", "POST"]] | None = Field(default=None, min_length=1)
    extra_headers: dict[str, str] | None = None
    is_active: bool | None = None

    @field_validator("extra_headers")
    @classmethod
    def _check_headers(cls, value):
        if value is None:
            return value
        if len(value) > 10:
            raise ValueError("at most 10 extra headers")
        for name, val in value.items():
            if not _HEADER_NAME.fullmatch(name):
                raise ValueError(f"invalid header name: {name!r}")
            if name.lower() in _BLOCKED_HEADERS:
                raise ValueError(f"header {name} cannot be set here")
            if len(val) > 500 or any(c in val for c in "\r\n\x00"):
                raise ValueError(f"invalid value for header {name}")
        return value


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: UTCDatetime
    actor: str
    action: str
    target: str | None
    decision: AuditDecision
    program_id: int | None
    details: dict


class StatsOut(BaseModel):
    programs: int
    active_programs: int = 0
    archived_programs: int = 0
    imported_assets: int = 0
    findings_new: int = 0
    findings_needs_review: int = 0
    findings_submitted: int = 0
    total_assets: int
    in_scope_assets: int
    out_of_scope_assets: int
    live_assets: int
    endpoints_total: int
    out_of_scope_blocked: int
    findings_total: int
    findings_confirmed: int
    findings_potential: int
    findings_false_positive: int
    scans_total: int
    reports_total: int
    # v7: scope registry + analysis
    unknown_assets: int = 0
    excluded_assets: int = 0
    classified_endpoints: int = 0
    total_urls: int = 0
    analysis_runs: int = 0
    findings_hypothesis: int = 0
    findings_review_required: int = 0
    findings_verified_lab: int = 0
    findings_informational: int = 0


# ----------------------------------------------------------------- Phase 2: scope
class ScopeRuleCreate(BaseModel):
    rule_type: RuleType
    target_type: TargetType | Literal["auto"] = "auto"
    value: str = Field(min_length=1, max_length=500)
    notes: str | None = Field(default=None, max_length=2000)


class ScopeRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    program_id: int
    rule_type: RuleType
    target_type: TargetType
    value: str
    notes: str | None
    created_at: UTCDatetime


class ScopeImportIn(BaseModel):
    format: Literal["auto", "text", "hackerone_csv", "hackerone_json", "json", "csv"] = "auto"
    content: str = Field(min_length=1, max_length=2_000_000)
    replace: bool = False  # True = delete existing rules first
    dry_run: bool = False  # True = preview only, nothing is saved
    source_name: str | None = Field(default=None, max_length=255)


class ScopeRulePreview(BaseModel):
    rule_type: RuleType
    target_type: TargetType
    value: str
    notes: str | None
    exists: bool


class ScopeImportOut(BaseModel):
    format: str
    dry_run: bool = False
    import_id: int | None = None
    added: list[ScopeRuleOut]
    preview: list[ScopeRulePreview] = []
    skipped_existing: int
    warnings: list[str]
    assets_reclassified: int


class ScopeImportRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    program_id: int
    format: str
    source_name: str | None
    added: int
    skipped: int
    warnings: list[str]
    replaced: bool
    created_at: UTCDatetime


class ScopeImportDetailOut(ScopeImportRecordOut):
    raw_content: str


class ScopeCheckIn(BaseModel):
    target: str = Field(min_length=1, max_length=2000)
    method: str = Field(default="GET", max_length=10)


class ScopeDecisionOut(BaseModel):
    allowed: bool
    reason: str
    target: str
    matched_rule: str | None
    host: str | None


class EmergencyStopIn(BaseModel):
    active: bool
    reason: str = Field(default="", max_length=500)


class NetworkFeaturesIn(BaseModel):
    enabled: bool
    reason: str = Field(default="", max_length=500)


class ScopeStatusOut(BaseModel):
    emergency_stop: bool
    network_features: bool = False
    global_max_requests_per_second: float
    forbidden_methods: list[str]


# ------------------------------------------------------------- Phase 3: recon
class ReconOptionsIn(BaseModel):
    passive: bool = True
    active: bool = True
    common_paths: bool = True
    use_subfinder: bool = True
    max_hosts: int = Field(default=50, ge=1, le=500)
    max_requests: int = Field(default=2000, ge=10, le=20_000)
    workers: int = Field(default=4, ge=1, le=8)


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    program_id: int
    scan_type: str
    status: str
    started_at: UTCDatetime | None
    finished_at: UTCDatetime | None
    summary: str | None
    options: dict
    stats: dict
    created_at: UTCDatetime


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    program_id: int
    host: str
    url: str | None
    asset_type: str
    source: str
    in_scope: bool
    scope_reason: str | None
    is_live: bool | None
    http_status: int | None
    title: str | None
    web_server: str | None
    technologies: list[str]
    last_checked_at: UTCDatetime | None
    discovered_at: UTCDatetime
    verification_status: str = "unverified"
    updated_at: UTCDatetime | None = None
    history: list = []


class AssetImportIn(BaseModel):
    format: Literal["auto", "text", "csv", "json"] = "auto"
    content: str = Field(min_length=1, max_length=5_000_000)
    source_label: str = Field(default="manual", min_length=1, max_length=40, pattern=r"^[A-Za-z0-9_.-]+$")


class AssetImportOut(BaseModel):
    format: str
    assets_created: int
    assets_updated: int
    assets_unchanged: int
    endpoints_created: int
    in_scope: int
    out_of_scope: int
    errors: list[str]


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    url: str
    host: str
    path: str
    category: str
    source: str
    status_code: int | None
    content_type: str | None
    in_scope: bool
    discovered_at: UTCDatetime


class EndpointPage(BaseModel):
    total: int
    items: list[EndpointOut]
    categories: dict[str, int]


class IntegrationOut(BaseModel):
    name: str
    available: bool
    path: str | None
    passive: bool
    description: str
    install_hint: str


# ------------------------------------------------------------------ Phase 4: AI
class AISettingsOut(BaseModel):
    provider: Literal["none", "ollama", "openai_compatible"]
    base_url: str
    model: str
    api_key_set: bool
    api_key_hint: str | None
    is_local: bool


class AISettingsIn(BaseModel):
    provider: Literal["none", "ollama", "openai_compatible"]
    base_url: HttpUrl
    model: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._:/@+-]+$")
    api_key: str | None = Field(default=None, max_length=500)
    clear_api_key: bool = False

    @field_validator("base_url")
    @classmethod
    def _no_credentials(cls, value: HttpUrl) -> HttpUrl:
        if value.username or value.password:
            raise ValueError("put the API key in the API key field, not in the URL")
        return value


class AITestOut(BaseModel):
    ok: bool
    message: str
    models: list[str]
    latency_ms: int


class HypothesisReviewIn(BaseModel):
    decision: Literal["accept", "reject"]
    note: str = Field(default="", max_length=2000)


class HypothesisReviewOut(BaseModel):
    analysis_id: int
    index: int
    decision: str
    finding_id: int | None


class AIAnalysisOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    program_id: int
    kind: str
    status: str
    engine: str | None
    summary: str | None
    result: dict
    notes: list
    input_stats: dict
    error: str | None
    duration_ms: int | None
    created_at: UTCDatetime
    finished_at: UTCDatetime | None


# ------------------------------------------------- Programs / dashboard summary
class ProgramSummaryOut(BaseModel):
    program_id: int
    scope_rules: int
    in_scope_rules: int
    assets: int
    in_scope_assets: int
    live_assets: int
    endpoints: int
    scans: int
    findings: int
    findings_open: int
    reports: int
    last_scan_at: UTCDatetime | None


class DashboardOut(BaseModel):
    stats: "StatsOut"
    findings_by_severity: dict[str, int]
    findings_by_status: dict[str, int]
    findings_by_category: dict[str, int]
    reports_by_status: dict[str, int]
    active_scans: int
    emergency_stop: bool
    activity: list[dict]               # [{"date": "YYYY-MM-DD", "actions": n, "blocked": n}]
    programs: list[dict]               # per-program counts
    recent_findings: list["FindingOut"]
    recent_scope_decisions: list[AuditLogOut] = []
    network_features: bool = False
    findings_by_classification: dict[str, int] = {}
    latest_analysis: dict | None = None


# ---------------------------------------------------------------- Findings
class FindingCreate(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    category: VulnCategory
    severity: Severity = Severity.LOW
    affected_url: str = Field(min_length=1, max_length=2000)
    description: str | None = Field(default=None, max_length=20_000)
    impact: str | None = Field(default=None, max_length=10_000)
    steps_to_reproduce: str | None = Field(default=None, max_length=20_000)
    remediation: str | None = Field(default=None, max_length=10_000)
    references: str | None = Field(default=None, max_length=10_000)
    confidence: float = Field(default=0.3, ge=0, le=1)
    source: Literal["manual", "ai_hypothesis"] = "manual"


class FindingImportIn(BaseModel):
    format: Literal["json", "csv"] = "json"
    content: str = Field(min_length=1, max_length=5_000_000)


class FindingImportOut(BaseModel):
    created: list[int]
    errors: list[str]


class FindingUpdate(BaseModel):
    """Only the fields you send are changed."""

    title: str | None = Field(default=None, min_length=3, max_length=300)
    category: VulnCategory | None = None
    severity: Severity | None = None
    status: FindingStatus | None = None
    affected_url: str | None = Field(default=None, min_length=1, max_length=2000)
    description: str | None = Field(default=None, max_length=20_000)
    impact: str | None = Field(default=None, max_length=10_000)
    steps_to_reproduce: str | None = Field(default=None, max_length=20_000)
    remediation: str | None = Field(default=None, max_length=10_000)
    references: str | None = Field(default=None, max_length=10_000)
    fp_reasoning: str | None = Field(default=None, max_length=10_000)
    confidence: float | None = Field(default=None, ge=0, le=1)
    duplicate_of_id: int | None = None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    program_id: int
    scan_id: int | None
    title: str
    category: str
    severity: Severity
    status: FindingStatus
    confidence: float
    affected_url: str | None
    description: str | None
    impact: str | None
    steps_to_reproduce: str | None
    remediation: str | None
    references: str | None = Field(default=None, validation_alias=AliasChoices("reference_links", "references"))
    fp_reasoning: str | None
    cwe: str | None
    source: FindingSource
    check_id: str | None
    duplicate_of_id: int | None
    details: dict = {}
    evidence_count: int = 0
    scope_status: Literal["in_scope", "out_of_scope", "unknown"] = "unknown"
    scope_reason: str | None = None
    # v7: evidence classification and what the finding rests on
    classification: str | None = None
    fp_warnings: list[str] = []
    evidence_refs: list[str] = []
    analysis_run_id: int | None = None
    reviewed_at: UTCDatetime | None
    created_at: UTCDatetime
    updated_at: UTCDatetime


class FindingPage(BaseModel):
    total: int
    items: list[FindingOut]


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_id: int
    kind: EvidenceKind
    url: str
    method: str
    request_text: str | None
    response_text: str | None
    status_code: int | None
    response_headers: dict
    summary: str | None
    reproduction_steps: str | None
    scope_check: str | None
    sha256: str | None
    file_name: str | None
    content_type: str | None
    file_size: int | None
    redacted: bool
    captured_at: UTCDatetime


class FindingDetailOut(FindingOut):
    evidence: list[EvidenceOut]
    similar: list[int] = []


class EvidenceCreate(BaseModel):
    kind: EvidenceKind
    summary: str = Field(default="", max_length=2000)
    # http
    url: str | None = Field(default=None, max_length=2000)
    method: str = Field(default="GET", pattern=r"^[A-Za-z]{1,10}$")
    request_text: str | None = Field(default=None, max_length=200_000)
    response_text: str | None = Field(default=None, max_length=200_000)
    status_code: int | None = Field(default=None, ge=100, le=599)
    reproduction_steps: str | None = Field(default=None, max_length=20_000)
    # note
    text: str | None = Field(default=None, max_length=50_000)
    # file (base64, max size from settings)
    file_name: str | None = Field(default=None, max_length=255)
    content_type: str | None = Field(default=None, max_length=100)
    content_base64: str | None = Field(default=None, max_length=12_000_000)


class EvidenceVerifyOut(BaseModel):
    evidence_id: int
    intact: bool


class ReviewIn(BaseModel):
    use_ai: bool = True


class ReviewOut(BaseModel):
    verdict: str
    confidence: float
    reasons: list[str]
    duplicate_candidates: list[int]
    engine: str
    notes: list[str]
    finding: FindingOut


class RecheckOut(BaseModel):
    reproduced: bool
    at: str
    requests: int
    finding: FindingOut


# --------------------------------------------------------------- Safe checks
class CheckInfoOut(BaseModel):
    id: str
    name: str
    description: str
    max_requests_per_target: int


class SafeChecksIn(BaseModel):
    checks: list[str] = Field(min_length=1, max_length=20)
    max_requests: int = Field(default=300, ge=5, le=5000)
    max_targets: int = Field(default=50, ge=1, le=500)
    # The researcher must explicitly confirm the program authorizes this testing.
    confirm_authorized: bool = False


# ------------------------------------------------------------------- Reports
class ReportCreate(BaseModel):
    platform: Literal["hackerone", "bugcrowd", "generic"] | None = None


class ReportUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=300)
    content_markdown: str | None = Field(default=None, min_length=1, max_length=500_000)
    status: ReportStatus | None = None


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_id: int
    program_id: int | None = None
    title: str
    platform: str
    status: ReportStatus
    content_markdown: str
    warnings: list[str] = []
    created_at: UTCDatetime
    updated_at: UTCDatetime | None


DashboardOut.model_rebuild()
