"""Request/response shapes for the API (validated by Pydantic)."""

import re
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, HttpUrl, field_validator

from database.enums import AuditDecision, Platform, RuleType, TargetType


def _as_utc(value: datetime) -> datetime:
    # SQLite drops timezone info; every stored time is UTC, so mark it as such.
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


UTCDatetime = Annotated[datetime, AfterValidator(_as_utc)]

_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}")
# Hop-by-hop / framing headers and credentials are never set from program settings.
_BLOCKED_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "cookie", "authorization"}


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
    is_active: bool
    created_at: UTCDatetime

    @field_validator("allowed_methods", mode="before")
    @classmethod
    def _split_methods(cls, value):
        return [m for m in value.split(",") if m] if isinstance(value, str) else value


class ProgramUpdate(BaseModel):
    """Only the fields you send are changed."""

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
    format: Literal["auto", "text", "hackerone_csv", "hackerone_json", "json"] = "auto"
    content: str = Field(min_length=1, max_length=2_000_000)
    replace: bool = False  # True = delete existing rules first


class ScopeImportOut(BaseModel):
    format: str
    added: list[ScopeRuleOut]
    skipped_existing: int
    warnings: list[str]
    assets_reclassified: int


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


class ScopeStatusOut(BaseModel):
    emergency_stop: bool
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
