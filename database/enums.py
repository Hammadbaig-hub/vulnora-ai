"""Fixed choices used by the models and API."""

from enum import StrEnum


class Platform(StrEnum):
    HACKERONE = "hackerone"
    BUGCROWD = "bugcrowd"
    CUSTOM = "custom"


class RuleType(StrEnum):
    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"


class TargetType(StrEnum):
    DOMAIN = "domain"        # exact host, e.g. api.example.com
    WILDCARD = "wildcard"    # *.example.com
    URL = "url"              # https://example.com/app
    PATH = "path"            # /admin (used for exclusions)
    IP = "ip"
    CIDR = "cidr"


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    STOPPED = "stopped"      # stopped by the scope engine or the user


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(StrEnum):
    POTENTIAL = "potential"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"
    REPORTED = "reported"    # the researcher submitted it manually on the platform


class FindingSource(StrEnum):
    MANUAL = "manual"
    SAFE_CHECK = "safe_check"
    AI_HYPOTHESIS = "ai_hypothesis"


class EvidenceKind(StrEnum):
    HTTP = "http"      # request/response pair
    NOTE = "note"      # free text observation
    FILE = "file"      # screenshot / log / PoC file


class ReportStatus(StrEnum):
    DRAFT = "draft"
    READY = "ready"            # reviewed by the researcher, ready to paste
    SUBMITTED = "submitted"    # the researcher submitted it manually


class AuditDecision(StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    INFO = "info"


class VulnCategory(StrEnum):
    SQLI = "sqli"
    XSS = "xss"
    IDOR = "idor"
    BROKEN_ACCESS_CONTROL = "broken_access_control"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    SSRF = "ssrf"
    CSRF = "csrf"
    OPEN_REDIRECT = "open_redirect"
    SECURITY_MISCONFIGURATION = "security_misconfiguration"
    INFORMATION_DISCLOSURE = "information_disclosure"
    API_SECURITY = "api_security"
    BUSINESS_LOGIC = "business_logic"
    FILE_UPLOAD = "file_upload"
    SESSION_MANAGEMENT = "session_management"
    CORS_MISCONFIGURATION = "cors_misconfiguration"
    SERVER_SIDE = "server_side"


class Priority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
