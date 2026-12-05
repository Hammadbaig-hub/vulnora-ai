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
    NEW = "new"                      # created manually or imported, not looked at yet
    NEEDS_REVIEW = "needs_review"    # accepted AI hypothesis: unverified draft
    POTENTIAL = "potential"          # a safe check saw indicative behaviour
    CONFIRMED = "confirmed"          # confirmed by HUMAN review (requires evidence)
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"
    SUBMITTED = "submitted"          # the researcher submitted it manually on the platform
    RESOLVED = "resolved"            # the program fixed / closed it


# Statuses that mean "a human verified this".
HUMAN_CONFIRMED = frozenset({FindingStatus.CONFIRMED, FindingStatus.SUBMITTED, FindingStatus.RESOLVED})


class FindingSource(StrEnum):
    MANUAL = "manual"
    SAFE_CHECK = "safe_check"
    AI_HYPOTHESIS = "ai_hypothesis"
    IMPORT = "import"
    ANALYSIS = "analysis"            # produced by the analysis orchestrator ("Start analysis")


class EvidenceKind(StrEnum):
    HTTP = "http"      # request/response pair
    NOTE = "note"      # free text observation
    FILE = "file"      # screenshot / log / PoC file


class ReportStatus(StrEnum):
    DRAFT = "draft"
    APPROVED = "approved"      # approved by the researcher: export allowed
    SUBMITTED = "submitted"    # the researcher submitted it manually


class AssetVerification(StrEnum):
    UNVERIFIED = "unverified"    # imported / discovered, never probed
    VERIFIED = "verified"        # answered an in-scope probe
    UNREACHABLE = "unreachable"  # probed, no HTTP answer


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
    # v7: complete coverage of the analysis modules
    BOLA = "bola"                                      # broken object-level authorization (API IDOR)
    BFLA = "bfla"                                      # broken function-level authorization
    PRIVILEGE_ESCALATION = "privilege_escalation"
    COMMAND_INJECTION = "command_injection"
    SSTI = "ssti"
    LDAP_INJECTION = "ldap_injection"
    XML_INJECTION = "xml_injection"                    # XXE / XML injection
    RCE = "rce"
    PATH_TRAVERSAL = "path_traversal"
    PASSWORD_RECOVERY = "password_recovery"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    EXCESSIVE_DATA_EXPOSURE = "excessive_data_exposure"
    API_AUTHENTICATION = "api_authentication"
    API_AUTHORIZATION = "api_authorization"
    API_CONFIGURATION = "api_configuration"


class Priority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FindingClassification(StrEnum):
    """How strong the evidence behind a finding is (independent of the workflow status).

    Only the local verification lab can produce VERIFIED_LOCAL_LAB; nothing (no rule, no AI)
    can turn a hypothesis about a real program asset into a confirmed vulnerability.
    """

    INFORMATIONAL = "informational"          # real observation, no security impact on its own
    HYPOTHESIS = "hypothesis"                # derived from URL/parameter patterns only: nothing observed
    POTENTIAL = "potential"                  # an indicator was observed in real evidence
    NEEDS_REVIEW = "needs_review"            # strong or conflicting evidence: a human must look at it
    VERIFIED_LOCAL_LAB = "verified_local_lab"  # reproduced by an automated verifier in the local lab
    FALSE_POSITIVE = "false_positive"


class ScopeStatus(StrEnum):
    """Scope Registry classification of every asset. Only IN_SCOPE may ever be analysed."""

    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"     # matched an explicit exclusion
    UNKNOWN = "unknown"               # not covered by any rule: rejected (default deny)
    INVALID = "invalid"               # could not be parsed safely: rejected


class AnalysisStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    STOPPED = "stopped"
    INTERRUPTED = "interrupted"       # the backend stopped while it ran; it can be resumed
