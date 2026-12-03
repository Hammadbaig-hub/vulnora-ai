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


class AuditDecision(StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    INFO = "info"
