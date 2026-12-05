"""Pure scope-matching logic (no database, no network).

Decision order for every target:
  1. The target must parse cleanly (http/https only, no credentials, no tricks).
  2. If ANY out-of-scope rule matches  -> BLOCKED (exclusions always win).
  3. If there are no in-scope rules     -> BLOCKED (authorization unclear).
  4. If an in-scope rule matches        -> ALLOWED.
  5. Otherwise                          -> BLOCKED (default deny).

Matching semantics (deliberately strict):
  domain    api.example.com   exact host only (not sub.api.example.com)
  wildcard  *.example.com     any subdomain, NOT example.com itself
  url       example.com/app   that host + path prefix (on segment boundaries)
  path      /admin            exclusion on every host (out-of-scope only)
  ip        203.0.113.5       exact address
  cidr      203.0.113.0/24    any address in the range
In-scope rules only cover ports 80/443 unless a url rule names another port.
Out-of-scope rules match on any port and compare paths case-insensitively,
so an exclusion can never be dodged with a different port or letter case.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from database.enums import RuleType, TargetType

DEFAULT_WEB_PORTS = frozenset({80, 443})
ALLOWED_SCHEMES = frozenset({"http", "https"})

_LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
_HOST_RE = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")
_CONTROL_RE = re.compile(r"[\x00-\x20\x7f\\]")


class InvalidTarget(ValueError):
    """The target cannot be parsed safely, so it must be blocked."""


class InvalidRule(ValueError):
    """A scope rule is malformed or too ambiguous to enforce."""


# --------------------------------------------------------------------------- #
# Normalisation helpers
# --------------------------------------------------------------------------- #
def normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if not host:
        raise InvalidTarget("empty host")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InvalidTarget(f"invalid international hostname: {host}") from exc
    if len(host) > 253 or not _HOST_RE.match(host):
        raise InvalidTarget(f"invalid hostname: {host}")
    return host


def normalize_path(path: str) -> str:
    """Canonical path so tricks like /a/../admin, //admin, %2e%2e, ;jsessionid do not bypass rules."""
    for _ in range(3):  # undo double/triple encoding
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    path = path.replace("\\", "/")
    path = re.sub(r";[^/]*", "", path)          # strip ;matrix params
    path = posixpath.normpath("/" + path.lstrip("/"))
    path = re.sub(r"/{2,}", "/", path)
    return path if path.startswith("/") else "/" + path


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Target:
    raw: str
    scheme: str | None
    host: str
    port: int | None          # explicit port, if any
    path: str
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None

    @property
    def effective_port(self) -> int | None:
        if self.port is not None:
            return self.port
        return {"https": 443, "http": 80}.get(self.scheme or "")

    def display(self) -> str:
        scheme = f"{self.scheme}://" if self.scheme else ""
        host = f"[{self.host}]" if self.ip and self.ip.version == 6 else self.host
        port = f":{self.port}" if self.port is not None else ""
        return f"{scheme}{host}{port}{self.path}"


def parse_target(raw: str) -> Target:
    """Parse a URL or bare host. Raises InvalidTarget for anything suspicious."""
    if not isinstance(raw, str):
        raise InvalidTarget("target must be text")
    value = raw.strip()
    if not value:
        raise InvalidTarget("empty target")
    if _CONTROL_RE.search(value):
        raise InvalidTarget("target contains spaces, control characters or backslashes")

    if "://" in value:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise InvalidTarget(f"scheme '{scheme}' is not allowed (http/https only)")
    elif value.startswith("/"):
        raise InvalidTarget("a path needs a host")
    else:
        parts = urlsplit("//" + value)
        scheme = None

    if parts.username is not None or parts.password is not None:
        raise InvalidTarget("URLs containing credentials (user@host) are not allowed")
    hostname = parts.hostname
    if not hostname:
        raise InvalidTarget("no host found in target")
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidTarget("invalid port") from exc
    if port == 0:
        raise InvalidTarget("invalid port")

    ip = _parse_ip(hostname)
    host = str(ip) if ip else normalize_host(hostname)
    return Target(raw=value, scheme=scheme, host=host, port=port, path=normalize_path(parts.path or "/"), ip=ip)


def _path_matches(target_path: str, rule_path: str, *, case_insensitive: bool) -> bool:
    if case_insensitive:
        target_path, rule_path = target_path.lower(), rule_path.lower()
    if rule_path == "/":
        return True
    rule_path = rule_path.rstrip("/")
    return target_path == rule_path or target_path.startswith(rule_path + "/")


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Rule:
    rule_type: RuleType
    target_type: TargetType
    value: str                       # normalised value (what is stored)
    id: int | None = None

    @property
    def is_exclusion(self) -> bool:
        return self.rule_type == RuleType.OUT_OF_SCOPE

    def label(self) -> str:
        return f"{self.rule_type}:{self.target_type}:{self.value}"

    def matches(self, target: Target) -> bool:
        exclusion = self.is_exclusion
        tt = self.target_type

        if tt == TargetType.PATH:
            return _path_matches(target.path, self.value, case_insensitive=True)

        # Port policy: in-scope host rules only cover standard web ports.
        port_ok = exclusion or target.effective_port in (None, *DEFAULT_WEB_PORTS)

        if tt == TargetType.DOMAIN:
            return target.ip is None and target.host == self.value and port_ok
        if tt == TargetType.WILDCARD:
            base = self.value[2:]
            return target.ip is None and target.host.endswith("." + base) and port_ok
        if tt == TargetType.IP:
            return target.ip is not None and target.ip == ipaddress.ip_address(self.value) and port_ok
        if tt == TargetType.CIDR:
            return target.ip is not None and target.ip in ipaddress.ip_network(self.value) and port_ok
        if tt == TargetType.URL:
            rule = parse_target(self.value)
            if target.host != rule.host:
                return False
            if not exclusion:
                if rule.scheme and target.scheme and rule.scheme != target.scheme:
                    return False
                if rule.port is not None:
                    if target.effective_port != rule.port:
                        return False
                elif not port_ok:
                    return False
            return _path_matches(target.path, rule.path, case_insensitive=exclusion)
        return False


def make_rule(rule_type: str, target_type: str, value: str, rule_id: int | None = None) -> Rule:
    """Validate + normalise a rule. Raises InvalidRule."""
    try:
        rtype = RuleType(rule_type)
        ttype = TargetType(target_type)
    except ValueError as exc:
        raise InvalidRule(str(exc)) from exc
    value = (value or "").strip()
    if not value:
        raise InvalidRule("rule value is empty")

    try:
        if ttype == TargetType.DOMAIN:
            if _parse_ip(value):
                raise InvalidRule("use type 'ip' for IP addresses")
            normalized = normalize_host(value)
        elif ttype == TargetType.WILDCARD:
            if not value.startswith("*.") or "*" in value[2:]:
                raise InvalidRule("wildcards must look like *.example.com")
            base = normalize_host(value[2:])
            if "." not in base:
                raise InvalidRule("wildcard on a top-level domain is too broad")
            normalized = "*." + base
        elif ttype == TargetType.IP:
            ip = _parse_ip(value)
            if ip is None:
                raise InvalidRule(f"not an IP address: {value}")
            normalized = str(ip)
        elif ttype == TargetType.CIDR:
            net = ipaddress.ip_network(value, strict=False)
            if net.prefixlen < (16 if net.version == 4 else 48):
                raise InvalidRule("CIDR range is too broad (max /16 for IPv4, /48 for IPv6)")
            normalized = str(net)
        elif ttype == TargetType.URL:
            if "*" in value:
                raise InvalidRule("url rules cannot contain wildcards")
            target = parse_target(value)
            normalized = target.display()
        elif ttype == TargetType.PATH:
            if rtype != RuleType.OUT_OF_SCOPE:
                raise InvalidRule("path rules are exclusions only (out_of_scope)")
            if not value.startswith("/"):
                raise InvalidRule("path rules must start with /")
            normalized = normalize_path(value)
            if normalized == "/":
                raise InvalidRule("excluding '/' would block everything; deactivate the program instead")
        else:  # pragma: no cover
            raise InvalidRule(f"unsupported type {ttype}")
    except (InvalidTarget, ValueError) as exc:
        if isinstance(exc, InvalidRule):
            raise
        raise InvalidRule(str(exc)) from exc

    return Rule(rule_type=rtype, target_type=ttype, value=normalized, id=rule_id)


def classify(value: str) -> tuple[TargetType, str]:
    """Guess the rule type of a scope entry as written by a program (e.g. on HackerOne)."""
    v = value.strip()
    if not v:
        raise InvalidRule("empty entry")
    # "https://*.example.com" -> "*.example.com"
    if "://" in v and "*" in v:
        v = v.split("://", 1)[1].rstrip("/")
    if v.startswith("/"):
        return TargetType.PATH, v
    if "/" in v and "://" not in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return TargetType.CIDR, v
        except ValueError:
            pass
    if _parse_ip(v):
        return TargetType.IP, v
    if "*" in v:
        if v.startswith("*.") and "*" not in v[2:] and "/" not in v:
            return TargetType.WILDCARD, v
        raise InvalidRule(f"ambiguous wildcard '{value}': add explicit rules instead")
    if "://" in v or "/" in v or ":" in v:
        target = parse_target(v)
        # A plain https://host (no path/port) means the whole host.
        if target.path == "/" and target.port is None:
            return TargetType.DOMAIN, target.host if not target.ip else str(target.ip)
        return TargetType.URL, v
    return TargetType.DOMAIN, v


# --------------------------------------------------------------------------- #
# Decision
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    target: str
    matched_rule: str | None = None
    host: str | None = None
    # Scope Registry status (ScopeStatus value); empty for non-rule decisions (emergency stop, ...).
    status: str = ""

    @property
    def scope_status(self) -> str:
        if self.status:
            return self.status
        return "in_scope" if self.allowed else "unknown"


def evaluate(raw_target: str, rules: list[Rule]) -> Decision:
    """Decide whether `raw_target` may be tested under `rules`. Default deny."""
    try:
        target = parse_target(raw_target)
    except InvalidTarget as exc:
        return Decision(False, f"invalid target: {exc}", str(raw_target)[:2000], status="invalid")

    shown = target.display()
    for rule in rules:
        if rule.is_exclusion and rule.matches(target):
            return Decision(False, "matches an out-of-scope rule", shown, rule.label(), target.host, "out_of_scope")

    in_scope = [r for r in rules if not r.is_exclusion]
    if not in_scope:
        return Decision(False, "program has no in-scope rules; authorization unclear", shown, None, target.host,
                        "unknown")

    for rule in in_scope:
        if rule.matches(target):
            return Decision(True, "matches an in-scope rule", shown, rule.label(), target.host, "in_scope")

    return Decision(False, "not covered by any in-scope rule (default deny)", shown, None, target.host, "unknown")
