"""Rule-based attack-surface analyst (always available, no model needed).

Turns recon data into *hypotheses*: places worth a careful, safe manual or
automated check. Nothing here is a finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

from ai_engine.schemas import Hypothesis
from database.enums import Priority, VulnCategory as C


@dataclass
class AssetInfo:
    host: str
    url: str | None
    title: str | None
    technologies: list[str] = field(default_factory=list)
    http_status: int | None = None


@dataclass
class EndpointInfo:
    url: str
    category: str
    status_code: int | None = None


_REDIRECT_PARAMS = {"redirect", "redirect_uri", "redirect_url", "redirecturl", "return", "returnto", "return_to",
                    "returnurl", "return_url", "next", "continue", "dest", "destination", "goto", "go", "target",
                    "callback", "forward", "out", "rurl", "redir", "u"}
_SSRF_PARAMS = {"url", "uri", "link", "src", "source", "feed", "host", "domain", "webhook", "callback_url",
                "image", "image_url", "img", "imageurl", "fetch", "proxy", "remote", "load", "file_url", "pdf", "path"}
_ID_PARAMS = re.compile(r"^(id|uid|user(_?id)?|account(_?id)?|order(_?id)?|invoice(_?id)?|doc(ument)?(_?id)?|"
                        r"profile(_?id)?|customer(_?id)?|item(_?id)?|file(_?id)?|.*_id)$", re.I)
_SEARCH_PARAMS = {"q", "s", "query", "search", "keyword", "keywords", "term", "name", "message", "comment", "text",
                  "title", "lang", "error", "msg"}
_SQLI_PARAMS = {"sort", "order", "orderby", "order_by", "filter", "category", "cat", "column", "where", "limit",
                "offset", "page", "year", "type"}
_UPLOAD_PATH = re.compile(r"(upload|import|attachment|avatar|media/new|file/new|documents?/add)", re.I)
_NUMERIC_SEGMENT = re.compile(r"/(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(/|$)", re.I)
_ADMIN_PATH = re.compile(r"/(admin|manage|internal|debug|actuator|console|dashboard|staff)(/|$)", re.I)
_VERSION_IN_TECH = re.compile(r"\d+\.\d+")


def _h(category: C, title: str, url: str, rationale: str, checks: list[str],
       priority: Priority = Priority.LOW, confidence: float = 0.2) -> Hypothesis:
    return Hypothesis(category=category, title=title[:200], target_url=url, rationale=rationale,
                      safe_checks=checks, priority=priority, confidence=confidence)


def _params(url: str) -> list[str]:
    return [k.lower() for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]


def analyze(assets: list[AssetInfo], endpoints: list[EndpointInfo], limit: int = 40) -> list[Hypothesis]:
    found: list[Hypothesis] = []
    seen: set[tuple[str, str]] = set()

    def add(h: Hypothesis) -> None:
        key = (h.category, h.target_url)
        if key not in seen:
            seen.add(key)
            found.append(h)

    for e in endpoints:
        url, path = e.url, urlsplit(e.url).path
        params = _params(url)

        for p in params:
            if p in _REDIRECT_PARAMS:
                add(_h(C.OPEN_REDIRECT, f"Redirect parameter '{p}'", url,
                       f"The parameter '{p}' looks like it controls where the user is sent next.",
                       [f"Set '{p}' to an external domain you control and see whether the response redirects there "
                        "(Location header) without following it further.",
                        "Try relative variants such as //example.com and /\\example.com."],
                       Priority.MEDIUM, 0.3))
            if p in _SSRF_PARAMS:
                add(_h(C.SSRF, f"URL-like parameter '{p}'", url,
                       f"The parameter '{p}' may make the server fetch a URL.",
                       ["Point it at a request-catcher URL you own (e.g. an interactsh/Burp Collaborator domain) "
                        "and check for an inbound request.",
                        "Never point it at internal addresses or cloud metadata endpoints."],
                       Priority.MEDIUM, 0.25))
            if _ID_PARAMS.match(p):
                add(_h(C.IDOR, f"Object identifier '{p}'", url,
                       f"'{p}' references an object; access checks may be missing.",
                       ["With two test accounts you own, request account A's object while logged in as B.",
                        "Compare responses; never access real users' data."],
                       Priority.MEDIUM, 0.25))
            if p in _SEARCH_PARAMS:
                add(_h(C.XSS, f"Reflected input candidate '{p}'", url,
                       f"Free-text parameter '{p}' may be reflected in the page.",
                       ["Send a harmless unique marker (e.g. bh7x3q<>\"') and check where and how it is reflected "
                        "and whether it is encoded."],
                       Priority.LOW, 0.2))
            if p in _SQLI_PARAMS or _ID_PARAMS.match(p):
                add(_h(C.SQLI, f"Database-backed parameter '{p}'", url,
                       f"'{p}' is commonly passed to database queries.",
                       ["Compare responses for a valid value vs. the same value with a single quote appended; "
                        "look only for error/behaviour differences.",
                        "No data extraction, no time-based payloads that load the server."],
                       Priority.LOW, 0.15))

        if _NUMERIC_SEGMENT.search(path):
            add(_h(C.IDOR, "Numeric/UUID object in path", url,
                   "The path contains an object identifier; authorization per object should be verified.",
                   ["Using two accounts you own, swap the identifier and compare responses."],
                   Priority.MEDIUM, 0.25))
        if e.category == "login":
            add(_h(C.AUTHENTICATION, "Login page", url, "Authentication entry point.",
                   ["Check for username enumeration via different error messages (use one test account).",
                    "Check rate limiting with a handful of attempts only, never brute force.",
                    "Check that the session cookie has Secure/HttpOnly/SameSite."],
                   Priority.MEDIUM, 0.2))
            add(_h(C.CSRF, "Login/state-changing form", url, "Forms that change state need CSRF protection.",
                   ["Inspect whether the form includes an anti-CSRF token and whether cookies use SameSite."],
                   Priority.LOW, 0.15))
        if e.category == "register":
            add(_h(C.BUSINESS_LOGIC, "Registration flow", url, "Sign-up flows often have logic flaws.",
                   ["Register test accounts only; check email-verification bypass and duplicate-account handling.",
                    "Check whether role/is_admin fields in the request are accepted (mass assignment)."],
                   Priority.MEDIUM, 0.2))
        if e.category == "api_doc":
            add(_h(C.INFORMATION_DISCLOSURE, "Public API documentation", url,
                   "API documentation is publicly accessible; it may list internal or undocumented endpoints.",
                   ["Review the listed endpoints and mark which are in scope.",
                    "Note endpoints that look administrative or internal."],
                   Priority.MEDIUM, 0.4))
            add(_h(C.API_SECURITY, "API described by public docs", url,
                   "Documented API endpoints are prime candidates for authorization checks.",
                   ["For each in-scope endpoint, check behaviour without authentication and with a low-privilege "
                    "test account (read-only methods first)."],
                   Priority.HIGH, 0.3))
        if e.category == "api" and "graphql" in path.lower():
            add(_h(C.API_SECURITY, "GraphQL endpoint", url, "GraphQL may expose introspection and broad queries.",
                   ["Check whether introspection is enabled with a single introspection query (read-only).",
                    "Do not send deeply nested/batched queries (DoS risk)."],
                   Priority.MEDIUM, 0.3))
        elif e.category == "api":
            add(_h(C.BROKEN_ACCESS_CONTROL, "API endpoint", url, "API routes often miss per-user authorization.",
                   ["Call it without credentials and with a low-privilege test account; compare."],
                   Priority.MEDIUM, 0.2))
        if _UPLOAD_PATH.search(path):
            add(_h(C.FILE_UPLOAD, "Possible file upload", url, "Upload features can allow dangerous file types.",
                   ["Upload a harmless text file renamed with different extensions and check how it is stored "
                    "and served (Content-Type, download vs. render). No executable payloads."],
                   Priority.MEDIUM, 0.2))
        if _ADMIN_PATH.search(path):
            add(_h(C.BROKEN_ACCESS_CONTROL, "Administrative-looking path", url,
                   "Path suggests an admin or internal function.",
                   ["Check whether it is reachable without authentication or with a normal test account."],
                   Priority.HIGH if e.status_code == 200 else Priority.MEDIUM, 0.25))

    for a in assets:
        if not a.url:
            continue
        versioned = [t for t in a.technologies if _VERSION_IN_TECH.search(t)]
        if versioned:
            add(_h(C.INFORMATION_DISCLOSURE, f"Version disclosure on {a.host}", a.url,
                   f"Response headers reveal software versions: {', '.join(versioned[:4])}.",
                   ["Confirm the header in the response.",
                    "Look up public advisories for that exact version (do not run exploits)."],
                   Priority.LOW, 0.6))
        add(_h(C.CORS_MISCONFIGURATION, f"CORS policy of {a.host}", a.url,
               "CORS should only trust specific origins.",
               ["Send one request with 'Origin: https://example.com' and inspect Access-Control-Allow-Origin "
                "and Access-Control-Allow-Credentials."],
               Priority.LOW, 0.15))
        add(_h(C.SECURITY_MISCONFIGURATION, f"Security headers of {a.host}", a.url,
               "Missing security headers are common low-severity misconfigurations.",
               ["Check for Content-Security-Policy, Strict-Transport-Security, X-Frame-Options/frame-ancestors."],
               Priority.LOW, 0.3))

    order = {Priority.HIGH: 0, Priority.MEDIUM: 1, Priority.LOW: 2}
    found.sort(key=lambda h: (order[h.priority], -h.confidence))
    return found[:limit]
