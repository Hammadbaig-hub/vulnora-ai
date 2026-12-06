"""Per-category knowledge: CWE, default severity, impact, remediation and false-positive warnings.

Used to give every finding a consistent, professional explanation. Severity here is the
*potential* severity if the issue is confirmed; the engine lowers it for weak evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from database.enums import VulnCategory as C


@dataclass(frozen=True)
class CategoryInfo:
    name: str
    group: str
    cwe: str
    severity: str
    impact: str
    remediation: str
    fp_warnings: tuple[str, ...] = field(default_factory=tuple)


ACCESS = "Access control"
INJECTION = "Injection"
AUTH = "Authentication and sessions"
SERVER = "Server and infrastructure"
WEB_API = "Web and API security"

KB: dict[str, CategoryInfo] = {
    C.IDOR: CategoryInfo(
        "Insecure Direct Object Reference (IDOR)", ACCESS, "CWE-639", "high",
        "A user may read or change objects that belong to other users (horizontal privilege escalation).",
        "Check on the server, for every request, that the authenticated user owns or may access the referenced "
        "object. Do not rely on unguessable identifiers alone.",
        ("An identifier in a URL is not a vulnerability. Proof needs two accounts YOU own: account B must "
         "receive account A's private object.",
         "Public objects (products, articles) are meant to be readable by everyone.")),
    C.BOLA: CategoryInfo(
        "Broken Object Level Authorization (BOLA)", ACCESS, "CWE-639", "high",
        "API clients can access objects of other users by changing an identifier.",
        "Enforce object-level authorization in every API handler (policy check against the caller's identity).",
        ("A 200 response is not proof: compare the returned object with the caller's own data.",)),
    C.BFLA: CategoryInfo(
        "Broken Function Level Authorization (BFLA)", ACCESS, "CWE-285", "high",
        "Low-privileged users may call administrative functions (vertical privilege escalation).",
        "Deny by default and check the caller's role for every administrative route on the server.",
        ("Admin pages that only show a login form or redirect to login are correctly protected.",)),
    C.BROKEN_ACCESS_CONTROL: CategoryInfo(
        "Broken Access Control", ACCESS, "CWE-284", "high",
        "Users may act outside their intended permissions.",
        "Centralise authorization checks, deny by default, and test them with automated per-role tests.",
        ("Access to public pages is intended behaviour.",)),
    C.AUTHORIZATION: CategoryInfo(
        "Authorization Bypass", ACCESS, "CWE-285", "high",
        "Authorization checks may be bypassed by alternative paths, methods or headers.",
        "Apply authorization after URL normalisation and independently of client-controlled headers.",
        ("A 403 response shows the check exists; a bypass must return the protected content.",)),
    C.PRIVILEGE_ESCALATION: CategoryInfo(
        "Privilege Escalation", ACCESS, "CWE-269", "high",
        "A user may gain roles or permissions that were not granted (e.g. via mass assignment of 'role').",
        "Never bind role / permission fields from client input; use explicit allow-lists of writable fields.",
        ("A 'role' field in a response is not a vulnerability; the server must ACCEPT a changed value.",)),
    C.SQLI: CategoryInfo(
        "SQL Injection", INJECTION, "CWE-89", "critical",
        "An attacker may read or modify database contents.",
        "Use parameterised queries / prepared statements everywhere; never concatenate input into SQL.",
        ("Generic 500 errors are not SQL injection. A database error message triggered by a quote is an indicator, "
         "not proof. Never extract data to prove it.",)),
    C.XSS: CategoryInfo(
        "Cross-Site Scripting (XSS)", INJECTION, "CWE-79", "medium",
        "Script injected into pages can act as the victim in the application.",
        "Context-aware output encoding (HTML, attribute, JavaScript, URL), plus a strict Content-Security-Policy.",
        ("Reflection alone is not XSS: the value must reach an executable context unencoded.",
         "Reflection in a JSON or text/plain response is usually not exploitable.")),
    C.COMMAND_INJECTION: CategoryInfo(
        "OS Command Injection", INJECTION, "CWE-78", "critical",
        "An attacker may run operating-system commands on the server.",
        "Never pass input to a shell. Use APIs with argument arrays and strict allow-list validation.",
        ("Only command output (or an out-of-band callback to YOUR server) proves it. Never run destructive commands.",)),
    C.SSTI: CategoryInfo(
        "Server-Side Template Injection (SSTI)", INJECTION, "CWE-1336", "critical",
        "Template expressions supplied by users may be evaluated on the server, often leading to code execution.",
        "Never build templates from user input; pass input only as template variables; use sandboxed engines.",
        ("'49' in a page is only meaningful if the request contained an expression like {{7*7}} and the "
         "page did not already contain 49.",)),
    C.LDAP_INJECTION: CategoryInfo(
        "LDAP Injection", INJECTION, "CWE-90", "high",
        "Directory queries may be altered, bypassing authentication or disclosing directory data.",
        "Escape LDAP filter special characters (RFC 4515) and use parameterised directory APIs.",
        ("An LDAP error message is an indicator, not proof of a bypass.",)),
    C.XML_INJECTION: CategoryInfo(
        "XML Injection / XXE", INJECTION, "CWE-611", "high",
        "XML parsers that resolve external entities can disclose files or make server-side requests.",
        "Disable DTDs and external entity resolution in every XML parser.",
        ("An XML parser error shows XML is parsed, not that entities are resolved.",)),
    C.AUTHENTICATION: CategoryInfo(
        "Authentication Weakness", AUTH, "CWE-287", "medium",
        "Weak authentication can allow account takeover or credential exposure.",
        "Serve login over HTTPS only, rate-limit attempts, use generic error messages and support MFA.",
        ("Rate limiting must be checked with a handful of attempts only; never brute force.",)),
    C.SESSION_MANAGEMENT: CategoryInfo(
        "Session Management Weakness", AUTH, "CWE-614", "low",
        "Session identifiers may be exposed or reused, enabling session hijacking.",
        "Set Secure, HttpOnly and SameSite on session cookies; never put session IDs in URLs; rotate on login.",
        ("Cookies that are not session identifiers (analytics, preferences) do not need HttpOnly.",)),
    C.PASSWORD_RECOVERY: CategoryInfo(
        "Insecure Password Recovery Design", AUTH, "CWE-640", "medium",
        "Password reset flows can allow account takeover (token leakage, host-header poisoning, enumeration).",
        "Use single-use, short-lived random tokens sent only by email; build reset links from a fixed base URL; "
        "respond identically for known and unknown accounts.",
        ("A reset form by itself is not a weakness.",)),
    C.SSRF: CategoryInfo(
        "Server-Side Request Forgery (SSRF)", SERVER, "CWE-918", "high",
        "The server may be made to request internal services or cloud metadata.",
        "Allow-list destinations, resolve and validate the final IP (block internal ranges), disable redirects.",
        ("Only a request reaching a server YOU control (or internal content in the response) proves SSRF. "
         "Never target internal addresses or metadata endpoints of a real program.",)),
    C.RCE: CategoryInfo(
        "Remote Code Execution (RCE)", SERVER, "CWE-94", "critical",
        "An attacker may execute arbitrary code on the server.",
        "Remove dynamic evaluation of input, patch vulnerable components, run services with least privilege.",
        ("RCE indicators from patterns are hypotheses; proof requires harmless, non-persistent output.",)),
    C.PATH_TRAVERSAL: CategoryInfo(
        "Path Traversal", SERVER, "CWE-22", "high",
        "Files outside the intended directory may be read (configuration, credentials, source code).",
        "Map user input to an allow-list of files or IDs; canonicalise paths and verify the base directory.",
        ("'File not found' errors only show that the parameter is used as a file name.",)),
    C.FILE_UPLOAD: CategoryInfo(
        "Insecure File Upload", SERVER, "CWE-434", "high",
        "Uploaded files may be executed or rendered (stored XSS, code execution).",
        "Allow-list types by content, rename files, store outside the web root, serve with "
        "Content-Disposition: attachment and a safe Content-Type.",
        ("An upload form alone is not a vulnerability; show that a dangerous file is stored AND served.",)),
    C.SECURITY_MISCONFIGURATION: CategoryInfo(
        "Security Misconfiguration", SERVER, "CWE-16", "low",
        "Insecure defaults increase exposure (debug pages, directory listings, missing hardening headers).",
        "Harden the configuration: disable debug and listings, add CSP/HSTS/X-Content-Type-Options.",
        ("Missing headers are informational for most programs unless a concrete impact is shown.",)),
    C.INFORMATION_DISCLOSURE: CategoryInfo(
        "Information Disclosure", SERVER, "CWE-200", "low",
        "Internal details (versions, stack traces, paths, source metadata) help attackers.",
        "Remove version banners, disable verbose errors, block access to metadata files.",
        ("Version numbers alone are usually out of scope; show a concrete, exploitable issue.",)),
    C.SENSITIVE_DATA_EXPOSURE: CategoryInfo(
        "Sensitive Information Exposure", SERVER, "CWE-200", "high",
        "Secrets or personal data are exposed to unauthorised parties.",
        "Remove the secret from the response, rotate it immediately, and restrict access to the resource.",
        ("Confirm the secret is real and current (do not use it). Test or example keys are not findings.",)),
    C.CORS_MISCONFIGURATION: CategoryInfo(
        "CORS Misconfiguration", WEB_API, "CWE-942", "medium",
        "Other websites may read authenticated responses on behalf of a logged-in victim.",
        "Allow-list trusted origins exactly; never reflect arbitrary origins together with credentials.",
        ("'Access-Control-Allow-Origin: *' without credentials is usually intended for public data.",)),
    C.CSRF: CategoryInfo(
        "Cross-Site Request Forgery (CSRF)", WEB_API, "CWE-352", "medium",
        "Other websites may trigger state-changing actions as a logged-in victim.",
        "Use anti-CSRF tokens for state-changing requests and SameSite=Lax/Strict session cookies.",
        ("Forms that do not change state (search, login without session) are not CSRF-relevant.",
         "SameSite=Lax/Strict cookies or token-based (Authorization header) APIs mitigate CSRF.")),
    C.OPEN_REDIRECT: CategoryInfo(
        "Open Redirect", WEB_API, "CWE-601", "low",
        "Users can be redirected to attacker sites from a trusted domain (phishing, OAuth token theft).",
        "Allow-list redirect destinations or accept only relative paths that start with a single '/'.",
        ("Redirects to the same site or an allow-listed domain are not vulnerabilities.",)),
    C.API_AUTHENTICATION: CategoryInfo(
        "API Authentication Weakness", WEB_API, "CWE-306", "high",
        "API endpoints may return non-public data without authentication.",
        "Require authentication on every non-public API route (deny by default at the gateway).",
        ("Public API endpoints (health, public catalogue) are intended to be open.",)),
    C.API_AUTHORIZATION: CategoryInfo(
        "API Authorization Weakness", WEB_API, "CWE-285", "high",
        "API endpoints may not check the caller's permissions.",
        "Enforce object- and function-level authorization in every API handler.",
        ("Compare responses for two of YOUR OWN accounts with different permissions.",)),
    C.API_CONFIGURATION: CategoryInfo(
        "Insecure API Configuration", WEB_API, "CWE-16", "low",
        "API configuration exposes more than needed (introspection, verbose errors, public internal docs).",
        "Disable introspection and debug output in production; publish only public API documentation.",
        ("Public API documentation is often intended. Report it only if it exposes internal routes.",)),
    C.EXCESSIVE_DATA_EXPOSURE: CategoryInfo(
        "Excessive Data Exposure", WEB_API, "CWE-213", "medium",
        "API responses contain sensitive fields the client does not need (password hashes, tokens, PII).",
        "Return explicit response DTOs with only the fields the client needs.",
        ("Fields in YOUR OWN account's response may be intended; the issue is sensitive data the client never "
         "needs or data of other users.",)),
    C.BUSINESS_LOGIC: CategoryInfo(
        "Business Logic Weakness", WEB_API, "CWE-840", "medium",
        "Workflows may be abused (price manipulation, skipping steps, coupon reuse).",
        "Validate every business rule on the server (prices, quantities, state transitions).",
        ("Logic issues need a concrete, reproducible abuse scenario with your own test accounts.",)),
    C.API_SECURITY: CategoryInfo(
        "API Security", WEB_API, "CWE-285", "medium",
        "API endpoints are a common place for authorization flaws.",
        "Enforce authentication and authorization on every API route.",
        ("API endpoints are not vulnerable by existing.",)),
    C.SERVER_SIDE: CategoryInfo(
        "Server-Side Issue", SERVER, "CWE-20", "medium", "Server-side input handling may be unsafe.",
        "Validate all input on the server.", ()),
}


def info(category: str) -> CategoryInfo:
    return KB.get(str(category)) or CategoryInfo(str(category).replace("_", " ").title(), WEB_API, "CWE-20", "low",
                                                 "", "", ())


def groups() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for key, value in KB.items():
        out.setdefault(value.group, []).append(str(key))
    return out
