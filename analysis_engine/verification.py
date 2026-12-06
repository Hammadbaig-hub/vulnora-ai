"""Automated verifiers for the LOCAL verification lab only.

Each verifier is a classifier: given an endpoint it decides `vulnerable=True` (reproduced),
`vulnerable=False` (the protection works) or `None` (inconclusive / not applicable), and keeps
the request/response pairs as evidence.

Hard limits (enforced by the orchestrator AND by `assert_lab_target` here):
  * runs only when every in-scope rule of the program is a loopback address or *.localhost name,
  * every request still goes through GuardedHttp (scope engine, method policy, rate limit,
    request budget, emergency stop, audit log),
  * probes are harmless markers; nothing destructive, no data extraction, no real accounts.
"""

from __future__ import annotations

import ipaddress
import json
import secrets
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from analysis_engine.classify import EndpointProfile
from analysis_engine.modules.injection import SQL_ERRORS
from database.enums import VulnCategory as C
from vulnerability_analyzer.http import Exchange, GuardedHttp

REDIRECT_CANARY = "https://vx-redirect-canary.invalid/landing"
CORS_CANARY = "https://vx-cors-canary.invalid"
SSRF_CANARY = "http://internal.lab.localhost/latest/meta-data/"
TRAVERSAL_PROBE = "../secret/lab-secret.txt"


class NotALabTarget(RuntimeError):
    pass


def assert_lab_target(url: str) -> None:
    host = (urlsplit(url).hostname or "").lower()
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        if host == "localhost" or host.endswith(".localhost"):
            return
    raise NotALabTarget(f"active verification refused for non-lab target {host!r}")


@dataclass
class LabAccount:
    name: str
    headers: dict[str, str]
    privileged: bool = False


@dataclass
class VerifyResult:
    verifier: str
    category: str
    url: str
    key: str
    vulnerable: bool | None
    title: str
    explanation: str
    exchanges: list[Exchange] = field(default_factory=list)
    variant: str = ""


def with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, value if k == name else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    if name not in {k for k, _ in pairs}:
        pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), ""))


def _json(ex: Exchange | None):
    try:
        return json.loads(ex.body) if ex and ex.body else None
    except ValueError:
        return None


class Verifier:
    id = "base"
    category = ""
    key_role = ""                 # parameter role this verifier tests ("" = endpoint-level)
    needs_post = False

    def candidates(self, p: EndpointProfile) -> list[str]:
        """Parameter names (or [""] for endpoint-level) this verifier applies to."""
        if self.key_role:
            return p.params_with(self.key_role)
        return [""] if self.applies(p) else []

    def applies(self, p: EndpointProfile) -> bool:
        return False

    def key(self, param: str) -> str:
        return f"param:{param}"

    def run(self, http: GuardedHttp, url: str, param: str, accounts: list[LabAccount]) -> VerifyResult | None:
        raise NotImplementedError

    def result(self, url, param, vulnerable, title, explanation, exchanges, variant="") -> VerifyResult:
        return VerifyResult(self.id, str(self.category), url, self.key(param), vulnerable, title, explanation,
                            [e for e in exchanges if e is not None], variant)


def _user(accounts: list[LabAccount], privileged: bool | None = None) -> list[LabAccount]:
    return [a for a in accounts if privileged is None or a.privileged == privileged]


# --------------------------------------------------------------------- access control
class ObjectAuthorizationVerifier(Verifier):
    id = "object_authorization"
    category = C.IDOR

    def applies(self, p):
        return bool(p.path_object_ids) and p.function not in {"static", "metadata", "admin"}

    def key(self, param):
        return "object-ref"

    def run(self, http, url, param, accounts):
        users = _user(accounts, privileged=False)
        if len(users) < 2:
            return None
        responses = {a.name: http.get(url, a.headers) for a in users}
        owner = next((a for a in users if responses[a.name] and responses[a.name].status == 200
                      and a.name in responses[a.name].body), None)
        if owner is None:
            return None
        others = [a for a in users if a.name != owner.name]
        leaked = [a for a in others if responses[a.name] and responses[a.name].status == 200
                  and owner.name in responses[a.name].body]
        exchanges = [responses[owner.name], *(responses[a.name] for a in others)]
        if leaked:
            return self.result(url, param, True, "Object of one user readable by another user (IDOR/BOLA)",
                               f"Test account '{leaked[0].name}' received the object owned by '{owner.name}'.",
                               exchanges, "horizontal")
        if all(responses[a.name] and responses[a.name].status in (401, 403, 404) for a in others):
            return self.result(url, param, False, "Object access is restricted to its owner",
                               "Other accounts are refused.", exchanges, "horizontal")
        return None


class FunctionAuthorizationVerifier(Verifier):
    id = "function_authorization"
    category = C.BFLA

    def applies(self, p):
        return p.function == "admin"

    def key(self, param):
        return "admin-function"

    def run(self, http, url, param, accounts):
        admins, users = _user(accounts, True), _user(accounts, False)
        if not admins or not users:
            return None
        admin_ex, user_ex = http.get(url, admins[0].headers), http.get(url, users[0].headers)
        if not admin_ex or admin_ex.status != 200 or not user_ex:
            return None
        if user_ex.status == 200 and user_ex.body == admin_ex.body:
            return self.result(url, param, True, "Administrative function available to a normal user (BFLA)",
                               f"'{users[0].name}' (role user) received the same response as an administrator.",
                               [admin_ex, user_ex], "vertical")
        if user_ex.status in (401, 403, 404):
            return self.result(url, param, False, "Administrative function is restricted",
                               "A normal user is refused.", [admin_ex, user_ex], "vertical")
        return None


class MissingAuthenticationVerifier(Verifier):
    id = "missing_authentication"
    category = C.API_AUTHENTICATION

    def applies(self, p):
        return p.is_api and not p.path_object_ids and p.function in {"api", "account"}

    def key(self, param):
        return "unauthenticated"

    def run(self, http, url, param, accounts):
        users = _user(accounts, False)
        if not users:
            return None
        anon, auth = http.get(url), http.get(url, users[0].headers)
        if not anon or not auth or auth.status != 200:
            return None
        data = _json(anon)
        if anon.status == 200 and isinstance(data, dict) and any(a.name in anon.body for a in accounts):
            return self.result(url, param, True, "Account data returned without authentication",
                               "A request without any session returned a user's account data.", [anon, auth])
        if anon.status in (401, 403):
            return self.result(url, param, False, "Authentication is required", "Anonymous requests are refused.",
                               [anon, auth])
        return None


class ExcessiveDataVerifier(Verifier):
    id = "excessive_data"
    category = C.EXCESSIVE_DATA_EXPOSURE
    SENSITIVE = {"password", "password_hash", "ssn", "secret", "api_key", "access_token", "otp_secret"}

    def applies(self, p):
        return p.is_api

    def key(self, param):
        return "sensitive-fields"

    def run(self, http, url, param, accounts):
        users = _user(accounts, False)
        ex = http.get(url, users[0].headers if users else None)
        data = _json(ex)
        if not ex or ex.status != 200 or not isinstance(data, dict):
            return None
        exposed = sorted(set(map(str.lower, data)) & self.SENSITIVE)
        if exposed:
            return self.result(url, param, True, f"API returns sensitive fields ({', '.join(exposed)})",
                               "The response contains fields the client never needs.", [ex])
        return self.result(url, param, False, "API response contains no sensitive fields", "Minimal DTO.", [ex])


# ------------------------------------------------------------------------- injection
class ReflectedXssVerifier(Verifier):
    id = "reflected_xss"
    category = C.XSS
    key_role = "free_text"

    def run(self, http, url, param, accounts):
        marker = f"vx{secrets.token_hex(3)}"
        probe = f"{marker}<i>\"'{marker}"
        ex = http.get(with_param(url, param, probe))
        if not ex or ex.status != 200 or "html" not in ex.content_type:
            return None
        if probe in ex.body:
            return self.result(url, param, True, f"Unencoded reflection of '{param}' in HTML (XSS)",
                               "An inert HTML marker was reflected unencoded into the page.", [ex])
        if marker in ex.body:
            return self.result(url, param, False, f"'{param}' is encoded on output", "Special characters are "
                               "HTML-encoded.", [ex])
        return None


class SqlInjectionVerifier(Verifier):
    id = "sql_injection"
    category = C.SQLI
    key_role = "sql_like"

    def run(self, http, url, param, accounts):
        value = dict(parse_qsl(urlsplit(url).query)).get(param, "1")
        base = http.get(url)
        quote = http.get(with_param(url, param, value + "'"))
        true_ = http.get(with_param(url, param, value + "' AND '1'='1"))
        false_ = http.get(with_param(url, param, value + "' AND '1'='2"))
        exchanges = [base, quote, true_, false_]
        if not base or not quote or not true_ or not false_:
            return None
        if quote.body and SQL_ERRORS.search(quote.body):
            return self.result(url, param, True, f"SQL injection in '{param}' (error-based)",
                               "A single quote produced a database syntax error.", exchanges)
        if base.status == true_.status == 200 and true_.body.replace(value + "' AND '1'='1", value) == base.body \
                and false_.body != true_.body:
            return self.result(url, param, True, f"SQL injection in '{param}' (boolean-based)",
                               "A true condition reproduced the original result and a false one changed it.",
                               exchanges)
        return self.result(url, param, False, f"'{param}' is handled safely", "Quotes are treated as data.",
                           exchanges)


class CommandInjectionVerifier(Verifier):
    id = "command_injection"
    category = C.COMMAND_INJECTION
    key_role = "command"

    def run(self, http, url, param, accounts):
        marker = f"vx{secrets.token_hex(4)}"
        ex = http.get(with_param(url, param, f"127.0.0.1;echo {marker}"))
        if not ex:
            return None
        lines = [line.strip() for line in ex.body.splitlines()]
        if marker in lines:
            return self.result(url, param, True, f"Command injection in '{param}'",
                               "A chained harmless `echo` produced its output on its own line.", [ex])
        return self.result(url, param, False, f"'{param}' does not reach a shell", "The marker was not executed.",
                           [ex])


class TemplateInjectionVerifier(Verifier):
    id = "template_injection"
    category = C.SSTI
    key_role = "template"

    def candidates(self, p):
        return [n for n in p.params if n.lower() in {"name", "template", "tpl", "greeting", "preview", "message"}
                and p.function not in {"static", "metadata", "search"}]

    def run(self, http, url, param, accounts):
        a, b = 7 + secrets.randbelow(80), 11 + secrets.randbelow(80)
        ex = http.get(with_param(url, param, f"vx{{{{{a}*{b}}}}}"))
        if not ex or ex.status != 200:
            return None
        if f"vx{a * b}" in ex.body:
            return self.result(url, param, True, f"Template expression evaluated in '{param}' (SSTI)",
                               f"The expression {a}*{b} was evaluated to {a * b} by the server.", [ex])
        return self.result(url, param, False, f"'{param}' is not evaluated as a template", "Rendered literally.",
                           [ex])


class CodeEvaluationVerifier(Verifier):
    id = "code_evaluation"
    category = C.RCE
    key_role = "code"

    def run(self, http, url, param, accounts):
        a, b = 1000 + secrets.randbelow(9000), 1000 + secrets.randbelow(9000)
        ex = http.get(with_param(url, param, f"{a}*{b}"))
        if not ex or ex.status != 200:
            return None
        if str(a * b) in ex.body:
            return self.result(url, param, True, f"Server evaluates input of '{param}' as code (RCE indicator)",
                               f"{a}*{b} was computed server-side ({a * b}).", [ex])
        return self.result(url, param, False, f"'{param}' is not evaluated", "No evaluation result.", [ex])


# ---------------------------------------------------------------------------- server
class SsrfVerifier(Verifier):
    id = "ssrf"
    category = C.SSRF
    key_role = "url_fetch"

    def run(self, http, url, param, accounts):
        ex = http.get(with_param(url, param, SSRF_CANARY))
        if not ex:
            return None
        if ex.status == 200 and "LAB-INTERNAL-METADATA" in ex.body:
            return self.result(url, param, True, f"SSRF via '{param}' (internal lab service reached)",
                               "The server fetched an internal-only lab address and returned its content.", [ex])
        return self.result(url, param, False, f"'{param}' refuses internal destinations",
                           f"Response {ex.status} without internal content.", [ex])


class PathTraversalVerifier(Verifier):
    id = "path_traversal"
    category = C.PATH_TRAVERSAL
    key_role = "file_path"

    def run(self, http, url, param, accounts):
        ex = http.get(with_param(url, param, TRAVERSAL_PROBE))
        if not ex:
            return None
        if ex.status == 200 and "LAB-SECRET-FILE" in ex.body:
            return self.result(url, param, True, f"Path traversal in '{param}'",
                               "A relative path left the public directory and returned a protected lab file.", [ex])
        return self.result(url, param, False, f"'{param}' stays inside its directory", "Traversal refused.", [ex])


class FileUploadVerifier(Verifier):
    id = "file_upload"
    category = C.FILE_UPLOAD
    needs_post = True

    def applies(self, p):
        return p.function == "upload"

    def key(self, param):
        return "upload"

    def run(self, http, url, param, accounts):
        users = _user(accounts, False)
        if not users:
            return None
        marker = f"vx{secrets.token_hex(4)}"
        content = f"<html><body><b>{marker}</b></body></html>".encode()
        up = http.request("POST", url, users[0].headers, files={"file": ("vx-probe.html", content, "text/html")})
        data = _json(up)
        if not up or up.status in (400, 403, 415, 422):
            return self.result(url, param, False, "Active file types are rejected", "The upload was refused.",
                               [up]) if up else None
        if not isinstance(data, dict) or not data.get("url"):
            return None
        parts = urlsplit(url)
        served_url = urlunsplit((parts.scheme, parts.netloc, str(data["url"]), "", ""))
        served = http.get(served_url, users[0].headers)
        if served and served.status == 200 and "html" in served.content_type and f"<b>{marker}</b>" in served.body \
                and "attachment" not in served.headers.get("content-disposition", "").lower():
            return self.result(url, param, True, "Uploaded HTML is served inline (stored XSS / active content)",
                               "An uploaded .html file is stored with its name and rendered by the browser.",
                               [up, served])
        return self.result(url, param, False, "Uploaded files are served safely",
                           "Uploads are renamed or served as attachments.", [up, served])


# --------------------------------------------------------------------------- web/api
class OpenRedirectVerifier(Verifier):
    id = "open_redirect"
    category = C.OPEN_REDIRECT
    key_role = "redirect"

    def run(self, http, url, param, accounts):
        ex = http.get(with_param(url, param, REDIRECT_CANARY))
        if not ex:
            return None
        location = ex.headers.get("location", "")
        if ex.status in (301, 302, 303, 307, 308) and urlsplit(location).hostname == urlsplit(REDIRECT_CANARY).hostname:
            return self.result(url, param, True, f"Open redirect via '{param}'",
                               "The Location header pointed at a foreign canary host.", [ex])
        return self.result(url, param, False, f"'{param}' only redirects within the site",
                           f"Location: {location[:100] or '(none)'}", [ex])


class CorsVerifier(Verifier):
    id = "cors"
    category = C.CORS_MISCONFIGURATION

    def applies(self, p):
        return p.is_api

    def key(self, param):
        return "cors"

    def run(self, http, url, param, accounts):
        ex = http.get(url, {"Origin": CORS_CANARY})
        if not ex or ex.status != 200:
            return None
        acao = ex.headers.get("access-control-allow-origin", "")
        creds = ex.headers.get("access-control-allow-credentials", "").lower() == "true"
        if acao == CORS_CANARY and creds:
            return self.result(url, param, True, "CORS trusts arbitrary origins with credentials",
                               "A foreign canary origin was echoed together with Allow-Credentials: true.", [ex])
        return self.result(url, param, False, "CORS does not trust arbitrary origins",
                           f"Access-Control-Allow-Origin: {acao or '(none)'}", [ex])


class CsrfVerifier(Verifier):
    id = "csrf"
    category = C.CSRF
    needs_post = True

    def applies(self, p):
        return p.function == "account" and p.state_changing_hint and not p.is_api

    def key(self, param):
        return "state-change"

    def run(self, http, url, param, accounts):
        users = _user(accounts, False)
        if not users:
            return None
        form = http.get(url, users[0].headers)
        headers = {**users[0].headers, "Origin": "https://vx-csrf-canary.invalid"}
        post = http.request("POST", url, headers, data={"email": f"vx-{secrets.token_hex(3)}@lab.example"})
        if not post:
            return None
        if post.status == 200 and "updated" in post.body:
            return self.result(url, param, True, "State change accepted without an anti-CSRF token",
                               "A cross-site POST with only the session cookie changed account data.", [form, post])
        if post.status in (400, 401, 403):
            return self.result(url, param, False, "State change requires an anti-CSRF token",
                               "The forged request was refused.", [form, post])
        return None


class SessionCookieVerifier(Verifier):
    id = "session_cookie"
    category = C.SESSION_MANAGEMENT

    def applies(self, p):
        return p.function == "login"

    def key(self, param):
        return "cookie:lab_session"

    def run(self, http, url, param, accounts):
        ex = http.get(url)
        cookie = ex.headers.get("set-cookie", "") if ex else ""
        if not ex or not cookie:
            return None
        attrs = cookie.lower()
        missing = [f for f in ("httponly", "samesite") if f not in attrs]
        if missing:
            return self.result(url, param, True, f"Session cookie set without {', '.join(missing)}",
                               "The session cookie lacks hardening attributes.", [ex])
        return self.result(url, param, False, "Session cookie is hardened", "HttpOnly and SameSite are set.", [ex])


VERIFIERS: list[Verifier] = [
    ObjectAuthorizationVerifier(), FunctionAuthorizationVerifier(), MissingAuthenticationVerifier(),
    ExcessiveDataVerifier(), ReflectedXssVerifier(), SqlInjectionVerifier(), CommandInjectionVerifier(),
    TemplateInjectionVerifier(), CodeEvaluationVerifier(), SsrfVerifier(), PathTraversalVerifier(),
    FileUploadVerifier(), OpenRedirectVerifier(), CorsVerifier(), CsrfVerifier(), SessionCookieVerifier(),
]


def lab_accounts() -> list[LabAccount]:
    from labs.verification_lab import LAB_ACCOUNTS

    return [LabAccount(name, {"Cookie": data["cookie"]}, data["role"] == "admin")
            for name, data in LAB_ACCOUNTS.items()]
