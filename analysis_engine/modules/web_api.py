"""Web and API security: CORS, CSRF, open redirect, API authorization / authentication,
insecure API configuration, excessive data exposure and business-logic weaknesses."""

from __future__ import annotations

import json
import re
from urllib.parse import unquote, urljoin, urlsplit

from analysis_engine.classify import profile
from analysis_engine.modules.base import AnalysisModule, endpoint_steps, query_params, same_site, steps_for
from analysis_engine.signals import Signal, Strength
from database.enums import VulnCategory as C

_FORM = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
_POST = re.compile(r"method\s*=\s*[\"']?post", re.I)
_CSRF_FIELD = re.compile(r"name\s*=\s*[\"']?[\w-]*(csrf|xsrf|token|authenticity|nonce|_token)[\w-]*", re.I)
_SENSITIVE_FIELDS = re.compile(r'"(password|password_?hash|passwd|pwd_?hash|hash|salt|ssn|social_security|'
                               r'credit_?card|card_?number|cvv|secret|private_?key|api_?key|access_?token|'
                               r'refresh_?token|otp_?secret|mfa_?secret|security_?answer)"\s*:', re.I)
_INTERNAL_FIELDS = re.compile(r'"(internal_?\w*|is_?admin|created_?by_?ip|last_?login_?ip|debug\w*)"\s*:', re.I)
_PUBLIC_API = re.compile(r"/(health|status|ping|version|public|catalog|products?|docs?)(/|$)", re.I)


class WebApiModule(AnalysisModule):
    id = "web_api"
    name = "Web and API security"
    description = ("CORS, CSRF, open redirect, API authorization/authentication, insecure API configuration, "
                   "excessive data exposure, business logic")
    categories = (C.CORS_MISCONFIGURATION, C.CSRF, C.OPEN_REDIRECT, C.API_AUTHORIZATION, C.API_AUTHENTICATION,
                  C.API_CONFIGURATION, C.EXCESSIVE_DATA_EXPOSURE, C.BUSINESS_LOGIC)

    def run(self, ctx) -> list[Signal]:
        out: list[Signal] = []
        for e in ctx.endpoints:
            p = e.profile
            for name in p.params_with("redirect"):
                out.append(self.signal(
                    C.OPEN_REDIRECT, f"Redirect parameter '{name}'", e.url, Strength.PATTERN, key=f"param:{name}",
                    refs=[e.ref], confidence=0.2,
                    explanation=f"'{name}' looks like it controls where the user is sent next.",
                    reproducibility=endpoint_steps(e, f"Set '{name}' to https://example.com and check the Location "
                                                      "header without following it.")))
            if p.function in {"account", "payment"} and p.state_changing_hint:
                out.append(self.signal(
                    C.CSRF, "State-changing function", e.url, Strength.PATTERN, key="state-change", refs=[e.ref],
                    confidence=0.15,
                    explanation="The path suggests a state-changing action; it needs CSRF protection if it relies "
                                "on cookies.",
                    reproducibility=endpoint_steps(e, "Check for an anti-CSRF token and the session cookie's "
                                                      "SameSite attribute.")))
            if p.function == "graphql":
                out.append(self.signal(
                    C.API_CONFIGURATION, "GraphQL endpoint", e.url, Strength.PATTERN, key="graphql", refs=[e.ref],
                    confidence=0.2,
                    explanation="GraphQL may expose introspection and broad object access.",
                    reproducibility=endpoint_steps(e, "Send ONE introspection query; never send deeply nested or "
                                                      "batched queries.")))
            if p.function == "api_doc":
                out.append(self.signal(
                    C.API_CONFIGURATION, "Public API documentation", e.url, Strength.OBSERVED, key="api-doc",
                    refs=[e.ref], informational=True,
                    explanation="API documentation is reachable; review it for internal or undocumented routes."))
            if p.is_api and p.function in {"api", "account", "payment", "download"} and not _PUBLIC_API.search(p.path):
                out.append(self.signal(
                    C.API_AUTHORIZATION, "API route requiring authorization checks", e.url, Strength.PATTERN,
                    key="api-authz", refs=[e.ref], confidence=0.15,
                    explanation="API routes frequently miss function- or object-level authorization.",
                    reproducibility=endpoint_steps(e, "Call it without credentials and with a low-privilege test "
                                                      "account; compare with a privileged test account.")))
            biz = p.params_with("business")
            if biz or p.function == "payment":
                label = f"parameter '{biz[0]}'" if biz else "payment function"
                out.append(self.signal(
                    C.BUSINESS_LOGIC, f"Business-critical {label}", e.url, Strength.PATTERN,
                    key=f"biz:{biz[0]}" if biz else "biz-flow", refs=[e.ref], confidence=0.15,
                    explanation="Prices, quantities, coupons and payment steps must be validated on the server.",
                    reproducibility=endpoint_steps(e, "With your own test account, check whether negative/zero "
                                                      "quantities or reused coupons are accepted (no real payments).")))
        for x in ctx.exchanges:
            out.extend(self._from_exchange(x))
        return out

    def _from_exchange(self, x) -> list[Signal]:
        out: list[Signal] = []
        p = profile(x.url)
        acao = x.headers.get("access-control-allow-origin", "").strip()
        acac = x.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        origin = x.request_headers.get("origin", "").strip()
        if acao:
            if acao == "*":
                out.append(self.signal(C.CORS_MISCONFIGURATION, "CORS allows any origin without credentials", x.url,
                                       Strength.OBSERVED, key="cors", refs=[x.ref], negative=not acac,
                                       informational=acac,
                                       explanation="'*' cannot be combined with credentials by browsers; this is "
                                                   "normal for public data."))
            elif acao.lower() == "null" and acac:
                out.append(self.signal(C.CORS_MISCONFIGURATION, "CORS trusts the 'null' origin with credentials",
                                       x.url, Strength.STRONG, key="cors", refs=[x.ref], confidence=0.7,
                                       explanation="Sandboxed iframes have the 'null' origin, so any site can read "
                                                   "authenticated responses.", reproducibility=steps_for(x)))
            elif origin and acao == origin and not same_site(origin, x.url):
                out.append(self.signal(
                    C.CORS_MISCONFIGURATION,
                    "CORS reflects an arbitrary origin" + (" with credentials" if acac else ""), x.url,
                    Strength.STRONG if acac else Strength.OBSERVED, key="cors", refs=[x.ref],
                    confidence=0.75 if acac else 0.35, severity=None if acac else "low",
                    explanation=f"The server echoed the foreign Origin '{origin}' in Access-Control-Allow-Origin"
                                + (" and allows credentials, so other sites can read authenticated responses."
                                   if acac else "; without credentials the impact is limited to public data."),
                    reproducibility=steps_for(x, "Repeat with another foreign origin.")))
        location = x.headers.get("location", "")
        if x.status in (301, 302, 303, 307, 308) and location:
            destination = urljoin(x.url, location)
            controlled = [n for n, v in query_params(x.url)
                          if v and (unquote(v) in location or urlsplit(unquote(v)).hostname ==
                                    urlsplit(destination).hostname)]
            if controlled:
                if not same_site(destination, x.url):
                    out.append(self.signal(
                        C.OPEN_REDIRECT, f"Redirect to a foreign site via '{controlled[0]}'", x.url, Strength.STRONG,
                        key=f"param:{controlled[0]}", refs=[x.ref], confidence=0.75,
                        explanation=f"The response redirects to {urlsplit(destination).hostname}, taken from the "
                                    f"'{controlled[0]}' parameter.",
                        reproducibility=steps_for(x, "Check the Location header; do not follow the redirect.")))
                else:
                    out.append(self.signal(C.OPEN_REDIRECT, f"Redirect stays on the same site ('{controlled[0]}')",
                                           x.url, Strength.OBSERVED, key=f"param:{controlled[0]}", refs=[x.ref],
                                           negative=True, explanation="The destination is on the same site."))
        if x.is_html and x.body:
            for form in _FORM.finditer(x.body):
                tag_and_body = form.group(0)
                if not _POST.search(tag_and_body[:300]):
                    continue
                if re.search(r"type=[\"']?password", tag_and_body, re.I) or re.search(r"(search|login)", tag_and_body[:300], re.I):
                    continue
                if _CSRF_FIELD.search(tag_and_body):
                    out.append(self.signal(C.CSRF, "POST form carries an anti-CSRF token", x.url, Strength.OBSERVED,
                                           key="form", refs=[x.ref], negative=True,
                                           explanation="The form includes a token field."))
                else:
                    samesite = "samesite=strict" in x.headers.get("set-cookie", "").lower() or \
                               "samesite=lax" in x.headers.get("set-cookie", "").lower()
                    out.append(self.signal(
                        C.CSRF, "POST form without an anti-CSRF token", x.url, Strength.OBSERVED, key="form",
                        refs=[x.ref], confidence=0.3 if samesite else 0.45,
                        explanation="A state-changing (POST) form has no anti-CSRF token field."
                                    + (" The session cookie uses SameSite, which mitigates most CSRF." if samesite else ""),
                        reproducibility=steps_for(x, "Check whether the action changes state and relies only on "
                                                     "cookies.")))
        if x.is_json and x.status == 200 and x.body:
            fields = sorted({m.group(1).lower() for m in _SENSITIVE_FIELDS.finditer(x.body)})
            if fields:
                out.append(self.signal(
                    C.EXCESSIVE_DATA_EXPOSURE, f"Sensitive fields in API response ({', '.join(fields[:4])})", x.url,
                    Strength.STRONG if len(fields) >= 2 or "password_hash" in fields else Strength.OBSERVED,
                    key="sensitive-fields", refs=[x.ref], confidence=0.6,
                    explanation=f"The JSON response contains fields a client should never receive: "
                                f"{', '.join(fields)}.",
                    reproducibility=steps_for(x, "Check whether the object belongs to your own test account.")))
            internal = sorted({m.group(1).lower() for m in _INTERNAL_FIELDS.finditer(x.body)})
            if internal and not fields:
                out.append(self.signal(C.EXCESSIVE_DATA_EXPOSURE, "Internal fields in API response", x.url,
                                       Strength.OBSERVED, key="internal-fields", refs=[x.ref], informational=True,
                                       explanation=f"Internal fields are returned: {', '.join(internal[:5])}."))
            if '"__schema"' in x.body and p.function == "graphql":
                out.append(self.signal(C.API_CONFIGURATION, "GraphQL introspection enabled", x.url, Strength.STRONG,
                                       key="graphql", refs=[x.ref], severity="low", confidence=0.75,
                                       explanation="The introspection query returned the full schema.",
                                       reproducibility=steps_for(x)))
            if p.is_api and not x.authenticated and not _PUBLIC_API.search(p.path) and self._has_user_data(x.body):
                out.append(self.signal(
                    C.API_AUTHENTICATION, "API returned user data without authentication", x.url, Strength.OBSERVED,
                    key="unauthenticated", refs=[x.ref], confidence=0.45,
                    explanation="An API request without cookies or Authorization header returned user-related data.",
                    reproducibility=steps_for(x, "Confirm the data is not public and belongs to your test account.")))
        return out

    @staticmethod
    def _has_user_data(body: str) -> bool:
        try:
            data = json.loads(body)
        except ValueError:
            return False
        items = data if isinstance(data, list) else [data]
        keys = {k.lower() for item in items[:5] if isinstance(item, dict) for k in item}
        return bool(keys & {"email", "username", "user_id", "userid", "phone", "address", "full_name", "balance"})
