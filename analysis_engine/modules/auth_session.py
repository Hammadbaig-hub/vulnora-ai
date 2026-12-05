"""Authentication and sessions: authentication weaknesses, authorization-bypass indicators,
session management, password-recovery design, missing authentication controls and
insecure session configuration."""

from __future__ import annotations

import re

from analysis_engine.classify import profile
from analysis_engine.modules.base import AnalysisModule, endpoint_steps, steps_for
from analysis_engine.signals import Signal, Strength
from database.enums import VulnCategory as C

_SESSION_COOKIE = re.compile(r"(sess|sid|auth|token|jwt|login|remember|connect\.sid|laravel_session)", re.I)
_SESSION_IN_URL = re.compile(r"[;?&](jsessionid|phpsessid|aspsessionid\w*|sid|sessionid|session_id)=", re.I)
_PASSWORD_FIELD = re.compile(r'<input[^>]+type=["\']?password', re.I)
_AUTOCOMPLETE_OFF = re.compile(r'autocomplete=["\']?(off|new-password|current-password)', re.I)
_ENUM_MESSAGES = re.compile(r"(user(name)? (does not|doesn't) exist|no (such )?(user|account) (found|exists)|"
                            r"unknown (user|email|account)|email (is )?not registered|invalid username)", re.I)


def split_set_cookie(value: str) -> list[str]:
    # Cookies are joined with ", " by the evidence store; attributes never contain "=..., name=".
    return [c.strip() for c in re.split(r",\s*(?=[A-Za-z0-9!#$%&'*+.^_`|~-]+=)", value) if c.strip()]


class AuthSessionModule(AnalysisModule):
    id = "auth_session"
    name = "Authentication and sessions"
    description = ("Authentication weaknesses, authorization-bypass indicators, session management, password "
                   "recovery design, missing authentication, insecure session configuration")
    categories = (C.AUTHENTICATION, C.SESSION_MANAGEMENT, C.PASSWORD_RECOVERY, C.AUTHORIZATION)

    def run(self, ctx) -> list[Signal]:
        out: list[Signal] = []
        seen_functions: set[tuple[str, str]] = set()
        for e in ctx.endpoints:
            p = e.profile
            marker = (p.host, p.function)
            if p.function == "login" and marker not in seen_functions:
                seen_functions.add(marker)
                out.append(self.signal(
                    C.AUTHENTICATION, "Login function", e.url, Strength.PATTERN, key="login",
                    explanation="Authentication entry point: check for account enumeration, missing rate limiting "
                                "and missing MFA (with your own test account and a handful of attempts only).",
                    refs=[e.ref], confidence=0.15,
                    reproducibility=endpoint_steps(e, "Compare error messages for a wrong password vs. an unknown "
                                                      "user; try at most 5 attempts.")))
                if p.scheme == "http":
                    out.append(self.signal(
                        C.AUTHENTICATION, "Login served over unencrypted HTTP", e.url, Strength.OBSERVED,
                        key="login-http", refs=[e.ref], confidence=0.5, severity="medium",
                        explanation="The login function is reachable over http://; credentials may be sent in "
                                    "clear text unless the page always redirects to HTTPS.",
                        reproducibility=endpoint_steps(e, "Check whether http:// redirects to https:// before the "
                                                          "form is shown.")))
            if p.function == "password_reset" and marker not in seen_functions:
                seen_functions.add(marker)
                out.append(self.signal(
                    C.PASSWORD_RECOVERY, "Password recovery flow", e.url, Strength.PATTERN, key="reset-flow",
                    explanation="Password reset flows are frequent account-takeover paths: token leakage, Host-header "
                                "poisoning of reset links, token reuse and account enumeration.",
                    refs=[e.ref], confidence=0.15,
                    reproducibility=endpoint_steps(e, "Request a reset for your own account and inspect the link: "
                                                      "is it built from the Host header? Is the token single-use?")))
            tokens = [n for n in p.params if re.search(r"(reset|token|code|key)", n, re.I)]
            if p.function == "password_reset" and tokens:
                out.append(self.signal(
                    C.PASSWORD_RECOVERY, f"Reset token in URL parameter '{tokens[0]}'", e.url, Strength.OBSERVED,
                    key="reset-token-url", refs=[e.ref], confidence=0.4, severity="low",
                    explanation="The reset token travels in the URL, so it can leak through Referer headers, "
                                "browser history and proxy logs. Check that it is single-use and short-lived.",
                    reproducibility=endpoint_steps(e, "Check whether the reset page loads third-party resources "
                                                      "that would receive the token in the Referer header.")))
            if _SESSION_IN_URL.search(e.url):
                out.append(self.signal(
                    C.SESSION_MANAGEMENT, "Session identifier in URL", e.url, Strength.OBSERVED, key="session-url",
                    refs=[e.ref], confidence=0.5, severity="medium",
                    explanation="A session identifier is passed in the URL and can leak via Referer, logs and "
                                "shared links (session fixation / hijacking).",
                    reproducibility=endpoint_steps(e, "Confirm the parameter is the active session identifier.")))
            if p.function == "mfa" and marker not in seen_functions:
                seen_functions.add(marker)
                out.append(self.signal(
                    C.AUTHENTICATION, "Multi-factor verification step", e.url, Strength.PATTERN, key="mfa",
                    refs=[e.ref], confidence=0.15,
                    explanation="Check that the MFA step cannot be skipped by requesting the next step directly.",
                    reproducibility=endpoint_steps(e, "With your own account, skip the MFA page and request an "
                                                      "authenticated page directly.")))
        for x in ctx.exchanges:
            out.extend(self._from_exchange(x))
        return out

    def _from_exchange(self, x) -> list[Signal]:
        out: list[Signal] = []
        p = profile(x.url)
        https = x.url.lower().startswith("https://")
        for cookie in split_set_cookie(x.headers.get("set-cookie", "")):
            name = cookie.split("=", 1)[0].strip()
            if not _SESSION_COOKIE.search(name):
                continue
            attrs = cookie.lower()
            missing = [flag for flag, present in (("Secure", "secure" in attrs or not https),
                                                  ("HttpOnly", "httponly" in attrs),
                                                  ("SameSite", "samesite" in attrs)) if not present]
            if "samesite=none" in attrs and "secure" not in attrs:
                missing.append("Secure (required with SameSite=None)")
            if missing:
                out.append(self.signal(
                    C.SESSION_MANAGEMENT, f"Session cookie '{name}' without {', '.join(missing)}", x.url,
                    Strength.OBSERVED, key=f"cookie:{name}", refs=[x.ref], confidence=0.55,
                    severity="low" if "HttpOnly" not in missing else "medium",
                    explanation=f"The cookie '{name}' looks like a session identifier but is set without "
                                f"{', '.join(missing)}. Missing HttpOnly exposes it to script (XSS); missing "
                                "Secure lets it travel over HTTP; missing SameSite weakens CSRF protection.",
                    reproducibility=steps_for(x, "Inspect the Set-Cookie header attributes.")))
            else:
                out.append(self.signal(C.SESSION_MANAGEMENT, f"Session cookie '{name}' is hardened", x.url,
                                       Strength.OBSERVED, key=f"cookie:{name}", refs=[x.ref], negative=True,
                                       explanation="Secure, HttpOnly and SameSite are set."))
        if p.function in {"login", "password_reset", "register"} and x.body and _ENUM_MESSAGES.search(x.body):
            out.append(self.signal(
                C.AUTHENTICATION, "Account enumeration message", x.url, Strength.OBSERVED, key="enumeration",
                refs=[x.ref], confidence=0.45, severity="low",
                explanation=f"The response distinguishes unknown accounts "
                            f"('{_ENUM_MESSAGES.search(x.body).group(0)}'), which allows account enumeration.",
                reproducibility=steps_for(x, "Compare with the message for an existing test account.")))
        if x.is_html and x.body and _PASSWORD_FIELD.search(x.body) and x.url.lower().startswith("http://"):
            out.append(self.signal(
                C.AUTHENTICATION, "Password form delivered over HTTP", x.url, Strength.STRONG, key="login-http",
                refs=[x.ref], confidence=0.7, severity="medium",
                explanation="A page with a password field was served over unencrypted HTTP.",
                reproducibility=steps_for(x, "Check the form action and whether HSTS is configured.")))
        if x.status == 403 and p.function == "admin":
            out.append(self.signal(
                C.AUTHORIZATION, "Protected admin path (403)", x.url, Strength.PATTERN, key="bypass-candidate",
                refs=[x.ref], confidence=0.1,
                explanation="The path is protected. Bypass indicators (alternative paths, case or trailing-slash "
                            "variants, method changes) must be checked with your own account only.",
                reproducibility=steps_for(x, "Compare /admin with /admin/ and /ADMIN using a normal test account.")))
        return out
