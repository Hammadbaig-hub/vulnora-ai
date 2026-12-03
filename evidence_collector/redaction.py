"""Redaction of credentials, tokens and personal data.

Used before anything is stored as evidence or sent to an AI model.
Redaction is intentionally aggressive: a false redaction costs a little
context, a missed one can leak someone's secret.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MASK = "[REDACTED]"

# Header names whose value is always secret.
SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key",
    "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token",
    "x-goog-api-key", "private-token", "x-session-id",
}

# Query/body/JSON keys whose value is secret.
_SENSITIVE_KEY = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|session|sessid|sid|"
    r"cookie|jwt|bearer|credential|private[_-]?key|otp|pin|ssn|card(number)?|cvv|cvc|signature|sig|code)$",
    re.I,
)

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Private keys / certificates blocks
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    # JSON Web Tokens
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED JWT]"),
    # Authorization schemes inside text
    (re.compile(r"\b(Bearer|Basic|Token|Digest)\s+[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1 " + MASK),
    # Well-known key formats
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED SLACK TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED API KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED GOOGLE KEY]"),
    (re.compile(r"\b(sk|pk|rk)_(live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED STRIPE KEY]"),
    # key=value / "key": "value" pairs with sensitive names
    (re.compile(
        r"""(?P<k>["']?[\w.-]*(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|session|sessid|jwt|credential)["']?\s*[:=]\s*)(?P<q>["']?)[^"'\s,&;}{<]{3,}(?P=q)""",
        re.I,
    ), r"\g<k>\g<q>" + MASK + r"\g<q>"),
    # Email addresses
    (re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b"), "[REDACTED EMAIL]"),
    # Payment card numbers (13-19 digits, optional separators)
    (re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), "[REDACTED NUMBER]"),
    # Phone numbers in international format
    (re.compile(r"\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b"), "[REDACTED PHONE]"),
]


def redact_text(text: str | None, max_length: int | None = None) -> str:
    if not text:
        return ""
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    if max_length is not None and len(text) > max_length:
        text = text[:max_length] + f"\n…[truncated {len(text) - max_length} chars]"
    return text


def redact_headers(headers: Mapping[str, str] | list[tuple[str, str]]) -> dict[str, str]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    out: dict[str, str] = {}
    for name, value in items:
        if name.lower() in SENSITIVE_HEADERS:
            out[name] = MASK
        else:
            out[name] = redact_text(str(value))
    return out


def redact_url(url: str) -> str:
    """Mask sensitive query values and any user:password@ part."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_text(url)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = MASK + "@" + netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode(
            [(k, MASK if _SENSITIVE_KEY.search(k) else redact_text(v)) for k, v in pairs], safe="[]"
        )
    return urlunsplit((parts.scheme, netloc, redact_text(parts.path), query, ""))
