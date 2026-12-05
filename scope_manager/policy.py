"""Program testing policy -> machine-readable restrictions.

Programs describe their rules in prose ("No automated scanners", "Max 5 requests per second",
"Missing security headers are out of scope", "Include header X-Bug-Bounty: <handle>").
This module extracts what it can recognise, conservatively:

  * A restriction it finds always makes the platform MORE careful, never less.
  * Anything it cannot interpret is kept as a note for the researcher.
  * The parsed result never widens the scope or allows a forbidden method.

The analysis orchestrator uses it to (a) cap the request rate, (b) keep public assets
passive-only, and (c) downgrade findings in categories the program does not accept to
Informational, with the policy sentence as the reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from database.enums import VulnCategory as C

# Categories programs commonly declare "not accepted" / "out of scope", with the phrases that name them.
_EXCLUDED_CATEGORY_PHRASES: list[tuple[re.Pattern[str], list[str]]] = [
    (re.compile(r"missing (security )?headers?|security headers|clickjacking|x-frame-options", re.I),
     [C.SECURITY_MISCONFIGURATION]),
    (re.compile(r"self[- ]?xss", re.I), ["self_xss"]),
    (re.compile(r"open redirects?(?! (?:that|which|leading|chained))", re.I), [C.OPEN_REDIRECT]),
    (re.compile(r"\bcsrf\b|cross[- ]site request forgery", re.I), [C.CSRF]),
    (re.compile(r"\bcors\b", re.I), [C.CORS_MISCONFIGURATION]),
    (re.compile(r"version (disclosure|numbers?|banners?)|banner grabbing|software versions?", re.I),
     [C.INFORMATION_DISCLOSURE]),
    (re.compile(r"rate[- ]limit(ing)?", re.I), ["rate_limiting"]),
    (re.compile(r"(user(name)?|account|email) enumeration", re.I), ["enumeration"]),
]
_NEGATIVE_CONTEXT = re.compile(
    r"(out[- ]of[- ]scope|not (be )?(accepted|eligible|in scope|rewarded|considered)|ineligible|excluded|"
    r"will not be (accepted|rewarded)|we do not accept|non[- ]qualifying|do not report)", re.I)

_NO_AUTOMATION = re.compile(
    r"(no|do not use|don't use|prohibit\w*|not allowed[^.]{0,30})\s*(the use of\s*)?(automated|automatic)\s*"
    r"(scann\w*|tools?|testing)|automated (scann\w*|tools?|testing)[^.]{0,40}(prohibited|not (allowed|permitted)|"
    r"forbidden)", re.I)
_RATE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:requests?|reqs?)\s*(?:per|/|a)\s*(second|sec|s|minute|min|m)\b", re.I)
_HEADER = re.compile(r"\b(X-[A-Za-z0-9-]{2,60})\s*:\s*([^\s,;]{1,120})")
_FORBIDDEN_ACTIVITY: list[tuple[str, re.Pattern[str]]] = [
    ("denial_of_service", re.compile(r"\b(dos|ddos|denial[- ]of[- ]service)\b", re.I)),
    ("brute_force", re.compile(r"brute[- ]?forc", re.I)),
    ("social_engineering", re.compile(r"social engineering|phishing", re.I)),
    ("physical", re.compile(r"physical (attacks?|security|testing)", re.I)),
    ("spam", re.compile(r"\bspam", re.I)),
    ("data_access", re.compile(r"(access|modify|delete)[^.]{0,30}(other users?|customer|user) data", re.I)),
]


@dataclass
class PolicyRestrictions:
    automated_testing_allowed: bool = True
    max_requests_per_second: float | None = None
    required_headers: dict[str, str] = field(default_factory=dict)
    excluded_categories: list[str] = field(default_factory=list)
    excluded_reasons: dict[str, str] = field(default_factory=dict)      # category -> policy sentence
    forbidden_activities: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "automated_testing_allowed": self.automated_testing_allowed,
            "max_requests_per_second": self.max_requests_per_second,
            "required_headers": self.required_headers,
            "excluded_categories": self.excluded_categories,
            "excluded_reasons": self.excluded_reasons,
            "forbidden_activities": self.forbidden_activities,
            "notes": self.notes,
        }

    def excludes(self, category: str) -> str | None:
        """The policy sentence that excludes this category, if any."""
        return self.excluded_reasons.get(str(category))


def _sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+|^\s*[-*•]\s+", text, flags=re.M)
    return [p.strip(" -*•\t") for p in parts if p and p.strip(" -*•\t")]


def parse_policy(text: str | None) -> PolicyRestrictions:
    result = PolicyRestrictions()
    if not text or not text.strip():
        result.notes.append("No testing policy recorded. Read the program page before testing anything.")
        return result
    text = text[:50_000]
    if _NO_AUTOMATION.search(text):
        result.automated_testing_allowed = False
        result.notes.append("The policy restricts automated testing: analysis stays passive for this program.")
    rates = []
    for value, unit in _RATE.findall(text):
        rps = float(value) / (60.0 if unit.lower().startswith("m") else 1.0)
        if rps > 0:
            rates.append(rps)
    if rates:
        result.max_requests_per_second = round(min(rates), 3)   # the strictest limit wins
    for name, value in _HEADER.findall(text):
        result.required_headers[name] = value.strip("\"'`")
    for activity, pattern in _FORBIDDEN_ACTIVITY:
        if pattern.search(text):
            result.forbidden_activities.append(activity)
    for sentence in _sentences(text):
        if not _NEGATIVE_CONTEXT.search(sentence):
            continue
        for pattern, categories in _EXCLUDED_CATEGORY_PHRASES:
            if pattern.search(sentence):
                for category in categories:
                    key = str(category)
                    if key not in result.excluded_reasons:
                        result.excluded_categories.append(key)
                        result.excluded_reasons[key] = sentence[:300]
    return result
