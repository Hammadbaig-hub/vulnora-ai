"""Base class and helpers shared by the analysis modules.

A module is passive: it looks at an AnalysisContext (scope-filtered URLs, parameters and
stored/supplied evidence) and returns Signals. It never sends traffic.
"""

from __future__ import annotations

import html
import re
from urllib.parse import parse_qsl, urlsplit

from analysis_engine.context import AnalysisContext, EndpointView, ObservedExchange
from analysis_engine.knowledge import info
from analysis_engine.signals import Signal, Strength
from evidence_collector.redaction import redact_url

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def lower_severity(severity: str, steps: int) -> str:
    index = max(0, _SEVERITY_ORDER.index(severity) - steps) if severity in _SEVERITY_ORDER else 1
    return _SEVERITY_ORDER[index]


class AnalysisModule:
    id = "base"
    name = "base"
    description = ""
    categories: tuple[str, ...] = ()

    def applies(self, ctx: AnalysisContext) -> bool:
        return bool(ctx.endpoints or ctx.exchanges or ctx.assets)

    def run(self, ctx: AnalysisContext) -> list[Signal]:  # pragma: no cover - overridden
        return []

    # ------------------------------------------------------------------ builders
    def signal(self, category: str, title: str, url: str, strength: Strength, *, explanation: str,
               refs: list[str], key: str = "", confidence: float | None = None, severity: str | None = None,
               reproducibility: str = "", informational: bool = False, negative: bool = False,
               variant: str = "", extra_fp: list[str] | None = None) -> Signal:
        kb = info(category)
        base_severity = severity or kb.severity
        if severity is None:
            # Potential severity is lowered until evidence is strong; a pattern never exceeds "medium".
            base_severity = {Strength.PATTERN: lower_severity(base_severity, 1 if base_severity != "critical" else 2),
                             Strength.OBSERVED: lower_severity(base_severity, 1)}.get(strength, base_severity)
        if informational:
            base_severity = "info"
        default_conf = {Strength.PATTERN: 0.2, Strength.OBSERVED: 0.45, Strength.STRONG: 0.7,
                        Strength.VERIFIED_LAB: 0.9}[strength]
        return Signal(
            module=self.id, category=str(category), title=title[:300], url=redact_url(url)[:2000], strength=strength,
            confidence=default_conf if confidence is None else confidence, severity=base_severity,
            explanation=explanation, key=key, evidence_refs=list(dict.fromkeys(refs)),
            fp_warnings=[*(extra_fp or []), *kb.fp_warnings][:6],
            reproducibility=reproducibility, informational=informational, negative=negative, variant=variant,
        )


# ------------------------------------------------------------------------ helpers
def query_params(url: str) -> list[tuple[str, str]]:
    return parse_qsl(urlsplit(url).query, keep_blank_values=True)


def body_has(exchange: ObservedExchange, pattern: re.Pattern[str]) -> re.Match[str] | None:
    return pattern.search(exchange.body) if exchange.body else None


def reflected_unencoded(exchange: ObservedExchange, value: str) -> bool | None:
    """True: reflected raw; False: reflected only encoded; None: not reflected at all."""
    if len(value) < 4 or not exchange.body:
        return None
    if not any(c in value for c in "<>\"'"):
        return None
    if value in exchange.body:
        return True
    encoded = {html.escape(value, quote=True), html.escape(value, quote=False),
               value.replace("<", "&lt;").replace(">", "&gt;")}
    return False if any(e in exchange.body for e in encoded) else None


def same_site(url_a: str, url_b: str) -> bool:
    a, b = (urlsplit(url_a).hostname or "").lower(), (urlsplit(url_b).hostname or "").lower()
    if not a or not b:
        return True
    root = lambda h: ".".join(h.split(".")[-2:])  # noqa: E731
    return a == b or root(a) == root(b)


def steps_for(exchange: ObservedExchange | None, extra: str = "") -> str:
    if exchange is None:
        return extra
    text = f"1. Send {exchange.method} {redact_url(exchange.url)} (see the referenced evidence {exchange.ref}).\n"
    text += f"2. Observe the response (status {exchange.status})."
    return text + (f"\n3. {extra}" if extra else "")


def endpoint_steps(endpoint: EndpointView, what: str) -> str:
    return (f"1. Use only your own test accounts and the program's rules.\n"
            f"2. Open {redact_url(endpoint.url)}.\n3. {what}")
