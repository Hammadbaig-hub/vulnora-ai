"""Everything an analysis module may look at, already scope-filtered and redacted.

Only IN-SCOPE data enters a context: assets and endpoints are re-evaluated against the
current rules, and every evidence exchange whose URL is not in scope is dropped (and counted).
Target-controlled text is untrusted data; modules only pattern-match it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from ai_engine.guard import looks_like_prompt_injection
from analysis_engine.classify import EndpointProfile, profile
from database.enums import EvidenceKind, ScopeStatus
from database.models import Asset, Endpoint, Evidence, Finding, Program
from evidence_collector.redaction import redact_text, redact_url
from scope_manager.policy import PolicyRestrictions, parse_policy
from scope_manager.rules import Rule, evaluate

MAX_ENDPOINTS = 5000
MAX_EXCHANGES = 2000
_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})")
_REQUEST_LINE = re.compile(r"^([A-Z]{3,10})\s+(\S+)\s+HTTP/")


@dataclass
class ObservedExchange:
    """One request/response pair from stored or supplied evidence (redacted)."""

    ref: str                                  # "evidence:12" / "supplied:0" / "lab:3"
    url: str
    method: str
    status: int | None
    request_headers: dict[str, str]           # lower-case names
    headers: dict[str, str]                   # response headers, lower-case names
    body: str
    finding_id: int | None = None
    injection_suspected: bool = False

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type or (not self.content_type and "<html" in self.body[:2000].lower())

    @property
    def is_json(self) -> bool:
        return "json" in self.content_type or self.body.lstrip()[:1] in ("{", "[")

    @property
    def authenticated(self) -> bool:
        return any(h in self.request_headers for h in ("cookie", "authorization", "x-api-key", "x-auth-token"))


@dataclass
class AssetView:
    id: int
    host: str
    url: str | None
    technologies: list[str]
    web_server: str | None
    title: str | None
    http_status: int | None


@dataclass
class EndpointView:
    ref: str                     # "endpoint:3" or "asset:1"
    url: str
    profile: EndpointProfile
    status_code: int | None = None
    endpoint_id: int | None = None


@dataclass
class AnalysisContext:
    program_id: int
    program_name: str
    rules: list[Rule]
    policy: PolicyRestrictions
    lab_mode: bool = False
    assets: list[AssetView] = field(default_factory=list)
    endpoints: list[EndpointView] = field(default_factory=list)
    exchanges: list[ObservedExchange] = field(default_factory=list)
    rejected: dict[str, int] = field(default_factory=lambda: {"assets": 0, "endpoints": 0, "exchanges": 0})
    injection_flags: list[str] = field(default_factory=list)

    def in_scope(self, url: str) -> bool:
        return evaluate(url, self.rules).allowed

    def exchanges_for(self, url: str) -> list[ObservedExchange]:
        key = _location(url)
        return [x for x in self.exchanges if _location(x.url) == key]

    def stats(self) -> dict:
        functions: dict[str, int] = {}
        for e in self.endpoints:
            functions[e.profile.function] = functions.get(e.profile.function, 0) + 1
        return {"assets": len(self.assets), "endpoints": len(self.endpoints), "exchanges": len(self.exchanges),
                "parameters": sum(len(e.profile.params) for e in self.endpoints),
                "sensitive_endpoints": sum(1 for e in self.endpoints if e.profile.sensitive),
                "functions": functions, "rejected": dict(self.rejected),
                "prompt_injection_suspected": len(self.injection_flags)}


def _location(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return ((parts.hostname or "").lower(), (parts.path or "/").rstrip("/").lower() or "/")


def parse_headers_block(lines: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in lines:
        name, sep, value = line.partition(":")
        if sep and name and " " not in name.strip():
            key = name.strip().lower()
            out[key] = f"{out[key]}, {value.strip()}" if key in out else value.strip()
    return out


def parse_response(text: str | None) -> tuple[int | None, dict[str, str], str]:
    if not text:
        return None, {}, ""
    head, _, body = text.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    match = _STATUS_LINE.match(lines[0].strip()) if lines else None
    if not match:
        return None, {}, text
    return int(match.group(1)), parse_headers_block(lines[1:]), body


def parse_request(text: str | None) -> tuple[str | None, str | None, dict[str, str]]:
    if not text:
        return None, None, {}
    head = text.replace("\r\n", "\n").partition("\n\n")[0]
    lines = head.split("\n")
    match = _REQUEST_LINE.match(lines[0].strip()) if lines else None
    method, target = (match.group(1), match.group(2)) if match else (None, None)
    return method, target, parse_headers_block(lines[1:] if match else lines)


def exchange_from_texts(ref: str, url: str, method: str | None, request_text: str | None,
                        response_text: str | None, status: int | None = None,
                        stored_headers: dict | None = None, finding_id: int | None = None) -> ObservedExchange:
    req_method, req_target, req_headers = parse_request(request_text)
    parsed_status, headers, body = parse_response(response_text)
    if stored_headers:
        headers = {**{k.lower(): str(v) for k, v in stored_headers.items()}, **headers}
    if not url and req_target and req_headers.get("host"):
        url = f"https://{req_headers['host']}{req_target}"
    if req_target and req_target.startswith("/") and "?" in req_target and "?" not in url:
        parts = urlsplit(url)
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, req_target.split("?", 1)[1], ""))
    body = body[:200_000]
    return ObservedExchange(ref=ref, url=url, method=(method or req_method or "GET").upper(),
                            status=status if status is not None else parsed_status,
                            request_headers=req_headers, headers=headers, body=body, finding_id=finding_id,
                            injection_suspected=looks_like_prompt_injection(body))


def is_lab_scope(rules: list[Rule]) -> bool:
    """True only if EVERY in-scope rule points at a loopback address or a *.localhost name."""
    import ipaddress

    from scope_manager.rules import parse_target

    in_scope = [r for r in rules if not r.is_exclusion]
    if not in_scope:
        return False
    for rule in in_scope:
        value = rule.value
        if rule.target_type in ("domain", "wildcard"):
            host = value.lstrip("*.")
            if not (host == "localhost" or host.endswith(".localhost")):
                return False
        elif rule.target_type == "ip":
            if not ipaddress.ip_address(value).is_loopback:
                return False
        elif rule.target_type == "cidr":
            net = ipaddress.ip_network(value)
            if not (net.network_address.is_loopback and net.broadcast_address.is_loopback):
                return False
        elif rule.target_type == "url":
            target = parse_target(value)
            if target.ip is not None:
                if not target.ip.is_loopback:
                    return False
            elif not (target.host == "localhost" or target.host.endswith(".localhost")):
                return False
        else:
            return False
    return True


def build_context(db: Session, program: Program, rules: list[Rule],
                  supplied: list[dict] | None = None) -> AnalysisContext:
    ctx = AnalysisContext(program_id=program.id, program_name=program.name, rules=rules,
                          policy=parse_policy(program.policy_notes), lab_mode=is_lab_scope(rules))
    seen_urls: set[str] = set()

    for asset in db.scalars(select(Asset).where(Asset.program_id == program.id).order_by(Asset.id)):
        decision = evaluate(asset.url or asset.host, rules)
        if not decision.allowed or asset.scope_status not in (None, ScopeStatus.IN_SCOPE):
            ctx.rejected["assets"] += 1
            continue
        ctx.assets.append(AssetView(asset.id, asset.host, asset.url, list(asset.technologies or []),
                                    asset.web_server, asset.title, asset.http_status))
        if asset.url and asset.url not in seen_urls:
            seen_urls.add(asset.url)
            ctx.endpoints.append(EndpointView(f"asset:{asset.id}", asset.url, profile(asset.url),
                                              asset.http_status))

    rows = db.scalars(select(Endpoint).where(Endpoint.program_id == program.id).order_by(Endpoint.id)
                      .limit(MAX_ENDPOINTS))
    for e in rows:
        if not evaluate(e.url, rules).allowed:
            ctx.rejected["endpoints"] += 1
            continue
        if e.url in seen_urls:
            continue
        seen_urls.add(e.url)
        ctx.endpoints.append(EndpointView(f"endpoint:{e.id}", e.url, profile(e.url, e.category), e.status_code, e.id))

    evidence = db.execute(
        select(Evidence, Finding.id).join(Finding, Evidence.finding_id == Finding.id)
        .where(Finding.program_id == program.id, Evidence.kind == EvidenceKind.HTTP)
        .order_by(Evidence.id.desc()).limit(MAX_EXCHANGES)
    ).all()
    for ev, finding_id in evidence:
        ex = exchange_from_texts(f"evidence:{ev.id}", ev.url, ev.method, ev.request_text, ev.response_text,
                                 ev.status_code, ev.response_headers, finding_id)
        _add_exchange(ctx, ex)
    for index, item in enumerate(supplied or []):
        ex = exchange_from_texts(f"supplied:{index}", redact_url(item.get("url", ""))[:2000], item.get("method"),
                                 redact_text(item.get("request", "")), redact_text(item.get("response", "")))
        _add_exchange(ctx, ex)
    return ctx


def _add_exchange(ctx: AnalysisContext, ex: ObservedExchange) -> None:
    if not ex.url or not ctx.in_scope(ex.url):
        ctx.rejected["exchanges"] += 1
        return
    if ex.injection_suspected:
        ctx.injection_flags.append(ex.ref)
    ctx.exchanges.append(ex)
