"""Active, non-destructive probing of ONE in-scope host.

This is the only recon code that contacts a target. Every single request:
  1. is checked by the ScanGuard (scope + method + program state + kill switch),
  2. waits for its slot in the per-host rate limit,
  3. counts against the scan's request budget,
  4. is a plain GET without following redirects automatically.
Redirects are only followed when the new location is itself in scope.
Response bodies are read up to 1 MB.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from reconnaissance.fingerprint import (
    categorize_url,
    detect_technologies,
    parse_page,
    parse_robots,
    parse_sitemap,
    strip_fragment,
)
from reconnaissance.sources import USER_AGENT
from scope_manager.enforcer import ScanGuard
from scope_manager.rules import Rule, evaluate

MAX_BODY_BYTES = 1_000_000
MAX_REDIRECTS = 3

# (path, category, content check) – read-only, well-known locations.
COMMON_PATHS: list[tuple[str, str]] = [
    ("/robots.txt", "robots"),
    ("/sitemap.xml", "sitemap"),
    ("/.well-known/security.txt", "security_txt"),
    ("/swagger.json", "api_doc"),
    ("/openapi.json", "api_doc"),
    ("/v2/api-docs", "api_doc"),
    ("/v3/api-docs", "api_doc"),
    ("/swagger-ui/", "api_doc"),
    ("/swagger-ui.html", "api_doc"),
    ("/api-docs", "api_doc"),
    ("/redoc", "api_doc"),
    ("/graphql", "api"),
]


class ScanStopped(Exception):
    """The user stopped the scan."""


class BudgetExceeded(Exception):
    """The scan used its maximum number of requests."""


class RequestBudget:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0
        self._lock = threading.Lock()

    def take(self) -> None:
        with self._lock:
            if self.used >= self.limit:
                raise BudgetExceeded(f"request budget of {self.limit} reached")
            self.used += 1


@dataclass
class Fetched:
    url: str
    status: int
    headers: httpx.Headers
    body: str
    set_cookies: list[str]

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip()[:100]


@dataclass
class EndpointRecord:
    url: str
    category: str
    source: str
    status_code: int | None = None
    content_type: str | None = None


@dataclass
class HostResult:
    host: str
    live: bool = False
    base_url: str | None = None
    status: int | None = None
    title: str | None = None
    web_server: str | None = None
    technologies: list[str] = field(default_factory=list)
    endpoints: list[EndpointRecord] = field(default_factory=list)
    new_hosts: set[str] = field(default_factory=set)       # seen in redirects/links (in scope)
    notes: list[str] = field(default_factory=list)


def _content_matches(category: str, path: str, fetched: Fetched) -> bool:
    """Is this really the expected resource (not a catch-all 200 page)?"""
    body = fetched.body[:200_000].lower()
    if category == "robots":
        return "user-agent" in body or "disallow" in body
    if category == "sitemap":
        return "<urlset" in body or "<sitemapindex" in body
    if category == "security_txt":
        return "contact:" in body
    if category == "api_doc":
        if path.endswith(".json") or "api-docs" in path:
            try:
                doc = json.loads(fetched.body)
            except ValueError:
                return False
            return isinstance(doc, dict) and ("swagger" in doc or "openapi" in doc)
        return "swagger-ui" in body or "redoc" in body
    if category == "api":  # graphql
        return "graphql" in body or ('"errors"' in body and "query" in body)
    return False


class HostProber:
    def __init__(
        self,
        client: httpx.Client,
        guard: ScanGuard,
        rules: list[Rule],
        budget: RequestBudget,
        should_stop: Callable[[], bool],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.client = client
        self.guard = guard
        self.rules = rules
        self.budget = budget
        self.should_stop = should_stop
        self.headers = {"User-Agent": USER_AGENT, **(extra_headers or {})}

    # ------------------------------------------------------------------ helpers
    def in_scope(self, url: str) -> bool:
        return evaluate(url, self.rules).allowed

    def fetch(self, url: str) -> Fetched | None:
        """One guarded GET. Raises ScopeViolation / ScanStopped / BudgetExceeded."""
        if self.should_stop():
            raise ScanStopped()
        self.guard.check(url, "GET")                     # scope + kill switch (audited)
        self.guard.wait_turn(urlsplit(url).hostname or "")
        self.budget.take()
        try:
            with self.client.stream("GET", url, headers=self.headers, follow_redirects=False, timeout=15) as res:
                chunks, size = [], 0
                for chunk in res.iter_bytes():
                    chunks.append(chunk)
                    size += len(chunk)
                    if size >= MAX_BODY_BYTES:
                        break
                raw = b"".join(chunks)[:MAX_BODY_BYTES]
                return Fetched(
                    url=url,
                    status=res.status_code,
                    headers=res.headers,
                    body=raw.decode(res.encoding or "utf-8", errors="replace"),
                    set_cookies=res.headers.get_list("set-cookie"),
                )
        except httpx.HTTPError:
            return None

    def fetch_following(self, url: str, result: HostResult) -> Fetched | None:
        """GET, following redirects only while they stay in scope."""
        fetched = self.fetch(url)
        hops = 0
        while fetched and fetched.status in (301, 302, 303, 307, 308) and hops < MAX_REDIRECTS:
            location = fetched.headers.get("location")
            if not location:
                break
            nxt = strip_fragment(urljoin(fetched.url, location))
            if not self.in_scope(nxt):
                result.notes.append(f"{fetched.url} redirects to {nxt} (out of scope, not followed)")
                break
            host = urlsplit(nxt).hostname or ""
            if host != result.host:
                result.new_hosts.add(host)
                result.notes.append(f"{fetched.url} redirects to in-scope host {host}")
                break
            fetched = self.fetch(nxt)
            hops += 1
        return fetched

    def _add_endpoint(self, result: HostResult, url: str, source: str, category: str | None = None,
                      fetched: Fetched | None = None) -> None:
        url = strip_fragment(url)
        result.endpoints.append(
            EndpointRecord(
                url=url,
                category=category or categorize_url(url),
                source=source,
                status_code=fetched.status if fetched else None,
                content_type=fetched.content_type if fetched else None,
            )
        )

    # --------------------------------------------------------------------- probe
    def probe(self, host: str, check_common_paths: bool = True, bases: list[str] | None = None) -> HostResult:
        """`bases` (e.g. "http://host:8080") come from url rules; default is https then http."""
        result = HostResult(host=host)
        home: Fetched | None = None
        url_host = f"[{host}]" if ":" in host else host
        for base in bases or [f"https://{url_host}", f"http://{url_host}"]:
            url = base.rstrip("/") + "/"
            if not self.in_scope(url):
                continue
            home = self.fetch_following(url, result)
            if home is not None:
                result.base_url = base.rstrip("/")
                break
        if home is None:
            result.notes.append("no HTTP(S) response")
            return result

        result.live = True
        result.status = home.status
        result.web_server = (home.headers.get("server") or "")[:200] or None
        result.technologies = detect_technologies(home.headers, home.body, home.set_cookies)

        if "html" in home.content_type or home.body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
            page = parse_page(home.body, home.url)
            result.title = page.title
            if page.password_fields:
                category = "register" if page.password_fields >= 2 else "login"
                self._add_endpoint(result, home.url, "homepage-form", category, home)
            for link in sorted(page.links | page.form_actions)[:300]:
                link_host = urlsplit(link).hostname or ""
                if self.in_scope(link):
                    self._add_endpoint(result, link, "homepage-link")
                    if link_host != host:
                        result.new_hosts.add(link_host)

        if check_common_paths:
            self._common_paths(result)
        return result

    def _common_paths(self, result: HostResult) -> None:
        base = result.base_url
        assert base is not None
        for path, category in COMMON_PATHS:
            fetched = self.fetch(base + path)
            if fetched is None or fetched.status >= 500 or fetched.status in (404, 410):
                continue
            if fetched.status in (301, 302, 307, 308, 401, 403):
                continue  # may exist, but not readable; don't guess
            # Content must really look like the resource, so "200 for every path" sites
            # (single-page apps, soft 404s) do not create fake results.
            if not _content_matches(category, path, fetched):
                continue
            self._add_endpoint(result, base + path, "common-path", category, fetched)

            if category == "robots":
                urls, sitemaps = parse_robots(fetched.body, base + "/")
                for url in sorted(urls)[:300]:
                    if self.in_scope(url):
                        self._add_endpoint(result, url, "robots")
                for sm in sorted(sitemaps)[:5]:
                    if self.in_scope(sm):
                        self._add_endpoint(result, sm, "robots", "sitemap")
            elif category == "sitemap":
                for url in parse_sitemap(fetched.body):
                    if self.in_scope(url):
                        self._add_endpoint(result, url, "sitemap")
