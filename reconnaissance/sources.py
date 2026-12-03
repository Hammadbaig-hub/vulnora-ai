"""Passive discovery sources (free, no API key).

These query PUBLIC THIRD-PARTY datasets, never the target itself:
  crtsh    Certificate Transparency logs (crt.sh)     -> subdomains
  wayback  Internet Archive CDX index (web.archive.org) -> historical URLs
Results are only candidates: every host/URL is scope-checked before storage,
and only in-scope ones may ever be contacted.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from scope_manager.rules import InvalidTarget, normalize_host

logger = logging.getLogger("bughunter.recon")

USER_AGENT = "AIBugHunter/0.3 (authorized bug bounty research)"

# Archived URLs with these extensions are noise for security testing.
_SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".webm", ".pdf", ".zip", ".gz",
)


@dataclass
class SourceResult:
    source: str
    hosts: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)
    error: str | None = None


def _clean_host(name: str, domain: str) -> str | None:
    name = name.strip().lower()
    if name.startswith("*."):
        name = name[2:]
    try:
        host = normalize_host(name)
    except InvalidTarget:
        return None
    return host if host == domain or host.endswith("." + domain) else None


class CrtShSource:
    name = "crtsh"

    def collect(self, client: httpx.Client, domain: str, *, include_subdomains: bool = True) -> SourceResult:
        result = SourceResult(self.name)
        if not include_subdomains:
            return result
        try:
            res = client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=90)
            res.raise_for_status()
            rows = res.json()
        except (httpx.HTTPError, ValueError) as exc:
            result.error = f"crt.sh failed for {domain}: {exc.__class__.__name__}: {exc}"[:500]
            return result
        for row in rows if isinstance(rows, list) else []:
            for name in str(row.get("name_value", "")).splitlines():
                host = _clean_host(name, domain)
                if host:
                    result.hosts.add(host)
        return result


class WaybackSource:
    name = "wayback"

    def __init__(self, limit: int = 5000) -> None:
        self.limit = limit

    def collect(self, client: httpx.Client, domain: str, *, include_subdomains: bool = True) -> SourceResult:
        result = SourceResult(self.name)
        pattern = f"*.{domain}/*" if include_subdomains else f"{domain}/*"
        params = {"url": pattern, "output": "json", "fl": "original", "collapse": "urlkey", "limit": str(self.limit)}
        try:
            res = client.get("https://web.archive.org/cdx/search/cdx", params=params, timeout=120)
            res.raise_for_status()
            rows = res.json() if res.text.strip() else []
        except (httpx.HTTPError, ValueError) as exc:
            result.error = f"wayback failed for {domain}: {exc.__class__.__name__}: {exc}"[:500]
            return result
        for row in rows[1:] if rows else []:  # first row is the header
            url = (row[0] if isinstance(row, list) and row else "").strip()
            if not url or len(url) > 2000:
                continue
            parts = urlsplit(url if "://" in url else "http://" + url)
            if parts.path.lower().endswith(_SKIP_EXTENSIONS):
                continue
            host = _clean_host(parts.hostname or "", domain)
            if host:
                result.hosts.add(host)
                result.urls.add(url if "://" in url else "http://" + url)
        return result


DEFAULT_SOURCES = (CrtShSource(), WaybackSource())
