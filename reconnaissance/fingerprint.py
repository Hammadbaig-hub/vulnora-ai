"""Technology fingerprinting, HTML parsing and URL categorisation.

All functions are pure (they only look at data already received).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

# ----------------------------------------------------------------- technologies
_COOKIE_TECH = {
    "phpsessid": "PHP",
    "jsessionid": "Java",
    "asp.net_sessionid": "ASP.NET",
    "aspsessionid": "ASP (classic)",
    "laravel_session": "Laravel",
    "xsrf-token": "Laravel/Angular XSRF",
    "csrftoken": "Django",
    "connect.sid": "Express",
    "ci_session": "CodeIgniter",
    "wordpress_": "WordPress",
    "wp-settings": "WordPress",
    "_shopify": "Shopify",
}

_HEADER_TECH = {
    "cf-ray": "Cloudflare",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-amz-request-id": "Amazon S3",
    "x-vercel-id": "Vercel",
    "x-nf-request-id": "Netlify",
    "x-shopify-stage": "Shopify",
    "x-drupal-cache": "Drupal",
    "x-akamai-transformed": "Akamai",
    "x-github-request-id": "GitHub Pages",
    "x-azure-ref": "Azure Front Door",
    "fly-request-id": "Fly.io",
}

_BODY_TECH = [
    (re.compile(r"/wp-(content|includes)/", re.I), "WordPress"),
    (re.compile(r"/_next/static/|id=\"__next\"", re.I), "Next.js"),
    (re.compile(r"__NUXT__|/_nuxt/", re.I), "Nuxt.js"),
    (re.compile(r"ng-version=\"", re.I), "Angular"),
    (re.compile(r"data-reactroot|react-dom(\.production)?(\.min)?\.js", re.I), "React"),
    (re.compile(r"data-v-[0-9a-f]{6,}|vue(\.runtime)?(\.global)?(\.prod)?(\.min)?\.js", re.I), "Vue.js"),
    (re.compile(r"jquery[.-]?(\d[\w.]*)?(\.min)?\.js", re.I), "jQuery"),
    (re.compile(r"/sites/default/files/|Drupal\.settings", re.I), "Drupal"),
    (re.compile(r"/media/jui/|Joomla!", re.I), "Joomla"),
    (re.compile(r"cdn\.shopify\.com", re.I), "Shopify"),
    (re.compile(r"swagger-ui", re.I), "Swagger UI"),
    (re.compile(r"__VIEWSTATE", re.I), "ASP.NET WebForms"),
    (re.compile(r"grafana", re.I), "Grafana"),
]

_GENERATOR_RE = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,100})", re.I)


def _lower_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def detect_technologies(headers: Mapping[str, str], body: str, set_cookies: list[str] | None = None) -> list[str]:
    h = _lower_headers(headers)
    found: set[str] = set()

    for name in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = h.get(name, "").strip()
        if value:
            found.add(value[:80].replace("/", " ") if name != "x-aspnet-version" else f"ASP.NET {value[:20]}")
    for header, tech in _HEADER_TECH.items():
        if header in h:
            found.add(tech)

    for cookie in set_cookies or []:
        cookie_name = cookie.split("=", 1)[0].strip().lower()
        for prefix, tech in _COOKIE_TECH.items():
            if cookie_name.startswith(prefix):
                found.add(tech)

    sample = body[:300_000]
    for pattern, tech in _BODY_TECH:
        if pattern.search(sample):
            found.add(tech)
    gen = _GENERATOR_RE.search(sample)
    if gen:
        found.add(gen.group(1).strip())
    return sorted(found)


# ------------------------------------------------------------------- HTML parse
@dataclass
class PageInfo:
    title: str | None = None
    links: set[str] = field(default_factory=set)       # absolute URLs
    form_actions: set[str] = field(default_factory=set)
    password_fields: int = 0


class _PageParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.info = PageInfo()
        self._in_title = False
        self._title_parts: list[str] = []

    def _add(self, value: str | None, bucket: set[str]) -> None:
        if not value:
            return
        value = value.strip()
        if not value or value.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            return
        absolute = urljoin(self.base_url, value)
        if absolute.startswith(("http://", "https://")):
            bucket.add(strip_fragment(absolute))

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "a":
            self._add(a.get("href"), self.info.links)
        elif tag in ("script", "iframe"):
            self._add(a.get("src"), self.info.links)
        elif tag == "link" and (a.get("rel") or "").lower() not in ("stylesheet", "icon", "preload"):
            self._add(a.get("href"), self.info.links)
        elif tag == "form":
            self._add(a.get("action") or self.base_url, self.info.form_actions)
        elif tag == "input" and (a.get("type") or "").lower() == "password":
            self.info.password_fields += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and len(self._title_parts) < 20:
            self._title_parts.append(data)


def parse_page(html: str, base_url: str) -> PageInfo:
    parser = _PageParser(base_url)
    try:
        parser.feed(html[:2_000_000])
        parser.close()
    except Exception:  # malformed HTML must never break recon
        pass
    title = " ".join("".join(parser._title_parts).split())
    parser.info.title = title[:300] or None
    return parser.info


# ------------------------------------------------------------- URL categories
_STATIC_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|otf|mp4|mp3|pdf|zip|gz|map)$", re.I)
_CATEGORY_PATTERNS = [
    ("api_doc", re.compile(r"(swagger|openapi|api-docs|apidocs|redoc|graphiql)", re.I)),
    ("login", re.compile(r"(^|/)(log-?in|sign-?in|signon|logon|sso|auth(/|$)|oauth2?/authorize|account/login)", re.I)),
    ("register", re.compile(r"(^|/)(register|sign-?up|join|create-?account|enrol+)(/|$|\.)", re.I)),
    ("api", re.compile(r"(^|/)(api|graphql|rest|v\d+)(/|$)", re.I)),
]


def strip_fragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def categorize_url(url: str) -> str:
    path = urlsplit(url).path or "/"
    if _STATIC_EXT.search(path):
        return "static"
    if path.lower().endswith(".js"):
        return "script"
    if path.lower() in ("/robots.txt",):
        return "robots"
    if "sitemap" in path.lower() and path.lower().endswith(".xml"):
        return "sitemap"
    if path.lower().endswith("security.txt"):
        return "security_txt"
    for category, pattern in _CATEGORY_PATTERNS:
        if pattern.search(path):
            return category
    return "page"


# --------------------------------------------------------- robots / sitemap
_LOC_RE = re.compile(r"<loc>\s*([^<\s]{1,2000})\s*</loc>", re.I)


def parse_robots(text: str, base_url: str) -> tuple[set[str], set[str]]:
    """Return (paths as absolute URLs, sitemap URLs). Wildcard rules are trimmed at '*'."""
    urls: set[str] = set()
    sitemaps: set[str] = set()
    for line in text.splitlines()[:2000]:
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.split("#", 1)[0].strip()
        if key in ("allow", "disallow") and value.startswith("/"):
            path = value.split("*", 1)[0].rstrip("$") or "/"
            if path != "/":
                urls.add(urljoin(base_url, path))
        elif key == "sitemap" and value.startswith(("http://", "https://")):
            sitemaps.add(value)
    return urls, sitemaps


def parse_sitemap(xml: str, limit: int = 500) -> list[str]:
    return [m.group(1).replace("&amp;", "&") for m in _LOC_RE.finditer(xml[:5_000_000])][:limit]
