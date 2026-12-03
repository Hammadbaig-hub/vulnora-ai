"""Phase 3: fingerprinting, parsing, categorisation, sources, adapters."""

import httpx
import pytest

from integrations.base import ToolError
from integrations.subfinder import SubfinderAdapter
from reconnaissance.fingerprint import categorize_url, detect_technologies, parse_page, parse_robots, parse_sitemap
from reconnaissance.sources import CrtShSource, WaybackSource


def test_detect_technologies():
    techs = detect_technologies(
        {"Server": "Apache/2.4.1", "X-Powered-By": "PHP/8.1", "CF-RAY": "x"},
        '<meta name="generator" content="WordPress 6.4"><link href="/wp-content/x.css">',
        ["PHPSESSID=1; path=/", "csrftoken=abc"],
    )
    assert {"Apache 2.4.1", "PHP 8.1", "Cloudflare", "PHP", "Django", "WordPress", "WordPress 6.4"} <= set(techs)


def test_parse_page():
    page = parse_page(
        '<title>Hi &amp; bye</title><a href="/a#frag">a</a><a href="javascript:x()">j</a>'
        '<form action="/signup"><input type=password><input type="password"></form>',
        "https://x.test/dir/",
    )
    assert page.title == "Hi & bye"
    assert "https://x.test/a" in page.links
    assert "https://x.test/signup" in page.form_actions
    assert page.password_fields == 2


def test_parse_page_survives_garbage():
    assert parse_page("<<<>>><a href=", "https://x.test/").title is None


@pytest.mark.parametrize(
    "url,category",
    [
        ("https://x.test/login", "login"),
        ("https://x.test/users/sign_in", "page"),
        ("https://x.test/auth/signin", "login"),
        ("https://x.test/signup", "register"),
        ("https://x.test/api/v1/users", "api"),
        ("https://x.test/swagger-ui/index.html", "api_doc"),
        ("https://x.test/app.js", "script"),
        ("https://x.test/logo.PNG", "static"),
        ("https://x.test/about", "page"),
        ("https://x.test/robots.txt", "robots"),
    ],
)
def test_categorize(url, category):
    assert categorize_url(url) == category


def test_parse_robots_and_sitemap():
    urls, sitemaps = parse_robots("Disallow: /a/\nAllow: /b*\nDisallow: /\nSitemap: https://x.test/s.xml", "https://x.test/")
    assert urls == {"https://x.test/a/", "https://x.test/b"}
    assert sitemaps == {"https://x.test/s.xml"}
    assert parse_sitemap("<loc>https://x.test/1?a=1&amp;b=2</loc>") == ["https://x.test/1?a=1&b=2"]


def test_crtsh_filters_foreign_names():
    transport = httpx.MockTransport(
        lambda r: httpx.Response(200, json=[{"name_value": "*.a.ex.test\nb.ex.test\nex.test.evil.test\nbad host"}])
    )
    with httpx.Client(transport=transport) as client:
        res = CrtShSource().collect(client, "ex.test")
    assert res.hosts == {"a.ex.test", "b.ex.test"}


def test_wayback_exact_domain_pattern():
    seen = {}

    def handler(request):
        seen["url"] = request.url.params["url"]
        return httpx.Response(200, text="")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = WaybackSource().collect(client, "api.ex.test", include_subdomains=False)
    assert seen["url"] == "api.ex.test/*" and res.error is None


def test_subfinder_adapter_validates_and_filters(monkeypatch):
    adapter = SubfinderAdapter()
    with pytest.raises(ToolError):
        adapter.enumerate("example.com; rm -rf /")
    monkeypatch.setattr(adapter, "_run", lambda args, timeout: "a.ex.test\nevil.test\n\nb.ex.test\n")
    assert adapter.enumerate("ex.test") == {"a.ex.test", "b.ex.test"}
