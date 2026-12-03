"""A fake internet for recon tests (httpx.MockTransport). No real traffic is sent.

Scope used with it:  in: *.acme.test   out: admin.acme.test, /logout
"""

import json

import httpx

HOME_HTML = """<!doctype html><html><head><title> Acme  Portal </title>
<script src="/static/jquery-3.6.0.min.js"></script></head>
<body><div id="__next"></div>
<a href="/register">Sign up</a>
<a href="/logout">Log out</a>
<a href="https://admin.acme.test/secret">Admin</a>
<a href="https://api.acme.test/v1/users">API</a>
<a href="https://www.google.com/">Google</a>
<form action="/login" method="post"><input name="u"><input type="password" name="p"></form>
</body></html>"""

ROBOTS = "User-agent: *\nDisallow: /admin-panel/\nDisallow: /private*\nSitemap: https://app.acme.test/sitemap.xml\n"
SITEMAP = """<?xml version="1.0"?><urlset>
<url><loc>https://app.acme.test/about</loc></url>
<url><loc>https://admin.acme.test/hidden</loc></url>
</urlset>"""


class FakeInternet:
    def __init__(self) -> None:
        self.requests: list[str] = []

    def hosts_contacted(self) -> set[str]:
        return {httpx.URL(u).host for u in self.requests}

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        self.requests.append(str(url))
        host, path = url.host, url.path

        if host == "crt.sh":
            names = ["app.acme.test", "admin.acme.test", "*.dev.acme.test\nmail.acme.test", "acme.test.evil.test"]
            return httpx.Response(200, json=[{"name_value": n} for n in names])
        if host == "web.archive.org":
            rows = [["original"], ["https://app.acme.test/login"], ["https://admin.acme.test/secret"],
                    ["https://app.acme.test/logo.png"], ["http://app.acme.test/api/v2/items?id=1"]]
            return httpx.Response(200, text=json.dumps(rows))

        if host == "app.acme.test" and url.scheme == "https":
            if path == "/":
                return httpx.Response(
                    200,
                    text=HOME_HTML,
                    headers={"content-type": "text/html", "server": "nginx/1.25.3",
                             "set-cookie": "PHPSESSID=abc; path=/"},
                )
            if path == "/robots.txt":
                return httpx.Response(200, text=ROBOTS)
            if path == "/sitemap.xml":
                return httpx.Response(200, text=SITEMAP)
            if path == "/swagger.json":
                return httpx.Response(200, json={"openapi": "3.0.0", "paths": {}})
            return httpx.Response(404, text="not found")

        if host == "api.acme.test":
            # Redirect to an out-of-scope host: must NOT be followed.
            return httpx.Response(302, headers={"location": "https://admin.acme.test/login"})

        if host == "dev.acme.test":
            if url.scheme == "https":
                raise httpx.ConnectError("connection refused", request=request)
            if path == "/":
                return httpx.Response(200, text="<html><title>Dev</title></html>", headers={"content-type": "text/html"})
            # A catch-all site: every path is 200 with the same page.
            return httpx.Response(200, text="<html><title>Dev</title></html>", headers={"content-type": "text/html"})

        if host == "mail.acme.test":
            raise httpx.ConnectError("no route", request=request)

        return httpx.Response(599, text=f"UNEXPECTED REQUEST to {host}")

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
