"""Local practice lab: a small, DELIBERATELY WEAK web app for trying the tool safely.

It runs only on your own machine (127.0.0.1) and contains textbook issues that
the safe checks can detect without harming anything:

  /                      HTML page, no security headers, version banner, session cookie without flags
  /search?q=...          reflects q into HTML without encoding      (reflected input / XSS candidate)
  /safe-search?q=...     reflects q HTML-encoded                     (should NOT be reported)
  /go?next=...           redirects to any URL                        (open redirect)
  /api/profile           CORS: echoes any Origin with credentials    (CORS misconfiguration)
  /api/public            CORS: "*" without credentials               (not a vulnerability)
  /.git/HEAD             exposed git metadata                        (information disclosure)
  /robots.txt, /sitemap.xml  so reconnaissance has something to map

Start it:   python -m labs.practice_lab            (http://127.0.0.1:8081)
Then add a program with the in-scope rule   http://127.0.0.1:8081/
Pure standard library (wsgiref); tests use the same app through httpx.WSGITransport.
"""

from __future__ import annotations

import argparse
import html
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server

HOME = """<!doctype html><html><head><title>Practice Lab Shop</title></head><body>
<h1>Practice Lab Shop</h1>
<p>This is a deliberately vulnerable local lab. Never expose it to a network.</p>
<a href="/search?q=shoes">Search</a> <a href="/safe-search?q=shoes">Safe search</a>
<a href="/go?next=/">Home redirect</a> <a href="/api/profile">API</a>
<form action="/login" method="post"><input name="user"><input type="password" name="password"></form>
</body></html>"""


def _qs(environ) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True).items()}


def app(environ, start_response):
    path = environ.get("PATH_INFO", "/") or "/"
    method = environ.get("REQUEST_METHOD", "GET")
    origin = environ.get("HTTP_ORIGIN")
    q = _qs(environ)
    banner = [("Server", "LabServer/1.0"), ("X-Powered-By", "PHP/7.4.3")]

    def send(status: str, body: str, headers: list[tuple[str, str]] | None = None,
             ctype: str = "text/html; charset=utf-8"):
        start_response(status, [("Content-Type", ctype), *banner, *(headers or [])])
        return [body.encode()]

    if method not in ("GET", "HEAD", "OPTIONS"):
        return send("405 Method Not Allowed", "method not allowed", ctype="text/plain")
    if path == "/":
        return send("200 OK", HOME, [("Set-Cookie", "session=labsession123; Path=/")])
    if path == "/search":
        term = q.get("q", "")
        return send("200 OK", f"<html><body><h1>Results for {term}</h1><p>0 items</p></body></html>")
    if path == "/safe-search":
        term = html.escape(q.get("q", ""), quote=True)
        return send(
            "200 OK",
            f"<html><body><h1>Results for {term}</h1></body></html>",
            [("Content-Security-Policy", "default-src 'self'"), ("X-Content-Type-Options", "nosniff"),
             ("X-Frame-Options", "DENY")],
        )
    if path == "/go":
        return send("302 Found", "", [("Location", q.get("next", "/"))])
    if path == "/api/profile":
        headers = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")] if origin else []
        return send("200 OK", '{"user": "lab-user", "plan": "free"}', headers, "application/json")
    if path == "/api/public":
        return send("200 OK", '{"status": "ok"}', [("Access-Control-Allow-Origin", "*")], "application/json")
    if path == "/.git/HEAD":
        return send("200 OK", "ref: refs/heads/main\n", ctype="text/plain")
    if path == "/robots.txt":
        return send("200 OK", "User-agent: *\nDisallow: /admin/\nSitemap: /sitemap.xml\n", ctype="text/plain")
    if path == "/sitemap.xml":
        base = f"http://{environ.get('HTTP_HOST', '127.0.0.1:8081')}"
        urls = "".join(f"<url><loc>{base}{p}</loc></url>" for p in
                       ("/search?q=shoes", "/safe-search?q=shoes", "/go?next=/", "/api/profile", "/api/public"))
        return send("200 OK", f'<?xml version="1.0"?><urlset>{urls}</urlset>', ctype="application/xml")
    return send("404 Not Found", "<html><body>not found</body></html>")


def main() -> None:
    parser = argparse.ArgumentParser(description="Deliberately vulnerable LOCAL practice lab")
    parser.add_argument("--port", type=int, default=8081)
    args = parser.parse_args()
    # Bound to loopback only: the lab must never be reachable from the network.
    with make_server("127.0.0.1", args.port, app) as server:
        print(f"Practice lab on http://127.0.0.1:{args.port}/  (Ctrl+C to stop)")
        print(f"In-scope rule to add in the Scope Manager:  http://127.0.0.1:{args.port}/")
        server.serve_forever()


if __name__ == "__main__":
    main()
