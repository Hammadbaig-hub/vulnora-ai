"""Local VERIFICATION lab: synthetic users, objects, APIs and a database, with a deliberately
VULNERABLE (/v/...) and a SECURE (/s/...) variant of every vulnerability class.

It exists so the automated verifiers can be tested and demonstrated without ever touching
a real website or a real account. Everything is synthetic and simulated:

  * no shell command is ever executed       (the "ping" tool simulates a shell parser),
  * no real file is ever read                (downloads come from an in-memory file system),
  * no network request is ever made          (the "fetch" tool resolves against a fake internet),
  * the SQL database is an in-memory SQLite with synthetic products only.

Endpoints (prefix /v = vulnerable, /s = secure):
  /api/orders/<id>     IDOR / BOLA                 /admin/users          BFLA (vertical)
  /api/account         missing authentication      /api/users/<id>       excessive data exposure
  /search?q=           reflected XSS               /products?category=   SQL injection
  /tools/ping?host=    command injection           /greet?name=          SSTI
  /calc?expr=          code evaluation (RCE)       /fetch?url=           SSRF
  /download?file=      path traversal              /go?next=             open redirect
  /api/profile         CORS                        /account/email        CSRF (GET form, POST change)
  /upload  + /uploads/<name>   file upload         /login                session cookie configuration

Synthetic accounts (cookie lab_session=<value>): alice, bob (users), root-admin (admin).
Start it:  python -m labs.verification_lab      (http://127.0.0.1:8082, loopback only)
"""

from __future__ import annotations

import argparse
import ast
import html
import json
import operator
import posixpath
import re
import secrets
import sqlite3
import threading
from email import message_from_bytes
from email.policy import default as email_policy
from urllib.parse import parse_qs, urlsplit
from wsgiref.simple_server import make_server

LAB_ACCOUNTS: dict[str, dict] = {
    "alice": {"cookie": "lab_session=alice-synthetic-7f3a", "role": "user", "id": 1},
    "bob": {"cookie": "lab_session=bob-synthetic-91c2", "role": "user", "id": 2},
    "root-admin": {"cookie": "lab_session=admin-synthetic-4d8e", "role": "admin", "id": 3},
}
_SESSIONS = {v["cookie"].split("=", 1)[1]: name for name, v in LAB_ACCOUNTS.items()}
USERS = {
    1: {"id": 1, "username": "alice", "email": "alice@lab.example", "role": "user",
        "password_hash": "$2b$12$syntheticsyntheticsyntheticsyntheticsynthetic.", "ssn": "000-00-0001"},
    2: {"id": 2, "username": "bob", "email": "bob@lab.example", "role": "user",
        "password_hash": "$2b$12$syntheticsyntheticsyntheticsyntheticsynthetic/", "ssn": "000-00-0002"},
    3: {"id": 3, "username": "root-admin", "email": "admin@lab.example", "role": "admin",
        "password_hash": "$2b$12$syntheticsyntheticsyntheticsyntheticsyntheticx", "ssn": "000-00-0003"},
}
ORDERS = {101: {"id": 101, "owner": "alice", "item": "Synthetic lamp", "total": 25},
          102: {"id": 102, "owner": "bob", "item": "Synthetic chair", "total": 80}}
VIRTUAL_FS = {
    "/srv/files/public/readme.txt": "Public synthetic readme.",
    "/srv/files/public/manual.txt": "Public synthetic manual.",
    "/srv/files/secret/lab-secret.txt": "LAB-SECRET-FILE: synthetic configuration value",
}
PUBLIC_DIR = "/srv/files/public"
FAKE_INTERNET = {
    "internal.lab.localhost": "LAB-INTERNAL-METADATA instance-id=i-synthetic",
    "cdn.lab.localhost": "public cdn content",
}
ALLOWED_FETCH_HOSTS = {"cdn.lab.localhost"}
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_ARITH = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul}


def _arith(expr: str) -> int | None:
    """Evaluate integer + - * only (a SIMULATION of unsafe evaluation; nothing else can run)."""
    try:
        node = ast.parse(expr.strip(), mode="eval").body
    except SyntaxError:
        return None

    def ev(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, int) and abs(n.value) < 10**9:
            return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in _ARITH:
            return _ARITH[type(n.op)](ev(n.left), ev(n.right))
        raise ValueError("unsupported")

    try:
        return ev(node)
    except (ValueError, TypeError, RecursionError):
        return None


class VerificationLab:
    """WSGI app. Each instance has its own state (uploads, e-mail changes)."""

    def __init__(self) -> None:
        self.uploads: dict[str, tuple[str, bytes]] = {}
        self.emails: dict[str, str] = {name: f"{name}@lab.example" for name in LAB_ACCOUNTS}
        self.requests: list[str] = []
        self._lock = threading.Lock()
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript("""
            CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, hidden INTEGER);
            INSERT INTO products VALUES (1, 'Synthetic lamp', 'home', 0), (2, 'Synthetic chair', 'home', 0),
                                        (3, 'Synthetic pen', 'office', 0), (4, 'Unreleased widget', 'secret', 1);
        """)

    # ----------------------------------------------------------------- helpers
    @staticmethod
    def _user(environ) -> str | None:
        for part in environ.get("HTTP_COOKIE", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "lab_session" and value in _SESSIONS:
                return _SESSIONS[value]
        return None

    @staticmethod
    def _body(environ) -> bytes:
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        return environ["wsgi.input"].read(min(length, 1_000_000)) if length > 0 else b""

    def _form(self, environ) -> dict[str, str]:
        raw = self._body(environ)
        ctype = environ.get("CONTENT_TYPE", "")
        if ctype.startswith("multipart/form-data"):
            msg = message_from_bytes(f"Content-Type: {ctype}\r\n\r\n".encode() + raw, policy=email_policy)
            out: dict = {}
            for part in msg.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if not name:
                    continue
                filename = part.get_filename()
                payload = part.get_payload(decode=True) or b""
                out[name] = (filename, payload, part.get_content_type()) if filename else payload.decode("utf-8", "replace")
            return out
        return {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True).items()}

    # --------------------------------------------------------------------- app
    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "/") or "/"
        method = environ.get("REQUEST_METHOD", "GET").upper()
        query = {k: v[0] for k, v in parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True).items()}
        with self._lock:
            self.requests.append(f"{method} {path}")

        def send(status: str, body: str | bytes, headers: list[tuple[str, str]] | None = None,
                 ctype: str = "text/html; charset=utf-8"):
            data = body if isinstance(body, bytes) else body.encode()
            start_response(status, [("Content-Type", ctype), *(headers or [])])
            return [data]

        def js(data, status="200 OK", headers=None):
            return send(status, json.dumps(data), headers, "application/json")

        if method not in ("GET", "HEAD", "OPTIONS", "POST"):
            return send("405 Method Not Allowed", "method not allowed", ctype="text/plain")
        if path == "/":
            return send("200 OK", self._index())
        if path == "/sitemap.xml":
            host = environ.get("HTTP_HOST", "127.0.0.1:8082")
            locs = "".join(f"<url><loc>http://{host}{p}</loc></url>" for p in sample_paths())
            return send("200 OK", f'<?xml version="1.0"?><urlset>{locs}</urlset>', ctype="application/xml")
        match = re.match(r"^/(v|s)(/.*)$", path)
        if not match:
            return send("404 Not Found", "not found", ctype="text/plain")
        secure, route = match.group(1) == "s", match.group(2)
        user = self._user(environ)
        handler = self._route(route)
        if handler is None:
            return send("404 Not Found", "not found", ctype="text/plain")
        return handler(secure=secure, route=route, method=method, query=query, user=user, environ=environ,
                       send=send, js=js)

    def _route(self, route: str):
        table = [
            (r"^/api/orders/\d+$", self.orders), (r"^/admin/users/?$", self.admin_users),
            (r"^/api/account$", self.account), (r"^/api/users/\d+$", self.users),
            (r"^/search$", self.search), (r"^/products$", self.products), (r"^/tools/ping$", self.ping),
            (r"^/greet$", self.greet), (r"^/calc$", self.calc), (r"^/fetch$", self.fetch),
            (r"^/download$", self.download), (r"^/go$", self.go), (r"^/api/profile$", self.profile),
            (r"^/account/email$", self.change_email), (r"^/upload$", self.upload),
            (r"^/uploads/[A-Za-z0-9._-]+$", self.uploaded), (r"^/login$", self.login),
        ]
        return next((h for pattern, h in table if re.match(pattern, route)), None)

    @staticmethod
    def _index() -> str:
        links = "".join(f'<li><a href="{p}">{html.escape(p)}</a></li>' for p in sample_paths())
        return f"<html><head><title>Vulnora verification lab</title></head><body><h1>Verification lab</h1>" \
               f"<p>Synthetic, local only.</p><ul>{links}</ul></body></html>"

    # --------------------------------------------------------- access control
    def orders(self, *, secure, route, user, js, **_):
        if user is None:
            return js({"error": "login required"}, "401 Unauthorized")
        order = ORDERS.get(int(route.rsplit("/", 1)[1]))
        if order is None or (secure and order["owner"] != user and LAB_ACCOUNTS[user]["role"] != "admin"):
            return js({"error": "not found"}, "404 Not Found")
        return js(order)

    def admin_users(self, *, secure, user, js, **_):
        if user is None:
            return js({"error": "login required"}, "401 Unauthorized")
        if secure and LAB_ACCOUNTS[user]["role"] != "admin":
            return js({"error": "forbidden"}, "403 Forbidden")
        return js({"title": "User management", "users": [{"id": u["id"], "username": u["username"],
                                                          "role": u["role"]} for u in USERS.values()]})

    def account(self, *, secure, user, js, **_):
        if user is None:
            if secure:
                return js({"error": "login required"}, "401 Unauthorized")
            user = "alice"          # vulnerable: falls back to a default account
        u = USERS[LAB_ACCOUNTS[user]["id"]]
        return js({"username": u["username"], "email": self.emails[user], "plan": "free"})

    def users(self, *, secure, route, user, js, **_):
        if user is None:
            return js({"error": "login required"}, "401 Unauthorized")
        u = USERS.get(int(route.rsplit("/", 1)[1]))
        if u is None:
            return js({"error": "not found"}, "404 Not Found")
        if secure:
            if u["username"] != user and LAB_ACCOUNTS[user]["role"] != "admin":
                return js({"error": "not found"}, "404 Not Found")
            return js({"id": u["id"], "username": u["username"]})
        return js(u)                 # vulnerable: other users' records incl. hash and SSN

    # -------------------------------------------------------------- injection
    def search(self, *, secure, query, send, **_):
        term = query.get("q", "")
        if secure:
            return send("200 OK", f"<html><body><h1>Results for {html.escape(term, quote=True)}</h1></body></html>",
                        [("Content-Security-Policy", "default-src 'self'"), ("X-Content-Type-Options", "nosniff")])
        return send("200 OK", f"<html><body><h1>Results for {term}</h1></body></html>")

    def products(self, *, secure, query, send, js, **_):
        category = query.get("category", "home")
        try:
            if secure:
                rows = self.db.execute("SELECT name FROM products WHERE hidden = 0 AND category = ?",
                                       (category,)).fetchall()
            else:
                rows = self.db.execute(
                    f"SELECT name FROM products WHERE hidden = 0 AND category = '{category}'").fetchall()
        except sqlite3.Error as exc:
            if secure:
                return js({"error": "bad request"}, "400 Bad Request")
            return send("500 Internal Server Error", f"sqlite3.OperationalError: {exc}", ctype="text/plain")
        return js({"category": category, "count": len(rows), "items": [r[0] for r in rows]})

    def ping(self, *, secure, query, send, **_):
        host = query.get("host", "")
        if secure:
            if not _HOST_RE.match(host):
                return send("400 Bad Request", "invalid host", ctype="text/plain")
            return send("200 OK", f"PING {host}: 1 packet transmitted, 1 received (simulated)", ctype="text/plain")
        # SIMULATED shell: splits on ; && | and "runs" only the harmless built-in `echo`.
        parts = re.split(r";|&&|\|\|?", host)
        output = [f"PING {parts[0].strip()}: 1 packet transmitted, 1 received (simulated)"]
        for extra in parts[1:]:
            words = extra.strip().split(" ", 1)
            if words and words[0] == "echo":
                output.append(words[1] if len(words) > 1 else "")
            elif words and words[0]:
                output.append(f"sh: 1: {words[0][:40]}: not found")
        return send("200 OK", "\n".join(output), ctype="text/plain")

    def greet(self, *, secure, query, send, **_):
        name = query.get("name", "guest")
        if secure:
            return send("200 OK", f"<html><body>Hello {html.escape(name)}</body></html>")
        # SIMULATED template engine: evaluates {{ integer arithmetic }} only.
        rendered = re.sub(r"\{\{(.{1,40}?)\}\}", lambda m: str(_arith(m.group(1)) if _arith(m.group(1)) is not None
                                                             else m.group(0)), name)
        return send("200 OK", f"<html><body>Hello {html.escape(rendered)}</body></html>")

    def calc(self, *, secure, query, js, **_):
        expr = query.get("expr", "1+1")
        if secure:
            return js({"expression": expr, "note": "expressions are not evaluated on the server"})
        return js({"expression": expr, "result": _arith(expr)})   # SIMULATED eval()

    # ------------------------------------------------------------------ server
    def fetch(self, *, secure, query, send, **_):
        url = query.get("url", "")
        host = (urlsplit(url).hostname or "").lower()
        if secure and host not in ALLOWED_FETCH_HOSTS:
            return send("400 Bad Request", "destination not allowed", ctype="text/plain")
        content = FAKE_INTERNET.get(host)          # fake internet: never a real request
        if content is None:
            return send("502 Bad Gateway", "fetch failed: Name or service not known", ctype="text/plain")
        return send("200 OK", content, ctype="text/plain")

    def download(self, *, secure, query, send, **_):
        name = query.get("file", "readme.txt")
        if secure:
            base = posixpath.basename(name)
            path = posixpath.join(PUBLIC_DIR, base)
            if base != name or path not in VIRTUAL_FS:
                return send("404 Not Found", "file not found", ctype="text/plain")
        else:
            path = posixpath.normpath(posixpath.join(PUBLIC_DIR, name))
        content = VIRTUAL_FS.get(path)
        if content is None:
            return send("404 Not Found", f"No such file or directory: {html.escape(name)}", ctype="text/plain")
        return send("200 OK", content, ctype="text/plain")

    def upload(self, *, secure, method, environ, send, js, user, **_):
        if method != "POST":
            return send("200 OK", '<html><body><form method="post" enctype="multipart/form-data">'
                                  '<input type="file" name="file"></form></body></html>')
        if user is None:
            return js({"error": "login required"}, "401 Unauthorized")
        form = self._form(environ)
        item = form.get("file")
        if not isinstance(item, tuple):
            return js({"error": "no file"}, "400 Bad Request")
        filename, payload, ctype = item
        ext = posixpath.splitext(filename or "")[1].lower()
        if secure:
            if ext not in {".png", ".jpg", ".pdf", ".txt"}:
                return js({"error": "file type not allowed"}, "415 Unsupported Media Type")
            stored = secrets.token_hex(8) + ext
        else:
            stored = posixpath.basename(filename or "upload.bin")
        self.uploads[stored] = (ext, payload[:200_000])
        return js({"stored": stored, "url": f"/{'s' if secure else 'v'}/uploads/{stored}"})

    def uploaded(self, *, secure, route, send, **_):
        item = self.uploads.get(route.rsplit("/", 1)[1])
        if item is None:
            return send("404 Not Found", "not found", ctype="text/plain")
        ext, payload = item
        if secure:
            return send("200 OK", payload, [("Content-Disposition", "attachment"),
                                            ("X-Content-Type-Options", "nosniff")], "application/octet-stream")
        ctype = {".html": "text/html", ".htm": "text/html", ".svg": "image/svg+xml"}.get(ext, "text/plain")
        return send("200 OK", payload, ctype=ctype)

    # ---------------------------------------------------------------- web/api
    def go(self, *, secure, query, send, **_):
        target = query.get("next", "/")
        if secure and (not target.startswith("/") or target.startswith("//") or "\\" in target):
            target = "/"
        return send("302 Found", "", [("Location", target)])

    def profile(self, *, secure, environ, js, user, **_):
        origin = environ.get("HTTP_ORIGIN")
        headers = []
        if origin and not secure:
            headers = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
        elif origin and origin == "https://app.lab.localhost":
            headers = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
        return js({"user": user or "anonymous", "plan": "free"}, headers=headers)

    def change_email(self, *, secure, method, environ, user, send, js, **_):
        token = f"csrf-{user}-synthetic" if user else ""
        if method != "POST":
            hidden = f'<input type="hidden" name="csrf_token" value="{token}">' if secure else ""
            return send("200 OK", f'<html><body><form method="post" action="email">{hidden}'
                                  '<input name="email"><button>Change e-mail</button></form></body></html>')
        if user is None:
            return js({"error": "login required"}, "401 Unauthorized")
        form = self._form(environ)
        if secure and form.get("csrf_token") != token:
            return js({"error": "invalid CSRF token"}, "403 Forbidden")
        self.emails[user] = str(form.get("email", ""))[:200]
        return js({"status": "updated", "email": self.emails[user]})

    def login(self, *, secure, send, **_):
        cookie = "lab_session=anonymous-synthetic; Path=/"
        if secure:
            cookie += "; Secure; HttpOnly; SameSite=Strict"
        return send("200 OK", '<html><body><form method="post"><input name="user">'
                              '<input type="password" name="password"></form></body></html>',
                    [("Set-Cookie", cookie)])


def sample_paths() -> list[str]:
    paths = []
    for variant in ("v", "s"):
        paths += [f"/{variant}{p}" for p in (
            "/api/orders/101", "/admin/users", "/api/account", "/api/users/1", "/search?q=lamp",
            "/products?category=home", "/tools/ping?host=127.0.0.1", "/greet?name=guest", "/calc?expr=1%2B1",
            "/fetch?url=https%3A%2F%2Fcdn.lab.localhost%2Fa.png", "/download?file=readme.txt", "/go?next=%2F",
            "/api/profile", "/account/email", "/upload", "/login")]
    return paths


# A single shared instance for `python -m labs.verification_lab`; tests create their own.
app = VerificationLab()


def main() -> None:
    parser = argparse.ArgumentParser(description="Synthetic LOCAL verification lab (vulnerable + secure variants)")
    parser.add_argument("--port", type=int, default=8082)
    args = parser.parse_args()
    with make_server("127.0.0.1", args.port, app) as server:   # loopback only
        print(f"Verification lab on http://127.0.0.1:{args.port}/  (Ctrl+C to stop)")
        print(f"In-scope rule:  http://127.0.0.1:{args.port}/   Allowed methods: GET,HEAD,OPTIONS,POST")
        server.serve_forever()


if __name__ == "__main__":
    main()
