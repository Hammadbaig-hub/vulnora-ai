"""Version 6: network gate, program archive/description, scope import preview/history,
asset inventory import/export/exclude, extra scope-matching cases."""

import csv
import io
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from database.models import Program, ScopeImport
from scope_manager.rules import evaluate, make_rule


class NoNetwork:
    """Transport that fails the test if anything tries to send a request."""

    def __init__(self):
        self.requests = []

    def handler(self, request):
        self.requests.append(str(request.url))
        raise AssertionError(f"unexpected network request to {request.url}")


@pytest.fixture
def guard_net():
    return NoNetwork()


@pytest.fixture
def client(database, tmp_path, guard_net):
    app = create_app(database=database, http_transport=httpx.MockTransport(guard_net.handler),
                     evidence_dir=tmp_path / "ev")
    with TestClient(app) as c:
        yield c


def program(client, name="Acme", rules="*.acme.test\n!admin.acme.test\n!/logout", **extra):
    pid = client.post("/api/programs", json={"name": name, **extra}).json()["id"]
    if rules:
        client.post(f"/api/programs/{pid}/scope/import", json={"content": rules})
    return pid


# ------------------------------------------------------------- network gate
def test_network_features_default_off():
    assert Settings(_env_file=None).network_features_default is False


def test_network_off_blocks_everything_that_sends_traffic(network_off, database, tmp_path, guard_net):
    app = create_app(database=database, http_transport=httpx.MockTransport(guard_net.handler),
                     evidence_dir=tmp_path / "ev")
    with TestClient(app) as c:
        pid = program(c)
        assert c.get("/api/scope/status").json()["network_features"] is False
        res = c.post(f"/api/programs/{pid}/recon", json={})
        assert res.status_code == 409 and "Network features are disabled" in res.json()["detail"]
        res = c.post(f"/api/programs/{pid}/checks", json={"checks": ["headers"], "confirm_authorized": True})
        assert res.status_code == 409
        # Enforcement itself (not only the API) blocks traffic:
        decision = app.state.enforcer.check(pid, "https://app.acme.test/", actor="test")
        assert not decision.allowed and "network features are disabled" in decision.reason
        # The manual "would this be allowed?" test still answers (it sends nothing).
        assert c.post(f"/api/programs/{pid}/scope/check", json={"target": "https://app.acme.test/"}).json()["allowed"]
        # Turning it on is explicit and audited.
        assert c.post("/api/scope/network", json={"enabled": True, "reason": "lab"}).json()["network_features"]
        assert c.get("/api/audit", params={"action": "scope.network"}).json()[0]["action"] == "scope.network_enabled"
        assert app.state.enforcer.check(pid, "https://app.acme.test/", actor="test").allowed
        c.post("/api/scope/network", json={"enabled": False})
        assert not app.state.enforcer.check(pid, "https://app.acme.test/", actor="test").allowed
    assert guard_net.requests == []


# ----------------------------------------------------------------- programs
def test_description_and_archive(client):
    pid = program(client, description="Main web app program")
    assert client.get(f"/api/programs/{pid}").json()["description"] == "Main web app program"
    client.patch(f"/api/programs/{pid}", json={"description": "Updated"})
    assert client.get(f"/api/programs/{pid}").json()["description"] == "Updated"

    archived = client.post(f"/api/programs/{pid}/archive").json()
    assert archived["archived"] is True and archived["is_active"] is False
    assert client.get("/api/programs").json() == []
    assert [p["id"] for p in client.get("/api/programs", params={"include_archived": True}).json()] == [pid]
    assert client.post(f"/api/programs/{pid}/recon", json={}).status_code == 409
    assert client.patch(f"/api/programs/{pid}", json={"is_active": True}).status_code == 409
    decision = client.app.state.enforcer.check(pid, "https://app.acme.test/")
    assert not decision.allowed and decision.reason == "program is archived"

    restored = client.post(f"/api/programs/{pid}/unarchive").json()
    assert restored["archived"] is False and restored["is_active"] is False      # stays inactive
    assert client.patch(f"/api/programs/{pid}", json={"is_active": True}).json()["is_active"] is True
    actions = [e["action"] for e in client.get("/api/audit", params={"action": "program."}).json()]
    assert "program.archived" in actions and "program.unarchived" in actions
    assert client.post("/api/programs/999/archive").status_code == 404


def test_dashboard_counts_active_and_archived(client):
    a = program(client, "Alpha")
    program(client, "Beta")
    client.post(f"/api/programs/{a}/archive")
    s = client.get("/api/dashboard").json()["stats"]
    assert (s["programs"], s["active_programs"], s["archived_programs"]) == (2, 1, 1)


# ------------------------------------------------------------- scope import
def test_scope_import_preview_saves_nothing(client, database):
    pid = program(client, rules="")
    res = client.post(f"/api/programs/{pid}/scope/import",
                      json={"content": "*.acme.test\n!admin.acme.test\nnot a host!\nhttp://", "dry_run": True}).json()
    assert res["dry_run"] is True and res["added"] == [] and len(res["preview"]) == 3
    assert any("single-label" in w for w in res["warnings"]) and any("http://" in w for w in res["warnings"])
    assert client.get(f"/api/programs/{pid}/scope").json() == []
    with database.session() as db:
        assert db.query(ScopeImport).count() == 0


def test_scope_import_keeps_original_data(client):
    pid = program(client, rules="")
    raw = "In scope:\n*.acme.test  main apps\nOut of scope:\nadmin.acme.test\n"
    res = client.post(f"/api/programs/{pid}/scope/import", json={"content": raw, "source_name": "policy.txt"}).json()
    assert len(res["added"]) == 2 and res["import_id"]
    again = client.post(f"/api/programs/{pid}/scope/import", json={"content": raw, "dry_run": True}).json()
    assert all(p["exists"] for p in again["preview"])
    history = client.get(f"/api/programs/{pid}/scope/imports").json()
    assert history[0]["source_name"] == "policy.txt" and history[0]["added"] == 2
    detail = client.get(f"/api/programs/{pid}/scope/imports/{res['import_id']}").json()
    assert detail["raw_content"] == raw
    other = program(client, "Other", rules="")
    assert client.get(f"/api/programs/{other}/scope/imports/{res['import_id']}").status_code == 404


def test_scope_import_errors(client):
    pid = program(client, rules="")
    res = client.post(f"/api/programs/{pid}/scope/import", json={"content": "{not json", "format": "json"})
    assert res.status_code == 422 and "invalid JSON" in res.json()["detail"]
    res = client.post(f"/api/programs/{pid}/scope/import", json={"content": "target,type\na.test,x", "format": "csv"})
    assert res.status_code == 422 and "scope column" in res.json()["detail"]


def test_bugcrowd_csv_and_json(client):
    pid = program(client, rules="")
    csv_scope = "Target,In Scope,Type,Notes\n*.acme.test,yes,,apps\nblog.acme.test,no,,third party\n"
    res = client.post(f"/api/programs/{pid}/scope/import", json={"content": csv_scope}).json()
    assert res["format"] == "csv" and len(res["added"]) == 2
    bc = {"in_scope": [{"target": "api.acme.test", "type": "domain"}], "out_of_scope": ["api.acme.test/internal"]}
    res = client.post(f"/api/programs/{pid}/scope/import", json={"content": json.dumps(bc)}).json()
    assert res["format"] == "json" and len(res["added"]) == 2
    check = lambda t: client.post(f"/api/programs/{pid}/scope/check", json={"target": t}).json()["allowed"]  # noqa
    assert check("https://x.acme.test/") and not check("https://blog.acme.test/")
    assert not check("https://api.acme.test/internal/users") and check("https://api.acme.test/v1")


@pytest.mark.parametrize("target,allowed", [
    ("https://APP.ACME.TEST./", True),                  # case + trailing dot normalised
    ("https://acme.test/", False),                      # wildcard does not cover the apex
    ("https://deep.sub.acme.test/x", True),             # wildcard covers deeper subdomains
    ("https://admin.acme.test/", False),                # exact exclusion
    ("https://ADMIN.acme.test:8443/", False),           # exclusion wins on any port / case
    ("https://app.acme.test/LOGOUT", False),            # path exclusion is case-insensitive
    ("https://app.acme.test/logout-help", True),        # path segments, not prefixes
    ("https://app.acme.test.evil.test/", False),        # suffix trick
    ("https://evil.test@app.acme.test/", False),        # credentials in URL are refused
    ("https://app.acme.test:8443/", False),             # non-standard port needs a url rule
    ("ftp://app.acme.test/", False),                    # only http(s)
    ("https://app.acme.test/%2e%2e/logout", False),     # encoded traversal into an excluded path
])
def test_scope_matching_cases(target, allowed):
    rules = [make_rule("in_scope", "wildcard", "*.acme.test"), make_rule("out_of_scope", "domain", "admin.acme.test"),
             make_rule("out_of_scope", "path", "/logout")]
    assert evaluate(target, rules).allowed is allowed, evaluate(target, rules)


# ---------------------------------------------------------- asset inventory
def test_asset_import_text_csv_json_dedupe_and_scope(client, guard_net):
    pid = program(client)
    res = client.post(f"/api/programs/{pid}/assets/import", json={
        "content": "app.acme.test\nhttps://api.acme.test/v1/users?id=1\nadmin.acme.test\nbad..host\napp.acme.test",
        "source_label": "subs-2026"}).json()
    assert (res["assets_created"], res["in_scope"], res["out_of_scope"]) == (3, 3, 1)
    assert res["endpoints_created"] == 1 and any("row 4" in e for e in res["errors"])

    csv_data = "host,url,title,technologies,status\napp.acme.test,https://app.acme.test/login,Login,nginx;PHP/8.1,200\n"
    res = client.post(f"/api/programs/{pid}/assets/import", json={"content": csv_data, "source_label": "httpx"}).json()
    assert res["format"] == "csv" and res["assets_updated"] == 1 and res["assets_created"] == 0

    js = json.dumps({"assets": [{"host": "cdn.acme.test", "title": "CDN"}, "app.acme.test"]})
    res = client.post(f"/api/programs/{pid}/assets/import", json={"content": js, "source_label": "json"}).json()
    assert res["assets_created"] == 1 and res["assets_unchanged"] == 1

    assets = {a["host"]: a for a in client.get(f"/api/programs/{pid}/assets").json()}
    app = assets["app.acme.test"]
    assert app["title"] == "Login" and "PHP/8.1" in app["technologies"] and app["http_status"] == 200
    assert app["verification_status"] == "unverified" and "import:subs-2026" in app["source"]
    assert [h["source"] for h in app["history"]] == ["import:subs-2026", "import:httpx"]
    assert app["history"][1]["changes"]["title"] == [None, "Login"]
    assert assets["admin.acme.test"]["in_scope"] is False
    endpoints = client.get(f"/api/programs/{pid}/endpoints").json()
    assert {e["category"] for e in endpoints["items"]} >= {"login"}
    assert guard_net.requests == []                               # importing never sends traffic
    assert client.get("/api/audit", params={"action": "assets.imported"}).json()[0]["details"]["assets_created"] == 1


def test_asset_import_rejects_garbage(client):
    pid = program(client)
    for body in ({"content": "{bad"}, {"content": "a,b\n1,2", "format": "csv"}, {"content": "###"}):
        assert client.post(f"/api/programs/{pid}/assets/import", json=body).status_code == 422
    assert client.post(f"/api/programs/{pid}/assets/import",
                       json={"content": "a.acme.test", "source_label": "bad label;"}).status_code == 422
    assert client.post("/api/programs/999/assets/import", json={"content": "a.acme.test"}).status_code == 404


def test_asset_pagination_filters_export(client):
    pid = program(client)
    client.post(f"/api/programs/{pid}/assets/import",
                json={"content": "\n".join(f"h{i}.acme.test" for i in range(7)) + "\nadmin.acme.test"})
    client.post(f"/api/programs/{pid}/assets/import",
                json={"content": 'host,title\nh0.acme.test,"=HYPERLINK(""http://evil"")"', "format": "csv"})
    res = client.get(f"/api/programs/{pid}/assets", params={"limit": 3, "offset": 3, "in_scope": True})
    assert res.headers["x-total-count"] == "7" and len(res.json()) == 3
    assert len(client.get(f"/api/programs/{pid}/assets", params={"search": "h1"}).json()) == 1
    assert len(client.get(f"/api/programs/{pid}/assets", params={"verification": "unverified"}).json()) == 8
    export = client.get(f"/api/programs/{pid}/assets/export")
    rows = list(csv.reader(io.StringIO(export.text)))
    assert rows[0][0] == "host" and len(rows) == 9 and "attachment" in export.headers["content-disposition"]
    h0 = next(r for r in rows if r[0] == "h0.acme.test")
    assert h0[7].startswith("'=HYPERLINK")                         # spreadsheet formula neutralised


def test_exclude_asset_is_enforced(client):
    pid = program(client)
    client.post(f"/api/programs/{pid}/assets/import", json={"content": "shop.acme.test"})
    asset = client.get(f"/api/programs/{pid}/assets").json()[0]
    res = client.post(f"/api/programs/{pid}/assets/{asset['id']}/exclude").json()
    assert res["in_scope"] is False and res["history"][-1]["changes"]["in_scope"] == [True, False]
    rules = client.get(f"/api/programs/{pid}/scope").json()
    assert any(r["rule_type"] == "out_of_scope" and r["value"] == "shop.acme.test" for r in rules)
    assert not client.app.state.enforcer.check(pid, "https://shop.acme.test/").allowed
    other = program(client, "Other")
    assert client.post(f"/api/programs/{other}/assets/{asset['id']}/exclude").status_code == 404


def test_programs_are_isolated(client):
    a, b = program(client, "Alpha"), program(client, "Beta", rules="*.other.test")
    client.post(f"/api/programs/{a}/assets/import", json={"content": "app.acme.test"})
    assert client.get(f"/api/programs/{b}/assets").json() == []
    fa = client.post(f"/api/programs/{a}/findings", json={"title": "XSS a", "category": "xss",
                                                           "affected_url": "https://app.acme.test/"}).json()
    # B's scope does not cover A's hosts
    assert client.post(f"/api/programs/{b}/findings", json={"title": "XSS b", "category": "xss",
                                                            "affected_url": "https://app.acme.test/"}).status_code == 422
    assert client.get("/api/findings", params={"program_id": b}).json()["total"] == 0
    assert client.get("/api/audit", params={"program_id": b, "action": "finding."}).json() == []
    assert client.get("/api/findings", params={"program_id": a}).json()["items"][0]["id"] == fa["id"]


def test_audit_never_stores_secrets(client):
    pid = program(client)
    client.app.state.enforcer.check(pid, "https://app.acme.test/reset?token=SUPERSECRET123&email=v@acme.test")
    client.post(f"/api/programs/{pid}/scope/check",
                json={"target": "https://app.acme.test/?api_key=sk-abcdefghijklmnopqrstuvwxyz"})
    dump = json.dumps(client.get("/api/audit", params={"limit": 500}).json())
    for secret in ("SUPERSECRET123", "v@acme.test", "sk-abcdefghijklmnop"):
        assert secret not in dump, secret
    client.app.state.enforcer.set_network_enabled(True, reason="password=hunter2hunter2")
    assert "hunter2hunter2" not in json.dumps(client.get("/api/audit", params={"limit": 5}).json())


def test_json_log_formatter():
    import logging

    from backend.logging_config import make_formatter
    record = logging.LogRecord("bughunter.test", logging.INFO, __file__, 1, "hello %s", ("world",), None)
    line = json.loads(make_formatter("json").format(record))
    assert line["message"] == "hello world" and line["level"] == "INFO" and line["logger"] == "bughunter.test"


def test_program_row_defaults(database):
    with database.session() as db:
        p = Program(name="X", platform="custom")
        db.add(p)
        db.flush()
        assert p.archived is False and p.description is None
