"""Phase 3: recon engine end-to-end against a fake internet."""

import httpx
import pytest
from sqlalchemy import select

from database.models import Asset, AuditLog, Endpoint, Program, Scan, ScopeRule
from reconnaissance.engine import ReconEngine
from scope_manager.enforcer import ScopeEnforcer
from tests.fake_internet import FakeInternet

ALLOWED_TO_CONTACT = {"crt.sh", "web.archive.org", "app.acme.test", "api.acme.test", "dev.acme.test", "mail.acme.test"}


class NoSubfinder:
    def available(self):
        return False


@pytest.fixture
def program_id(database):
    with database.session() as db:
        program = Program(name="Acme", platform="custom", max_requests_per_second=1000,
                          extra_headers={"X-Bug-Bounty": "tester"})
        program.scope_rules += [
            ScopeRule(rule_type="in_scope", target_type="wildcard", value="*.acme.test"),
            ScopeRule(rule_type="out_of_scope", target_type="domain", value="admin.acme.test"),
            ScopeRule(rule_type="out_of_scope", target_type="path", value="/logout"),
        ]
        db.add(program)
        db.flush()
        return program.id


@pytest.fixture
def internet():
    return FakeInternet()


@pytest.fixture
def engine(database, internet):
    enforcer = ScopeEnforcer(database, global_max_rps=1000)
    return ReconEngine(database, enforcer, transport=internet.transport(), adapters={"subfinder": NoSubfinder()})


def start(database, program_id, **options):
    with database.session() as db:
        scan = Scan(program_id=program_id, scan_type="recon", options=options)
        db.add(scan)
        db.flush()
        return scan.id


def test_full_recon_never_contacts_out_of_scope(database, engine, internet, program_id):
    scan_id = start(database, program_id)
    engine.run(scan_id)

    with database.session() as db:
        scan = db.get(Scan, scan_id)
        assets = {a.host: a for a in db.scalars(select(Asset))}
        endpoints = {e.url: e for e in db.scalars(select(Endpoint))}
        audit_targets = [a.target or "" for a in db.scalars(select(AuditLog))]

    # --- the most important assertions: safety -------------------------------
    assert internet.hosts_contacted() <= ALLOWED_TO_CONTACT, internet.hosts_contacted()
    assert not any("admin.acme.test" in u for u in internet.requests)
    assert not any(u.endswith("/logout") for u in internet.requests)
    assert not any("google.com" in u for u in internet.requests)
    assert scan.status == "completed", scan.summary

    # --- discovery results ------------------------------------------------------
    assert assets["admin.acme.test"].in_scope is False           # recorded, never probed
    assert assets["admin.acme.test"].is_live is None
    assert "acme.test.evil.test" not in assets                      # filtered at source
    app = assets["app.acme.test"]
    assert app.is_live and app.http_status == 200 and app.title == "Acme Portal"
    assert app.web_server == "nginx/1.25.3"
    assert {"nginx 1.25.3", "PHP", "Next.js", "jQuery"} <= set(app.technologies)
    assert assets["dev.acme.test"].url == "http://dev.acme.test"   # https failed, http worked
    assert assets["mail.acme.test"].is_live is False

    assert endpoints["https://app.acme.test/swagger.json"].category == "api_doc"
    assert endpoints["https://app.acme.test/login"].category == "login"
    assert endpoints["https://app.acme.test/register"].category == "register"
    assert endpoints["https://app.acme.test/robots.txt"].category == "robots"
    assert "https://app.acme.test/admin-panel/" in endpoints        # from robots.txt
    assert "https://app.acme.test/about" in endpoints               # from sitemap
    assert "https://app.acme.test/logo.png" not in endpoints        # static noise filtered
    assert endpoints["https://admin.acme.test/secret"].in_scope is False  # from wayback, flagged
    assert "https://admin.acme.test/hidden" not in endpoints        # sitemap entry out of scope: dropped
    assert not any("/logout" in u for u, e in endpoints.items() if e.in_scope)

    # Catch-all site must not produce fake swagger/robots hits.
    assert not any(e.host == "dev.acme.test" and e.category == "api_doc" for e in endpoints.values())
    # Redirect to out-of-scope host noted but not followed.
    assert any("api.acme.test" in t for t in audit_targets)

    stats = scan.stats
    assert stats["hosts_probed"] == 4 and stats["live_hosts"] == 3


def test_program_headers_sent(database, engine, internet, program_id):
    seen = []
    original = internet.handler

    def spy(request):
        if request.url.host.endswith("acme.test"):
            seen.append(request.headers.get("x-bug-bounty"))
        return original(request)

    internet.handler = spy
    engine.transport = internet.transport()
    engine.run(start(database, program_id, common_paths=False))
    assert seen and all(v == "tester" for v in seen)


def test_passive_only_sends_nothing_to_targets(database, engine, internet, program_id):
    engine.run(start(database, program_id, active=False))
    assert internet.hosts_contacted() == {"crt.sh", "web.archive.org"}


def test_emergency_stop_mid_scan_halts(database, engine, internet, program_id):
    engine.enforcer.set_emergency_stop(True)
    scan_id = start(database, program_id)
    engine.run(scan_id)
    with database.session() as db:
        scan = db.get(Scan, scan_id)
    assert scan.status == "stopped" and "Emergency stop" in scan.summary
    assert internet.requests == []   # not even passive lookups


def test_scope_change_mid_scan_halts(database, engine, internet, program_id):
    """If the rules change while probing, the guard (which reads live rules) halts the scan."""
    original = internet.handler

    def handler(request):
        if request.url.host == "app.acme.test" and request.url.path == "/robots.txt":
            with database.session() as db:  # user deactivates the program mid-scan
                db.get(Program, program_id).is_active = False
        return original(request)

    internet.handler = handler
    engine.transport = internet.transport()
    scan_id = start(database, program_id, workers=1)
    engine.run(scan_id)
    with database.session() as db:
        scan = db.get(Scan, scan_id)
    assert scan.status == "stopped" and "program is inactive" in scan.summary
    after = internet.requests[internet.requests.index("https://app.acme.test/robots.txt") + 1:]
    assert not any("acme.test" in u for u in after)


def test_request_budget_stops_scan(database, engine, internet, program_id):
    scan_id = start(database, program_id, max_requests=3, workers=1)
    engine.run(scan_id)
    with database.session() as db:
        scan = db.get(Scan, scan_id)
    target_requests = [u for u in internet.requests if httpx.URL(u).host.endswith("acme.test")]
    assert len(target_requests) <= 3
    assert scan.status == "stopped" and "budget" in scan.summary


def test_user_stop(database, engine, internet, program_id):
    scan_id = start(database, program_id)
    engine.request_stop(scan_id)
    engine.run(scan_id)
    with database.session() as db:
        assert db.get(Scan, scan_id).status == "stopped"
    assert not any("acme.test" in u for u in internet.requests if "crt.sh" not in u and "archive" not in u)


def test_passive_source_errors_do_not_crash(database, program_id):
    import httpx

    def broken(request):
        raise httpx.ConnectError("offline", request=request)

    engine = ReconEngine(database, ScopeEnforcer(database, 1000), transport=httpx.MockTransport(broken),
                         adapters={"subfinder": NoSubfinder()})
    scan_id = start(database, program_id)
    engine.run(scan_id)
    with database.session() as db:
        scan = db.get(Scan, scan_id)
    assert scan.status == "completed"
    assert any("crt.sh failed" in e for e in scan.stats["errors"])


def test_url_rule_with_port_is_probed_on_that_port(database, internet):
    import httpx as _httpx

    seen = []

    def handler(request):
        seen.append(str(request.url))
        return _httpx.Response(200, text="<title>Local</title>", headers={"content-type": "text/html"})

    with database.session() as db:
        program = Program(name="Local", platform="custom", max_requests_per_second=1000)
        program.scope_rules.append(ScopeRule(rule_type="in_scope", target_type="url", value="http://127.0.0.1:8765/"))
        db.add(program)
        db.flush()
        pid = program.id
    engine = ReconEngine(database, ScopeEnforcer(database, 1000), transport=_httpx.MockTransport(handler),
                         adapters={"subfinder": NoSubfinder()})
    engine.run(start(database, pid, common_paths=False))
    assert seen == ["http://127.0.0.1:8765/"]          # no port 80/443 attempts, no passive lookups
    with database.session() as db:
        asset = db.scalar(select(Asset).where(Asset.program_id == pid))
    assert asset.is_live and asset.url == "http://127.0.0.1:8765" and asset.title == "Local"
