"""Phase 3: recon API."""

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from database.models import Program
from tests.fake_internet import FakeInternet


@pytest.fixture
def internet():
    return FakeInternet()


@pytest.fixture
def client(database, internet):
    app = create_app(database=database, http_transport=internet.transport())
    with TestClient(app) as test_client:
        app.state.recon_engine.adapters = {}  # no subfinder in tests
        yield test_client


@pytest.fixture
def pid(client, database):
    program_id = client.post("/api/programs", json={"name": "Acme"}).json()["id"]
    with database.session() as db:  # speed up tests: lift the rate limit
        db.get(Program, program_id).max_requests_per_second = 1000
    client.app.state.enforcer.global_max_rps = 1000
    return program_id


def test_recon_refused_without_scope(client, pid):
    res = client.post(f"/api/programs/{pid}/recon", json={})
    assert res.status_code == 409 and "no in-scope" in res.json()["detail"]


def test_recon_refused_during_emergency_stop(client, pid):
    client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "in_scope", "value": "*.acme.test"})
    client.post("/api/scope/emergency-stop", json={"active": True})
    assert client.post(f"/api/programs/{pid}/recon", json={}).status_code == 409


def test_recon_run_and_results(client, pid, internet):
    client.post(
        f"/api/programs/{pid}/scope/import",
        json={"content": "*.acme.test\n!admin.acme.test\n!/logout"},
    )
    res = client.post(f"/api/programs/{pid}/recon", json={"max_hosts": 10})
    assert res.status_code == 202, res.text
    scan_id = res.json()["id"]

    scan = client.get(f"/api/scans/{scan_id}").json()   # background task already ran in TestClient
    assert scan["status"] == "completed", scan
    assert not any("admin.acme.test" in u for u in internet.requests)

    assets = client.get(f"/api/programs/{pid}/assets").json()
    hosts = {a["host"]: a for a in assets}
    assert hosts["app.acme.test"]["is_live"] is True
    assert hosts["admin.acme.test"]["in_scope"] is False

    page = client.get(f"/api/programs/{pid}/endpoints", params={"category": "api_doc"}).json()
    assert [e["url"] for e in page["items"]] == ["https://app.acme.test/swagger.json"]
    assert page["categories"]["login"] >= 1

    stats = client.get("/api/stats").json()
    assert stats["live_assets"] == 3 and stats["out_of_scope_assets"] >= 1 and stats["endpoints_total"] > 0
    assert client.get("/api/scans", params={"program_id": pid}).json()[0]["id"] == scan_id


def test_extra_headers_validation(client, pid):
    ok = client.patch(f"/api/programs/{pid}", json={"extra_headers": {"X-Bug-Bounty": "me"}})
    assert ok.status_code == 200 and ok.json()["extra_headers"] == {"X-Bug-Bounty": "me"}
    assert client.patch(f"/api/programs/{pid}", json={"extra_headers": {"Cookie": "a=b"}}).status_code == 422
    assert client.patch(f"/api/programs/{pid}", json={"extra_headers": {"X-A": "b\r\nX-Evil: 1"}}).status_code == 422
    assert client.patch(f"/api/programs/{pid}", json={"extra_headers": {"Bad Name": "x"}}).status_code == 422


def test_integrations_listed(client):
    names = [i["name"] for i in client.get("/api/integrations").json()]
    assert "subfinder" in names


def test_stop_unknown_scan_404(client):
    assert client.post("/api/scans/999/stop").status_code == 404


def test_audit_filters(client, pid):
    client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "in_scope", "value": "app.acme.test"})
    client.app.state.enforcer.check(pid, "https://app.acme.test/")   # routine allowed entry
    client.app.state.enforcer.check(pid, "https://evil.test/")       # blocked entry
    important = [e["action"] for e in client.get("/api/audit", params={"important": True}).json()]
    assert "scope.check" in important  # the blocked one
    assert all(not (e["action"] == "scope.check" and e["decision"] == "allowed")
               for e in client.get("/api/audit", params={"important": True}).json())
    blocked = client.get("/api/audit", params={"decision": "blocked"}).json()
    assert [e["target"] for e in blocked] == ["https://evil.test/"]
