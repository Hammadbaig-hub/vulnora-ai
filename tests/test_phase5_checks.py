"""Phase 5: safe checks (controlled testing) against the local practice lab."""

import json
import httpx
import pytest

from database.models import Evidence, Finding, Program, Scan
from reconnaissance.prober import RequestBudget
from scope_manager.enforcer import ScopeEnforcer, load_rules
from tests.lab import LAB_HOST, lab, lab_client, make_lab_program, recon, run_checks  # noqa: F401
from vulnerability_analyzer.checks import CHECKS, REDIRECT_CANARY_HOST, Targets
from vulnerability_analyzer.engine import SafeCheckEngine
from vulnerability_analyzer.http import GuardedHttp

BASE = f"http://{LAB_HOST}"


@pytest.fixture
def http(database, lab):
    """A GuardedHttp bound to a lab program, for unit-testing single checks."""
    with database.session() as db:
        p = Program(name="Lab", platform="custom", max_requests_per_second=1000)
        db.add(p)
        db.flush()
        pid = p.id
        from database.models import ScopeRule
        db.add(ScopeRule(program_id=pid, rule_type="in_scope", target_type="url", value=f"{BASE}/"))
        db.add(ScopeRule(program_id=pid, rule_type="out_of_scope", target_type="path", value="/admin"))
    enforcer = ScopeEnforcer(database, global_max_rps=1000)
    with database.session() as db:
        rules = load_rules(db, pid)
    client = httpx.Client(transport=lab.transport())
    yield GuardedHttp(client, enforcer.guard(pid, "test"), rules, RequestBudget(100), lambda: False)
    client.close()


# ------------------------------------------------------------------ unit level
def test_reflection_flags_unencoded_only(http):
    check = CHECKS["reflection"]
    found = check.run(http, f"{BASE}/search?q=shoes")
    assert len(found) == 1 and found[0].category == "xss" and found[0].key == "param:q"
    assert found[0].url == f"{BASE}/search"                  # test value stripped from the affected URL
    assert check.run(http, f"{BASE}/safe-search?q=shoes") == []
    marker_sent = found[0].evidence[0].url
    assert "script" not in marker_sent.lower()             # inert marker, never a script


def test_open_redirect_never_contacts_canary(http, lab):
    found = CHECKS["open_redirect"].run(http, f"{BASE}/go?next=/")
    assert len(found) == 1 and found[0].category == "open_redirect"
    assert lab.hosts() == {LAB_HOST}
    assert REDIRECT_CANARY_HOST not in str(lab.hosts())


def test_cors_credentials_vs_wildcard(http):
    bad = CHECKS["cors"].run(http, f"{BASE}/api/profile")
    assert len(bad) == 1 and bad[0].severity == "high"
    assert CHECKS["cors"].run(http, f"{BASE}/api/public") == []


def test_headers_and_git(http):
    results = CHECKS["headers"].run(http, f"{BASE}/")
    keys = {r.key for r in results}
    assert keys == {"missing-headers", "cookie:session", "banner"}
    assert CHECKS["git_exposure"].run(http, f"{BASE}/.git/HEAD")[0].severity == "high"


def test_out_of_scope_target_is_skipped_not_sent(http, lab):
    assert CHECKS["headers"].run(http, "https://evil.example/") == []
    assert CHECKS["headers"].run(http, f"{BASE}/admin/") == []        # excluded path
    assert lab.requests == [] and http.skipped_out_of_scope == 2


def test_target_selection():
    t = Targets(hosts=[BASE], endpoints=[(f"{BASE}/go?next=/", "page"), (f"{BASE}/search?q=a", "page"),
                                         (f"{BASE}/api/x", "api"), (f"{BASE}/static/a.js", "static")])
    assert CHECKS["open_redirect"].targets(t) == [f"{BASE}/go?next=/"]
    assert f"{BASE}/search?q=a" in CHECKS["reflection"].targets(t)
    assert f"{BASE}/api/x" in CHECKS["cors"].targets(t)
    assert CHECKS["git_exposure"].targets(t) == [f"{BASE}/.git/HEAD"]


# ------------------------------------------------------------------- API level
def test_list_checks(lab_client):
    ids = {c["id"] for c in lab_client.get("/api/checks").json()}
    assert ids == {"headers", "cors", "open_redirect", "reflection", "git_exposure"}


def test_start_refusals(lab_client, database):
    pid = lab_client.post("/api/programs", json={"name": "Empty"}).json()["id"]
    url = f"/api/programs/{pid}/checks"
    assert lab_client.post(url, json={"checks": ["headers"]}).status_code == 422            # not confirmed
    assert lab_client.post(url, json={"checks": ["nope"], "confirm_authorized": True}).status_code == 422
    assert lab_client.post(url, json={"checks": ["headers"], "confirm_authorized": True}).status_code == 409  # no scope
    assert lab_client.post("/api/programs/999/checks", json={"checks": ["headers"],
                                                               "confirm_authorized": True}).status_code == 404
    pid = make_lab_program(lab_client, database, name="Lab2")
    lab_client.post("/api/scope/emergency-stop", json={"active": True})
    assert lab_client.post(f"/api/programs/{pid}/checks", json={"checks": ["headers"],
                                                                "confirm_authorized": True}).status_code == 409
    lab_client.post("/api/scope/emergency-stop", json={"active": False})
    lab_client.patch(f"/api/programs/{pid}", json={"is_active": False})
    assert lab_client.post(f"/api/programs/{pid}/checks", json={"checks": ["headers"],
                                                                "confirm_authorized": True}).status_code == 409
    lab_client.patch(f"/api/programs/{pid}", json={"is_active": True})
    with database.session() as db:
        db.add(Scan(program_id=pid, scan_type="recon", status="running"))
    res = lab_client.post(f"/api/programs/{pid}/checks", json={"checks": ["headers"], "confirm_authorized": True})
    assert res.status_code == 409 and "still running" in res.json()["detail"]


def test_without_recon_data_nothing_is_sent(lab_client, database, lab):
    pid = make_lab_program(lab_client, database)
    scan = run_checks(lab_client, pid)
    assert scan["status"] == "completed" and "Run a reconnaissance scan first" in scan["summary"]
    assert lab.requests == []


def test_full_scan_creates_redacted_findings(lab_client, database, lab):
    pid = make_lab_program(lab_client, database)
    assert recon(lab_client, pid)["status"] == "completed"
    scan = run_checks(lab_client, pid)
    assert scan["status"] == "completed", scan
    assert scan["scan_type"] == "safe_checks" and scan["stats"]["findings_new"] == 7

    findings = lab_client.get("/api/findings", params={"program_id": pid}).json()
    assert findings["total"] == 7
    titles = [f["title"] for f in findings["items"]]
    assert not any("safe-search" in t for t in titles)
    assert findings["items"][0]["severity"] == "high"                    # most severe first
    assert all(f["status"] == "potential" and f["source"] == "safe_check" for f in findings["items"])
    assert lab.hosts() == {LAB_HOST}                                     # only the in-scope host was contacted

    cookie = next(f for f in findings["items"] if f["title"].startswith("Session cookie"))
    detail = lab_client.get(f"/api/findings/{cookie['id']}").json()
    ev = detail["evidence"][0]
    assert "labsession123" not in str(detail)                            # cookie value redacted everywhere
    # The cookie VALUE is never stored; name and attributes are kept for session analysis.
    assert ev["response_headers"]["set-cookie"] == "session=[REDACTED]; Path=/"
    assert "labsession123" not in json.dumps(ev) and ev["sha256"] and ev["redacted"] is True
    assert lab_client.get(f"/api/evidence/{ev['id']}/verify").json()["intact"] is True

    actions = {e["action"] for e in lab_client.get("/api/audit", params={"limit": 500}).json()}
    assert {"checks.started", "checks.completed", "finding.created"} <= actions


def test_rescan_updates_instead_of_duplicating_and_respects_false_positive(lab_client, database):
    pid = make_lab_program(lab_client, database)
    recon(lab_client, pid)
    run_checks(lab_client, pid, checks=["cors", "git_exposure"])
    items = lab_client.get("/api/findings", params={"program_id": pid}).json()["items"]
    git = next(f for f in items if f["check_id"] == "git_exposure")
    cors = next(f for f in items if f["check_id"] == "cors")
    lab_client.patch(f"/api/findings/{git['id']}", json={"status": "false_positive"})

    scan = run_checks(lab_client, pid, checks=["cors", "git_exposure"])
    assert scan["stats"]["findings_new"] == 0
    assert lab_client.get("/api/findings", params={"program_id": pid}).json()["total"] == len(items)
    assert lab_client.get(f"/api/findings/{cors['id']}").json()["evidence_count"] > cors["evidence_count"]
    git_after = lab_client.get(f"/api/findings/{git['id']}").json()
    assert git_after["status"] == "false_positive" and git_after["evidence_count"] == git["evidence_count"]


def test_excluded_path_is_skipped_and_scan_not_halted(lab_client, database, lab):
    pid = make_lab_program(lab_client, database, rules=("http://lab.localhost/", "!/.git"))
    recon(lab_client, pid)
    scan = run_checks(lab_client, pid, checks=["git_exposure", "headers"])
    assert scan["status"] == "completed"
    assert not any("/.git" in r for r in lab.requests)
    assert scan["stats"]["skipped_out_of_scope"] >= 1


def test_request_budget_stops_scan(lab_client, database):
    pid = make_lab_program(lab_client, database)
    recon(lab_client, pid)
    scan = run_checks(lab_client, pid, max_requests=5)
    assert scan["status"] == "stopped" and "budget" in scan["summary"]
    assert scan["stats"]["requests"] == 5


def test_stop_request_before_run(database, lab):
    with database.session() as db:
        p = Program(name="Lab", platform="custom", max_requests_per_second=1000)
        db.add(p)
        db.flush()
        from database.models import Asset, ScopeRule
        db.add(ScopeRule(program_id=p.id, rule_type="in_scope", target_type="url", value=f"{BASE}/"))
        db.add(Asset(program_id=p.id, host=LAB_HOST, url=BASE, in_scope=True, is_live=True))
        scan = Scan(program_id=p.id, scan_type="safe_checks", status="pending", options={"checks": ["headers"]})
        db.add(scan)
        db.flush()
        scan_id = scan.id
    engine = SafeCheckEngine(database, ScopeEnforcer(database, 1000), transport=lab.transport())
    engine.request_stop(scan_id)
    engine._run(scan_id)  # run without clearing the stop flag
    with database.session() as db:
        scan = db.get(Scan, scan_id)
        assert scan.status == "stopped" and "Stopped by user" in scan.summary
    assert lab.requests == []


def test_stop_endpoint_dispatches_to_check_engine(lab_client, database):
    pid = make_lab_program(lab_client, database)
    with database.session() as db:
        scan = Scan(program_id=pid, scan_type="safe_checks", status="running")
        db.add(scan)
        db.flush()
        scan_id = scan.id
    assert lab_client.post(f"/api/scans/{scan_id}/stop").status_code == 200
    assert lab_client.app.state.check_engine._stopping(scan_id)
    assert lab_client.get("/api/scans", params={"scan_type": "safe_checks"}).json()[0]["id"] == scan_id


def test_recheck_reproduced_and_not(lab_client, database, lab):
    pid = make_lab_program(lab_client, database)
    recon(lab_client, pid)
    run_checks(lab_client, pid, checks=["reflection"])
    finding = lab_client.get("/api/findings", params={"program_id": pid}).json()["items"][0]
    before = finding["confidence"]

    res = lab_client.post(f"/api/findings/{finding['id']}/recheck").json()
    assert res["reproduced"] is True and res["finding"]["confidence"] > before
    assert res["finding"]["evidence_count"] == finding["evidence_count"] + 1

    lab.fixed = True
    res = lab_client.post(f"/api/findings/{finding['id']}/recheck").json()
    assert res["reproduced"] is False and res["finding"]["confidence"] <= 0.15
    assert res["finding"]["details"]["recheck"]["reproduced"] is False

    lab_client.post("/api/scope/emergency-stop", json={"active": True})
    assert lab_client.post(f"/api/findings/{finding['id']}/recheck").status_code == 409


def test_recheck_only_for_safe_check_findings(lab_client, database):
    pid = make_lab_program(lab_client, database)
    f = lab_client.post(f"/api/programs/{pid}/findings", json={
        "title": "Manual IDOR", "category": "idor", "affected_url": f"{BASE}/api/profile"}).json()
    assert lab_client.post(f"/api/findings/{f['id']}/recheck").status_code == 409
    assert lab_client.post("/api/findings/999/recheck").status_code == 404


def test_evidence_rows_have_scope_decision(lab_client, database):
    pid = make_lab_program(lab_client, database)
    recon(lab_client, pid)
    run_checks(lab_client, pid, checks=["git_exposure"])
    with database.session() as db:
        ev = db.query(Evidence).join(Finding).filter(Finding.program_id == pid).first()
        assert "in-scope rule" in ev.scope_check and ev.request_text.startswith("GET /.git/HEAD")
        assert ev.reproduction_steps.startswith("curl -i -s")
