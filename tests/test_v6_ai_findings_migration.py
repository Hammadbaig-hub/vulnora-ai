"""Version 6: AI analysis on imported data + hypothesis review, finding import and
status workflow, recon verification history, and the v6 data migration."""

import json
import sqlite3

import pytest

from ai_engine.analyzer import enrich
from ai_engine.heuristics import EndpointInfo
from ai_engine.schemas import Hypothesis
from database.migrations import SCHEMA_VERSION, upgrade
from database.session import Database
from tests.lab import lab, lab_client, make_lab_program, recon  # noqa: F401
from tests.test_migrations import OLD_SCHEMA

URL = "https://app.acme.test/search?q=1"


@pytest.fixture
def pid(client):
    pid = client.post("/api/programs", json={"name": "Acme"}).json()["id"]
    client.post(f"/api/programs/{pid}/scope/import", json={"content": "*.acme.test\n!admin.acme.test"})
    return pid


def analyse(client, pid):
    client.put("/api/ai/settings", json={"provider": "none", "base_url": "http://localhost:11434", "model": "m"})
    res = client.post(f"/api/programs/{pid}/ai/analyze")
    assert res.status_code == 202, res.text
    return client.get(f"/api/ai/analyses/{res.json()['id']}").json()


# --------------------------------------------------------------- AI engine
def test_analysis_uses_imported_assets(client, pid):
    empty = analyse(client, pid)
    assert empty["result"]["hypotheses"] == []
    client.post(f"/api/programs/{pid}/assets/import", json={"content": json.dumps([
        {"url": "https://app.acme.test/search?q=1", "title": "Search"},
        {"url": "https://app.acme.test/go?next=/home"},
        {"url": "https://app.acme.test/api/orders/1234"},
        {"url": "https://admin.acme.test/debug?id=1"},          # out of scope: never analysed
    ])})
    analysis = analyse(client, pid)
    hyps = analysis["result"]["hypotheses"]
    assert analysis["input_stats"]["endpoints"] == 3 and hyps
    assert not any("admin.acme.test" in h["target_url"] for h in hyps)
    for h in hyps:
        assert h["suggested_severity"] in ("info", "low", "medium", "high")
        assert "Unverified hypothesis: nothing has been tested or confirmed." in h["fp_warnings"]
        assert h["evidence_refs"][0].startswith("recon: ")


def test_enrich_caps_severity_and_dedupes():
    h = Hypothesis(category="xss", title="x x x", target_url="https://a.test/", rationale="because",
                   suggested_severity="critical", fp_warnings=["custom"])
    out = enrich(enrich([h], [EndpointInfo("https://a.test/", "page", 200)]), [])[0]
    assert out.suggested_severity == "high"
    assert out.fp_warnings.count("Unverified hypothesis: nothing has been tested or confirmed.") == 1
    assert "custom" in out.fp_warnings and any("HTTP 200" in r for r in out.evidence_refs)


def test_hypothesis_accept_and_reject(client, pid):
    client.post(f"/api/programs/{pid}/assets/import", json={"content": "https://app.acme.test/search?q=1\n"
                                                                       "https://app.acme.test/go?next=/"})
    analysis = analyse(client, pid)
    url = f"/api/ai/analyses/{analysis['id']}/hypotheses"
    res = client.post(f"{url}/0/review", json={"decision": "accept"}).json()
    assert res["decision"] == "accept" and res["finding_id"]
    finding = client.get(f"/api/findings/{res['finding_id']}").json()
    assert finding["status"] == "needs_review" and finding["source"] == "ai_hypothesis"
    assert finding["confidence"] <= 0.3 and "NOT performed" in (finding["description"] or "")
    assert finding["details"]["hypothesis"]["analysis_id"] == analysis["id"]
    assert client.post(f"{url}/0/review", json={"decision": "reject"}).status_code == 409

    rejected = client.post(f"{url}/1/review", json={"decision": "reject", "note": "not interesting"}).json()
    assert rejected["finding_id"] is None
    reviews = client.get(f"/api/ai/analyses/{analysis['id']}").json()["result"]["reviews"]
    assert reviews["0"]["decision"] == "accept" and reviews["1"]["decision"] == "reject"
    assert client.post(f"{url}/99/review", json={"decision": "accept"}).status_code == 404
    assert client.post("/api/ai/analyses/999/hypotheses/0/review", json={"decision": "accept"}).status_code == 404
    actions = {e["action"] for e in client.get("/api/audit", params={"action": "ai.hypothesis"}).json()}
    assert actions == {"ai.hypothesis_accepted", "ai.hypothesis_rejected"}


def test_accept_refused_when_target_left_scope(client, pid):
    client.post(f"/api/programs/{pid}/assets/import", json={"content": "https://app.acme.test/search?q=1"})
    analysis = analyse(client, pid)
    client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "out_of_scope", "value": "app.acme.test"})
    res = client.post(f"/api/ai/analyses/{analysis['id']}/hypotheses/0/review", json={"decision": "accept"})
    assert res.status_code == 422 and "not in scope" in res.json()["detail"]


# ---------------------------------------------------------------- findings
def test_finding_import_json_and_csv(client, pid):
    data = [
        {"title": "IDOR on orders", "category": "IDOR", "severity": "High", "url": "https://app.acme.test/o/1",
         "steps": "1. a\n2. b", "references": "https://example.com/writeup"},
        {"title": "Out of scope", "category": "xss", "affected_url": "https://admin.acme.test/"},
        {"title": "x", "category": "xss", "affected_url": "https://app.acme.test/"},
        {"title": "Bad category", "category": "magic", "affected_url": "https://app.acme.test/"},
    ]
    res = client.post(f"/api/programs/{pid}/findings/import", json={"format": "json", "content": json.dumps(data)})
    assert res.status_code == 200, res.text
    body = res.json()
    assert len(body["created"]) == 1 and len(body["errors"]) == 3
    f = client.get(f"/api/findings/{body['created'][0]}").json()
    assert (f["status"], f["source"], f["severity"], f["cwe"]) == ("new", "import", "high", "CWE-639")
    assert f["steps_to_reproduce"] == "1. a\n2. b" and f["references"] == "https://example.com/writeup"

    csv_data = "title,category,severity,affected_url\nCSV XSS,xss,medium,https://app.acme.test/s\n"
    assert len(client.post(f"/api/programs/{pid}/findings/import",
                           json={"format": "csv", "content": csv_data}).json()["created"]) == 1
    bad = client.post(f"/api/programs/{pid}/findings/import", json={"format": "json", "content": "[1, 2]"})
    assert bad.status_code == 422
    assert client.get("/api/audit", params={"action": "findings.imported"}).json()[0]["details"]["created"] == 1


def test_status_workflow(client, pid):
    f = client.post(f"/api/programs/{pid}/findings", json={"title": "XSS here", "category": "xss",
                                                           "affected_url": URL, "references": "CVE-2026-0001"}).json()
    assert f["status"] == "new" and f["references"] == "CVE-2026-0001" and f["scope_status"] == "in_scope"
    fid = f["id"]
    patch = lambda body: client.patch(f"/api/findings/{fid}", json=body)  # noqa: E731
    assert patch({"status": "needs_review"}).json()["status"] == "needs_review"
    assert patch({"status": "submitted"}).status_code == 409           # needs evidence + human confirmation
    client.post(f"/api/findings/{fid}/evidence", json={"kind": "note", "text": "seen"})
    res = patch({"status": "resolved"})
    assert res.status_code == 409 and "confirmed by human review" in res.json()["detail"]
    assert patch({"status": "confirmed"}).json()["status"] == "confirmed"
    assert patch({"status": "submitted"}).json()["status"] == "submitted"
    assert patch({"status": "resolved"}).json()["status"] == "resolved"
    assert patch({"references": None}).json()["references"] is None
    assert patch({"status": "reported"}).status_code == 422              # old value is gone


def test_scope_status_follows_rule_changes(client, pid):
    f = client.post(f"/api/programs/{pid}/findings", json={"title": "XSS here", "category": "xss",
                                                           "affected_url": URL}).json()
    client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "out_of_scope", "value": "app.acme.test"})
    listed = client.get("/api/findings", params={"program_id": pid}).json()["items"][0]
    assert listed["scope_status"] == "out_of_scope" and "out-of-scope" in listed["scope_reason"]
    assert client.get(f"/api/findings/{f['id']}").json()["scope_status"] == "out_of_scope"


def test_dashboard_scope_decisions_and_new_counts(client, pid):
    client.post(f"/api/programs/{pid}/findings", json={"title": "XSS here", "category": "xss", "affected_url": URL})
    client.post(f"/api/programs/{pid}/scope/check", json={"target": "https://evil.test/"})
    client.post(f"/api/programs/{pid}/assets/import", json={"content": "a.acme.test"})
    d = client.get("/api/dashboard").json()
    assert d["stats"]["findings_new"] == 1 and d["stats"]["imported_assets"] == 1
    assert d["recent_scope_decisions"][0]["target"] == "https://evil.test/"
    assert d["recent_scope_decisions"][0]["decision"] == "blocked"


# -------------------------------------------------------------------- recon
def test_recon_sets_verification_and_history(lab_client, database):
    pid = make_lab_program(lab_client, database)
    assert recon(lab_client, pid)["status"] == "completed"
    asset = lab_client.get(f"/api/programs/{pid}/assets").json()[0]
    assert asset["verification_status"] == "verified" and asset["is_live"] is True
    assert asset["history"][0]["changes"] == {"created": [None, "scope"]}
    assert asset["history"][-1]["source"] == "recon" and "title" in asset["history"][-1]["changes"]


# ---------------------------------------------------------------- migration
def test_v6_data_migration(tmp_path):
    path = tmp_path / "v5.db"
    con = sqlite3.connect(path)
    con.executescript(OLD_SCHEMA + """
        INSERT INTO findings VALUES (2, 1, NULL, NULL, 'Sent', 'xss', 'low', 'reported', 0.5, NULL, NULL, NULL,
         '2026-01-02 00:00:00', '2026-01-02 00:00:00');
        UPDATE reports SET platform = 'hackerone';
        ALTER TABLE reports ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'draft';
        UPDATE reports SET status = 'ready';
        INSERT INTO app_settings VALUES ('schema_version', '5', '2026-01-01 00:00:00');
    """)
    con.commit()
    con.close()
    db = Database(f"sqlite:///{path}")
    db.create_all()
    assert upgrade(db.engine) == []                  # second run: nothing left, data step not repeated
    db.dispose()
    con = sqlite3.connect(path)
    assert dict(con.execute("SELECT id, status FROM findings").fetchall()) == {1: "confirmed", 2: "submitted"}
    assert con.execute("SELECT status FROM reports").fetchone()[0] == "approved"
    assert con.execute("SELECT value FROM app_settings WHERE key='schema_version'").fetchone()[0] == str(SCHEMA_VERSION)
    assert con.execute("SELECT archived FROM programs").fetchone()[0] == 0
    assert con.execute("SELECT count(*) FROM scope_imports").fetchone()[0] == 0   # new table created
    con.close()
