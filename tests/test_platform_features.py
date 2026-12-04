"""Program configuration, dashboard, audit log filters/export and health."""

import csv
import io


def test_program_platform_configuration(client):
    res = client.post("/api/programs", json={"name": "Acme", "platform": "hackerone", "platform_handle": "acme_corp"})
    assert res.status_code == 201 and res.json()["platform_handle"] == "acme_corp"
    pid = res.json()["id"]
    assert client.post("/api/programs", json={"name": "Bad", "platform_handle": "acme corp/../"}).status_code == 422

    upd = client.patch(f"/api/programs/{pid}", json={
        "name": "Acme Bugcrowd", "platform": "bugcrowd", "program_url": "https://bugcrowd.com/acme",
        "platform_handle": "acme"}).json()
    assert (upd["name"], upd["platform"], upd["program_url"], upd["platform_handle"]) == (
        "Acme Bugcrowd", "bugcrowd", "https://bugcrowd.com/acme", "acme")
    assert client.patch(f"/api/programs/{pid}", json={"platform": "myspace"}).status_code == 422
    assert client.patch(f"/api/programs/{pid}", json={"program_url": "notaurl"}).status_code == 422

    other = client.post("/api/programs", json={"name": "Other"}).json()["id"]
    assert client.patch(f"/api/programs/{other}", json={"name": "Acme Bugcrowd"}).status_code == 409
    assert client.patch(f"/api/programs/{pid}", json={"name": "Acme Bugcrowd"}).status_code == 200  # same program
    assert client.patch(f"/api/programs/{pid}", json={"platform_handle": None}).json()["platform_handle"] is None

    first_update = client.get("/api/audit", params={"action": "program.updated"}).json()[-1]
    assert first_update["details"]["platform"] == "bugcrowd"
    assert first_update["details"]["program_url"] == "https://bugcrowd.com/acme"


def test_program_summary(client):
    pid = client.post("/api/programs", json={"name": "Acme"}).json()["id"]
    client.post(f"/api/programs/{pid}/scope/import", json={"content": "*.acme.test\n!admin.acme.test"})
    client.post(f"/api/programs/{pid}/findings", json={"title": "XSS one", "category": "xss",
                                                       "affected_url": "https://a.acme.test/"})
    s = client.get(f"/api/programs/{pid}/summary").json()
    assert s["scope_rules"] == 2 and s["in_scope_rules"] == 1 and s["findings"] == 1 and s["findings_open"] == 1
    assert s["reports"] == 0 and s["last_scan_at"] is None
    assert client.get("/api/programs/999/summary").status_code == 404


def test_dashboard(client):
    empty = client.get("/api/dashboard").json()
    assert empty["stats"]["programs"] == 0 and empty["recent_findings"] == []
    assert len(empty["activity"]) == 14 and empty["emergency_stop"] is False
    assert sum(d["actions"] for d in empty["activity"]) >= 1           # app.started is today

    pid = client.post("/api/programs", json={"name": "Acme"}).json()["id"]
    client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "in_scope", "value": "*.acme.test"})
    for sev in ("high", "high", "low"):
        client.post(f"/api/programs/{pid}/findings", json={"title": f"{sev} bug", "category": "xss",
                                                           "severity": sev, "affected_url": "https://a.acme.test/"})
    f = client.get("/api/findings").json()["items"][0]
    client.patch(f"/api/findings/{f['id']}", json={"status": "false_positive"})
    client.post(f"/api/programs/{pid}/scope/check", json={"target": "https://evil.test/"})
    client.post("/api/scope/emergency-stop", json={"active": True})

    d = client.get("/api/dashboard", params={"days": 7}).json()
    assert d["findings_by_severity"] == {"high": 1, "low": 1}              # false positives excluded
    assert d["findings_by_status"] == {"potential": 2, "false_positive": 1}
    assert d["findings_by_category"] == {"xss": 2}
    assert len(d["activity"]) == 7 and d["activity"][-1]["blocked"] >= 1
    assert d["programs"][0]["name"] == "Acme" and d["programs"][0]["open_findings"] == 2
    assert len(d["recent_findings"]) == 3 and d["emergency_stop"] is True
    assert d["stats"]["findings_total"] == 3
    assert client.get("/api/dashboard", params={"days": 0}).status_code == 422


def test_audit_filters(client):
    a = client.post("/api/programs", json={"name": "Alpha"}).json()["id"]
    client.post("/api/programs", json={"name": "Beta"})
    client.post(f"/api/programs/{a}/scope/rules", json={"rule_type": "in_scope", "value": "*.alpha.test"})

    progs = client.get("/api/audit", params={"action": "program."}).json()
    assert {e["target"] for e in progs} == {"Alpha", "Beta"}
    assert all(e["actor"] == "user" for e in client.get("/api/audit", params={"actor": "user"}).json())
    assert client.get("/api/audit", params={"search": "alpha.test"}).json()[0]["action"] == "scope.rule_added"
    assert [e["program_id"] for e in client.get("/api/audit", params={"program_id": a}).json()] == [a, a]
    first, second = client.get("/api/audit", params={"limit": 2}).json()
    assert client.get("/api/audit", params={"limit": 1, "offset": 1}).json()[0]["id"] == second["id"]


def test_audit_csv_export_neutralises_formulas(client):
    client.post("/api/programs", json={"name": "=HYPERLINK(\"http://evil\")"})
    res = client.get("/api/audit/export", params={"action": "program."})
    assert res.status_code == 200 and res.headers["content-type"].startswith("text/csv")
    assert "attachment" in res.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(res.text)))
    assert rows[0][:4] == ["id", "timestamp_utc", "actor", "action"]
    assert rows[1][6].startswith("'=HYPERLINK")


def test_health_reports_saved_ai_provider(client):
    client.put("/api/ai/settings", json={"provider": "ollama", "base_url": "http://localhost:11434", "model": "m"})
    assert client.get("/api/health").json()["ai_provider"] == "ollama"
