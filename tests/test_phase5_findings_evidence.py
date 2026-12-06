"""Phase 5: findings CRUD/classification and the Evidence Manager."""

import base64

import pytest

from database.models import Evidence

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
URL = "https://app.acme.test/api/orders/1"


@pytest.fixture
def pid(client):
    pid = client.post("/api/programs", json={"name": "Acme", "platform": "bugcrowd"}).json()["id"]
    client.post(f"/api/programs/{pid}/scope/import", json={"content": "*.acme.test\n!admin.acme.test"})
    return pid


def make(client, pid, **extra):
    body = {"title": "IDOR on orders", "category": "idor", "severity": "high", "affected_url": URL,
            "description": "Order 1 readable by user B", "steps_to_reproduce": "1. login as B\n2. GET order 1",
            "impact": "Read other users' orders", **extra}
    res = client.post(f"/api/programs/{pid}/findings", json=body)
    assert res.status_code == 201, res.text
    return res.json()


def note(client, fid, text="Seen with two test accounts"):
    res = client.post(f"/api/findings/{fid}/evidence", json={"kind": "note", "summary": "note", "text": text})
    assert res.status_code == 201, res.text
    return res.json()


def upload(client, fid, data=PNG, ctype="image/png", name="shot.png"):
    return client.post(f"/api/findings/{fid}/evidence", json={
        "kind": "file", "file_name": name, "content_type": ctype, "summary": "screenshot",
        "content_base64": base64.b64encode(data).decode()})


# --------------------------------------------------------------------- findings
def test_create_finding_scope_enforced(client, pid):
    f = make(client, pid)
    assert f["status"] == "new" and f["cwe"] == "CWE-639" and f["source"] == "manual"
    assert f["evidence"] == [] and f["evidence_count"] == 0
    for bad in ("https://admin.acme.test/x", "https://other.test/", "javascript:alert(1)"):
        res = client.post(f"/api/programs/{pid}/findings", json={"title": "x y z", "category": "xss",
                                                                 "affected_url": bad})
        assert res.status_code == 422 and "not in scope" in res.json()["detail"]
    assert client.post("/api/programs/999/findings", json={"title": "abc", "category": "xss",
                                                          "affected_url": URL}).status_code == 404
    assert client.post(f"/api/programs/{pid}/findings", json={"title": "abc", "category": "made_up",
                                                              "affected_url": URL}).status_code == 422


def test_no_scope_rules_means_no_findings(client):
    pid = client.post("/api/programs", json={"name": "NoScope"}).json()["id"]
    res = client.post(f"/api/programs/{pid}/findings", json={"title": "abc", "category": "xss", "affected_url": URL})
    assert res.status_code == 422 and "authorization unclear" in res.json()["detail"]


def test_secrets_redacted_on_create_and_update(client, pid):
    f = make(client, pid, description="Used Authorization: Bearer abcdefghijklmnopqrstuvwxyz123 and a@b.com")
    assert "abcdefghijklmnop" not in f["description"] and "a@b.com" not in f["description"]
    upd = client.patch(f"/api/findings/{f['id']}", json={"impact": "api_key=supersecretvalue123"}).json()
    assert "supersecretvalue123" not in upd["impact"]


def test_ai_hypothesis_confidence_capped(client, pid):
    f = make(client, pid, source="ai_hypothesis", confidence=0.9)
    assert f["source"] == "ai_hypothesis" and f["confidence"] <= 0.3


def test_list_filters_and_ordering(client, pid):
    low = make(client, pid, title="Low thing", severity="low", category="csrf")
    crit = make(client, pid, title="Critical thing", severity="critical", category="sqli")
    page = client.get("/api/findings", params={"program_id": pid}).json()
    assert page["total"] == 2 and page["items"][0]["id"] == crit["id"]
    assert client.get("/api/findings").json()["total"] == 2          # no filter at all (regression)
    assert client.get("/api/findings", params={"severity": "low"}).json()["items"][0]["id"] == low["id"]
    assert client.get("/api/findings", params={"category": "sqli"}).json()["total"] == 1
    assert client.get("/api/findings", params={"search": "Critical"}).json()["total"] == 1
    assert client.get("/api/findings", params={"status": "confirmed"}).json()["total"] == 0
    assert client.get("/api/findings", params={"limit": 1, "offset": 1}).json()["items"][0]["id"] == low["id"]
    assert client.get("/api/findings", params={"status": "bogus"}).status_code == 422


def test_confirm_requires_evidence(client, pid):
    f = make(client, pid)
    res = client.patch(f"/api/findings/{f['id']}", json={"status": "confirmed"})
    assert res.status_code == 409 and "evidence" in res.json()["detail"]
    note(client, f["id"])
    assert client.patch(f"/api/findings/{f['id']}", json={"status": "confirmed"}).json()["status"] == "confirmed"
    assert client.patch(f"/api/findings/{f['id']}", json={"status": "submitted"}).json()["status"] == "submitted"
    assert client.patch(f"/api/findings/{f['id']}", json={"status": "resolved"}).json()["status"] == "resolved"


def test_duplicate_classification(client, pid):
    a, b = make(client, pid), make(client, pid, title="Same IDOR again")
    assert b["similar"] == [a["id"]]
    assert client.patch(f"/api/findings/{b['id']}", json={"status": "duplicate"}).status_code == 422
    res = client.patch(f"/api/findings/{b['id']}", json={"duplicate_of_id": a["id"]}).json()
    assert res["status"] == "duplicate" and res["duplicate_of_id"] == a["id"]
    assert client.patch(f"/api/findings/{b['id']}", json={"duplicate_of_id": b["id"]}).status_code == 422
    other = client.post("/api/programs", json={"name": "Other"}).json()["id"]
    client.post(f"/api/programs/{other}/scope/rules", json={"rule_type": "in_scope", "value": "*.acme.test"})
    c = make(client, other)
    assert client.patch(f"/api/findings/{b['id']}", json={"duplicate_of_id": c["id"]}).status_code == 422
    # leaving duplicate status clears the link
    assert client.patch(f"/api/findings/{b['id']}", json={"status": "potential"}).json()["duplicate_of_id"] is None


def test_update_fields_and_scope(client, pid):
    f = make(client, pid)
    res = client.patch(f"/api/findings/{f['id']}", json={"category": "xss", "severity": "medium",
                                                         "title": "Stored XSS", "confidence": 0.7}).json()
    assert res["cwe"] == "CWE-79" and res["severity"] == "medium" and res["confidence"] == 0.7
    assert client.patch(f"/api/findings/{f['id']}", json={"affected_url": "https://admin.acme.test/"}).status_code == 422
    assert client.patch("/api/findings/999", json={"title": "abc"}).status_code == 404


def test_delete_finding_audited(client, pid):
    f = make(client, pid)
    assert client.delete(f"/api/findings/{f['id']}").status_code == 204
    assert client.get(f"/api/findings/{f['id']}").status_code == 404
    actions = [e["action"] for e in client.get("/api/audit", params={"action": "finding."}).json()]
    assert actions[:2] == ["finding.deleted", "finding.created"]


# --------------------------------------------------------------------- evidence
def test_http_evidence_redacted_and_scope_checked(client, pid):
    f = make(client, pid)
    bad = client.post(f"/api/findings/{f['id']}/evidence", json={
        "kind": "http", "url": "https://admin.acme.test/", "request_text": "GET / HTTP/1.1"})
    assert bad.status_code == 422
    res = client.post(f"/api/findings/{f['id']}/evidence", json={
        "kind": "http", "url": URL + "?token=abc123secret", "method": "get", "status_code": 200,
        "request_text": "GET /api/orders/1 HTTP/1.1\nHost: app.acme.test\nCookie: sid=verysecretcookie\n"
                        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk",
        "response_text": 'HTTP/1.1 200\n\n{"email": "victim@example.com", "card": "4111 1111 1111 1111"}'})
    assert res.status_code == 201, res.text
    ev = res.json()
    blob = str(ev)
    for secret in ("verysecretcookie", "eyJhbGci", "victim@example.com", "4111 1111", "abc123secret"):
        assert secret not in blob, secret
    assert ev["method"] == "GET" and ev["sha256"] and ev["redacted"] is True
    assert client.get(f"/api/evidence/{ev['id']}/verify").json() == {"evidence_id": ev["id"], "intact": True}


def test_tampering_detected(client, pid, database):
    f = make(client, pid)
    ev = note(client, f["id"])
    with database.session() as db:
        db.get(Evidence, ev["id"]).response_text = "edited later"
    assert client.get(f"/api/evidence/{ev['id']}/verify").json()["intact"] is False


def test_evidence_validation(client, pid):
    f = make(client, pid)
    post = lambda body: client.post(f"/api/findings/{f['id']}/evidence", json=body)  # noqa: E731
    assert post({"kind": "http", "url": URL}).status_code == 422
    assert post({"kind": "note", "summary": "", "text": "  "}).status_code == 422
    assert post({"kind": "file", "file_name": "a.png"}).status_code == 422
    assert post({"kind": "video"}).status_code == 422
    assert client.post("/api/findings/999/evidence", json={"kind": "note", "text": "x"}).status_code == 404


def test_file_upload_store_download_delete(client, pid, tmp_path):
    f = make(client, pid)
    res = upload(client, f["id"])
    assert res.status_code == 201, res.text
    ev = res.json()
    assert ev["kind"] == "file" and ev["file_size"] == len(PNG) and ev["redacted"] is False
    stored = list((tmp_path / "evidence").rglob("*.png"))
    assert len(stored) == 1 and stored[0].read_bytes() == PNG and ev["sha256"] in stored[0].name

    dl = client.get(f"/api/evidence/{ev['id']}/file")
    assert dl.status_code == 200 and dl.content == PNG
    assert dl.headers["content-type"] == "image/png" and dl.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in dl.headers["content-security-policy"]
    assert client.get(f"/api/evidence/{ev['id']}/verify").json()["intact"] is True

    # the same file attached twice is stored once; deleting one keeps the file
    ev2 = upload(client, f["id"]).json()
    assert client.delete(f"/api/evidence/{ev['id']}").status_code == 204
    assert stored[0].exists()
    assert client.delete(f"/api/evidence/{ev2['id']}").status_code == 204
    assert not stored[0].exists()
    assert client.get(f"/api/evidence/{ev['id']}/file").status_code == 404


def test_file_upload_rejections(client, pid):
    f = make(client, pid)
    assert upload(client, f["id"], b"<svg onload=alert(1)>", "image/svg+xml", "x.svg").status_code == 422
    assert upload(client, f["id"], b"<html><script>", "text/html", "x.html").status_code == 422
    assert upload(client, f["id"], b"not a png", "image/png").status_code == 422          # magic bytes
    assert upload(client, f["id"], b"", "text/plain", "e.txt").status_code == 422
    assert upload(client, f["id"], b"\xff\xfe", "text/plain", "bin.txt").status_code == 422
    assert upload(client, f["id"], b"{bad json", "application/json", "x.json").status_code == 422
    bad_b64 = client.post(f"/api/findings/{f['id']}/evidence", json={
        "kind": "file", "file_name": "x.txt", "content_type": "text/plain", "content_base64": "%%%notbase64"})
    assert bad_b64.status_code == 422


def test_file_size_limit(client, pid):
    from backend.config import get_settings
    settings = get_settings()
    old, settings.max_evidence_bytes = settings.max_evidence_bytes, 100
    try:
        f = make(client, pid)
        res = upload(client, f["id"], PNG + b"\x00" * 200)
        assert res.status_code == 422 and "larger" in res.json()["detail"]
    finally:
        settings.max_evidence_bytes = old


def test_text_file_redacted_and_name_sanitized(client, pid, tmp_path):
    f = make(client, pid)
    res = upload(client, f["id"], b"session token=abcdef123456 for admin@corp.test", "text/plain",
                 "../../etc/passwd").json()
    assert res["redacted"] is True and res["file_name"] == "passwd"
    content = client.get(f"/api/evidence/{res['id']}/file").content.decode()
    assert "abcdef123456" not in content and "admin@corp.test" not in content
    assert all(tmp_path / "evidence" in p.parents for p in (tmp_path / "evidence").rglob("*.txt"))


def test_confirmed_finding_keeps_last_evidence(client, pid):
    f = make(client, pid)
    ev = note(client, f["id"])
    client.patch(f"/api/findings/{f['id']}", json={"status": "confirmed"})
    assert client.delete(f"/api/evidence/{ev['id']}").status_code == 409
    assert client.delete("/api/evidence/999").status_code == 404


def test_deleting_finding_and_program_removes_files(client, pid, tmp_path):
    f = make(client, pid)
    upload(client, f["id"])
    assert list((tmp_path / "evidence").rglob("*.png"))
    client.delete(f"/api/findings/{f['id']}")
    assert not list((tmp_path / "evidence").rglob("*.png"))

    g = make(client, pid)
    upload(client, g["id"])
    client.delete(f"/api/programs/{pid}")
    assert not list((tmp_path / "evidence").rglob("*.png"))
    assert client.get(f"/api/findings/{g['id']}").status_code == 404


def test_evidence_audit_trail(client, pid):
    f = make(client, pid)
    ev = note(client, f["id"])
    entry = client.get("/api/audit", params={"action": "evidence.added"}).json()[0]
    assert entry["details"]["evidence_id"] == ev["id"] and entry["details"]["sha256"] == ev["sha256"]
    assert client.get(f"/api/findings/{f['id']}/evidence").json()[0]["id"] == ev["id"]
