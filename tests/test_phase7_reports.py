"""Phase 7: HackerOne / Bugcrowd report drafts, editing and export."""

import pytest

from database.models import Finding
from report_generator.generator import markdown_to_html, to_html_document

URL = "https://app.acme.test/search"


@pytest.fixture
def setup(client):
    def _make(platform="hackerone", **extra):
        pid = client.post("/api/programs", json={"name": f"Acme-{platform}", "platform": platform}).json()["id"]
        client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "in_scope", "value": "*.acme.test"})
        body = {"title": "Reflected XSS in search", "category": "xss", "severity": "medium", "affected_url": URL,
                "description": "The q parameter is reflected unencoded.", "impact": "Session theft",
                "steps_to_reproduce": "Open the URL\nSee the alert", "remediation": "Encode output", **extra}
        f = client.post(f"/api/programs/{pid}/findings", json=body).json()
        client.post(f"/api/findings/{f['id']}/evidence", json={
            "kind": "http", "url": URL + "?q=x", "status_code": 200,
            "request_text": "GET /search?q=x HTTP/1.1\nHost: app.acme.test\nCookie: s=topsecretcookie",
            "response_text": "HTTP/1.1 200\n\n<h1>x</h1>\n```\nbreakout"})
        return pid, f
    return _make


def gen(client, fid, platform=None):
    return client.post(f"/api/findings/{fid}/reports", json={"platform": platform} if platform else {})


def test_hackerone_report(client, setup):
    _, f = setup("hackerone")
    res = gen(client, f["id"])
    assert res.status_code == 201, res.text
    r = res.json()
    md = r["content_markdown"]
    assert r["platform"] == "hackerone" and r["status"] == "draft"
    for section in ("## Summary", "## Steps To Reproduce", "## Supporting Material/References", "## Impact",
                    "**Weakness:** CWE-79", "**Severity:** Medium", "1. Open the URL", "2. See the alert"):
        assert section in md, section
    assert "topsecretcookie" not in md
    assert any("not confirmed by human review" in w for w in r["warnings"])
    assert "UNVERIFIED DRAFT" in md and "**Category:** Cross-Site Scripting" in md
    assert "## References" in md and "https://cwe.mitre.org/data/definitions/79.html" in md
    assert "````http" in md                       # fence longer than the ``` inside the evidence


def test_bugcrowd_report_and_default_platform(client, setup):
    _, f = setup("bugcrowd", severity="high")
    r = gen(client, f["id"]).json()
    assert r["platform"] == "bugcrowd"
    assert "**VRT:** Cross-Site Scripting (XSS)" in r["content_markdown"]
    assert "**Suggested priority:** P2" in r["content_markdown"]
    assert "## Proof of Concept / Steps to Reproduce" in r["content_markdown"]


def test_generic_report_for_custom_program(client, setup):
    _, f = setup("custom")
    r = gen(client, f["id"]).json()
    assert r["platform"] == "generic" and "| CWE | CWE-79 |" in r["content_markdown"]
    assert gen(client, f["id"], "hackerone").json()["platform"] == "hackerone"


def test_refused_for_false_positive_and_duplicate(client, setup):
    _, f = setup()
    client.patch(f"/api/findings/{f['id']}", json={"status": "false_positive"})
    assert gen(client, f["id"]).status_code == 409
    assert client.post("/api/findings/999/reports", json={}).status_code == 404
    assert gen(client, f["id"], "myspace").status_code == 422


def test_secrets_inserted_directly_are_still_redacted(client, setup, database):
    _, f = setup()
    with database.session() as db:  # bypass API-level redaction on purpose
        db.get(Finding, f["id"]).description = "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    md = gen(client, f["id"]).json()["content_markdown"]
    assert "ghp_abcdef" not in md


def test_edit_status_and_submission_flow(client, setup):
    _, f = setup()
    r = gen(client, f["id"]).json()
    upd = client.patch(f"/api/reports/{r['id']}", json={"content_markdown": "# Edited\npassword=hunter2hunter",
                                                        "title": "New title"}).json()
    assert upd["title"] == "New title" and upd["status"] == "draft" and "hunter2hunter" not in upd["content_markdown"]
    # Human approval requires a finding confirmed by human review.
    res = client.patch(f"/api/reports/{r['id']}", json={"status": "approved"})
    assert res.status_code == 409 and "Confirm it by human review" in res.json()["detail"]
    client.patch(f"/api/findings/{f['id']}", json={"status": "confirmed"})
    assert client.patch(f"/api/reports/{r['id']}", json={"status": "submitted"}).status_code == 409  # approve first
    assert client.patch(f"/api/reports/{r['id']}", json={"status": "approved"}).json()["status"] == "approved"
    client.patch(f"/api/reports/{r['id']}", json={"status": "submitted"})
    assert client.get(f"/api/findings/{f['id']}").json()["status"] == "submitted"
    assert client.patch(f"/api/reports/{r['id']}", json={"status": "sent-by-robot"}).status_code == 422


def test_approval_removes_unverified_banner(client, setup):
    _, f = setup()
    r = gen(client, f["id"]).json()
    assert "UNVERIFIED DRAFT" in r["content_markdown"]
    client.patch(f"/api/findings/{f['id']}", json={"status": "confirmed"})
    approved = client.patch(f"/api/reports/{r['id']}", json={"status": "approved"}).json()
    assert "UNVERIFIED" not in approved["content_markdown"]
    fresh = gen(client, f["id"]).json()
    assert "UNVERIFIED" not in fresh["content_markdown"] and not any("not confirmed" in w for w in fresh["warnings"])


def test_list_get_delete(client, setup):
    pid, f = setup()
    r = gen(client, f["id"]).json()
    assert [x["id"] for x in client.get("/api/reports", params={"program_id": pid}).json()] == [r["id"]]
    assert client.get("/api/reports", params={"program_id": pid + 100}).json() == []
    assert client.get(f"/api/reports/{r['id']}").json()["program_id"] == pid
    assert client.delete(f"/api/reports/{r['id']}").status_code == 204
    assert client.get(f"/api/reports/{r['id']}").status_code == 404


def approve(client, f, r):
    client.patch(f"/api/findings/{f['id']}", json={"status": "confirmed"})
    assert client.patch(f"/api/reports/{r['id']}", json={"status": "approved"}).status_code == 200


def test_export_requires_approval_preview_does_not(client, setup):
    _, f = setup()
    r = gen(client, f["id"]).json()
    for fmt in ("markdown", "html", "pdf"):
        res = client.get(f"/api/reports/{r['id']}/export", params={"format": fmt})
        assert res.status_code == 409 and "Approve" in res.json()["detail"]
    preview = client.get(f"/api/reports/{r['id']}/preview")
    assert preview.status_code == 200 and "sandbox" in preview.headers["content-security-policy"]
    assert "UNVERIFIED DRAFT" in preview.text
    assert not [e for e in client.get("/api/audit", params={"action": "report.exported"}).json()]


def test_export_markdown_html_pdf(client, setup):
    _, f = setup(description="<script>alert(1)</script> & <img src=x onerror=alert(1)> ünïcödé ✓")
    r = gen(client, f["id"]).json()
    approve(client, f, r)
    md = client.get(f"/api/reports/{r['id']}/export", params={"format": "markdown"})
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown")
    assert "attachment" in md.headers["content-disposition"] and ".md" in md.headers["content-disposition"]
    html_res = client.get(f"/api/reports/{r['id']}/export", params={"format": "html"})
    body = html_res.text
    assert "<script>alert" not in body and "&lt;script&gt;" in body and "<img" not in body
    assert "Content-Security-Policy" in body and "default-src 'none'" in body
    pdf = client.get(f"/api/reports/{r['id']}/export", params={"format": "pdf"})
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF") and len(pdf.content) > 1000 and ".pdf" in pdf.headers["content-disposition"]
    assert client.get(f"/api/reports/{r['id']}/export", params={"format": "exe"}).status_code == 422
    actions = [e["action"] for e in client.get("/api/audit", params={"action": "report."}).json()]
    assert actions.count("report.exported") == 3 and "report.generated" in actions


def test_pdf_renderer_without_system_fonts(monkeypatch):
    import report_generator.generator as gen_mod
    monkeypatch.setattr(gen_mod, "_find_fonts", lambda: None)
    out = gen_mod.to_pdf("T", "# Title ✓\n\n> **UNVERIFIED DRAFT** – x\n\n```\ncode\n```\n\n- item")
    assert out.startswith(b"%PDF")


def test_markdown_to_html_unit():
    out = markdown_to_html("# Head <b>\n\n- a\n- **b**\n\n| x | y |\n|---|---|\n| 1 | `<c>` |\n\n"
                           "````http\n```\n<x>\n````\ntext [link](javascript:alert(1))")
    assert "<h1>Head &lt;b&gt;</h1>" in out and "<ul>" in out and "<strong>b</strong>" in out
    assert "<td><code>&lt;c&gt;</code></td>" in out and "<pre><code>```\n&lt;x&gt;</code></pre>" in out
    assert "<a " not in out and "javascript:alert(1)" in out          # links are never made clickable
    doc = to_html_document("T<i>", "x")
    assert "<title>T&lt;i&gt;</title>" in doc
