"""Schema upgrades keep every existing row (database created by Phase 1-4 code)."""

import sqlite3

from fastapi.testclient import TestClient

from backend.main import create_app
from database.migrations import SCHEMA_VERSION, upgrade
from database.session import Database

# Exact DDL of a database created by the Phase 4 release.
OLD_SCHEMA = """
CREATE TABLE programs (id INTEGER NOT NULL, name VARCHAR(200) NOT NULL, platform VARCHAR(20) NOT NULL,
 program_url VARCHAR(500), policy_notes TEXT, max_requests_per_second FLOAT NOT NULL, is_active BOOLEAN NOT NULL,
 created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL,
 allowed_methods VARCHAR(100) NOT NULL DEFAULT 'GET,HEAD,OPTIONS', extra_headers JSON NOT NULL DEFAULT '{}',
 PRIMARY KEY (id), UNIQUE (name));
CREATE TABLE audit_logs (id INTEGER NOT NULL, timestamp DATETIME NOT NULL, actor VARCHAR(50) NOT NULL,
 action VARCHAR(100) NOT NULL, target VARCHAR(2000), decision VARCHAR(20) NOT NULL, program_id INTEGER,
 details JSON NOT NULL, PRIMARY KEY (id));
CREATE TABLE findings (id INTEGER NOT NULL, program_id INTEGER NOT NULL, scan_id INTEGER, asset_id INTEGER,
 title VARCHAR(300) NOT NULL, category VARCHAR(60) NOT NULL, severity VARCHAR(20) NOT NULL,
 status VARCHAR(20) NOT NULL, confidence FLOAT NOT NULL, description TEXT, fp_reasoning TEXT,
 duplicate_of_id INTEGER, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, PRIMARY KEY (id),
 FOREIGN KEY(program_id) REFERENCES programs (id) ON DELETE CASCADE);
CREATE TABLE evidence (id INTEGER NOT NULL, finding_id INTEGER NOT NULL, url VARCHAR(2000) NOT NULL,
 method VARCHAR(10) NOT NULL, request_text TEXT, response_text TEXT, status_code INTEGER,
 response_headers JSON NOT NULL, summary TEXT, reproduction_steps TEXT, scope_check TEXT,
 captured_at DATETIME NOT NULL, PRIMARY KEY (id), FOREIGN KEY(finding_id) REFERENCES findings (id) ON DELETE CASCADE);
CREATE TABLE reports (id INTEGER NOT NULL, finding_id INTEGER NOT NULL, title VARCHAR(300) NOT NULL,
 platform VARCHAR(20) NOT NULL, content_markdown TEXT NOT NULL, created_at DATETIME NOT NULL, PRIMARY KEY (id),
 FOREIGN KEY(finding_id) REFERENCES findings (id) ON DELETE CASCADE);
CREATE TABLE app_settings ("key" VARCHAR(100) NOT NULL, value TEXT NOT NULL, updated_at DATETIME NOT NULL,
 PRIMARY KEY ("key"));
INSERT INTO programs VALUES (1, 'Old Program', 'hackerone', 'https://hackerone.com/old', 'notes', 2.0, 1,
 '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'GET,HEAD', '{"X-Bug-Bounty": "me"}');
INSERT INTO findings VALUES (1, 1, NULL, NULL, 'Old XSS', 'xss', 'medium', 'confirmed', 0.8, 'desc', NULL, NULL,
 '2026-01-02 00:00:00', '2026-01-02 00:00:00');
INSERT INTO evidence VALUES (1, 1, 'https://a.test/', 'GET', 'GET / HTTP/1.1', 'HTTP/1.1 200', 200, '{}', 's',
 NULL, NULL, '2026-01-02 00:00:00');
INSERT INTO reports VALUES (1, 1, 'Old report', 'hackerone', '# Old', '2026-01-03 00:00:00');
INSERT INTO audit_logs VALUES (1, '2026-01-01 00:00:00', 'user', 'program.created', 'Old Program', 'info', 1, '{}');
INSERT INTO app_settings VALUES ('ai.provider', 'ollama', '2026-01-01 00:00:00');
"""


def make_old_db(path):
    con = sqlite3.connect(path)
    con.executescript(OLD_SCHEMA)
    con.commit()
    con.close()


def test_upgrade_preserves_data_and_adds_columns(tmp_path):
    path = tmp_path / "old.db"
    make_old_db(path)
    db = Database(f"sqlite:///{path}")
    db.create_all()
    assert upgrade(db.engine) == []                  # idempotent: nothing left to do
    db.dispose()

    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    program = con.execute("SELECT * FROM programs").fetchone()
    assert program["name"] == "Old Program" and program["extra_headers"] == '{"X-Bug-Bounty": "me"}'
    assert program["platform_handle"] is None
    finding = con.execute("SELECT * FROM findings").fetchone()
    assert (finding["title"], finding["status"], finding["source"], finding["details"]) == (
        "Old XSS", "confirmed", "manual", "{}")
    ev = con.execute("SELECT * FROM evidence").fetchone()
    assert ev["kind"] == "http" and ev["redacted"] == 1 and ev["request_text"] == "GET / HTTP/1.1"
    assert con.execute("SELECT status FROM reports").fetchone()[0] == "draft"
    assert con.execute("SELECT count(*) FROM audit_logs").fetchone()[0] == 1
    assert con.execute("SELECT value FROM app_settings WHERE key='ai.provider'").fetchone()[0] == "ollama"
    assert con.execute("SELECT value FROM app_settings WHERE key='schema_version'").fetchone()[0] == str(SCHEMA_VERSION)
    indexes = {r[1] for r in con.execute("PRAGMA index_list(findings)")}
    assert "ix_findings_fingerprint" in indexes
    con.close()


def test_old_data_works_through_the_api(tmp_path):
    path = tmp_path / "old.db"
    make_old_db(path)
    db = Database(f"sqlite:///{path}")
    with TestClient(create_app(database=db, evidence_dir=tmp_path / "ev")) as c:
        assert c.get("/api/programs").json()[0]["platform_handle"] is None
        f = c.get("/api/findings/1").json()
        assert f["title"] == "Old XSS" and f["evidence"][0]["kind"] == "http"
        assert c.get("/api/reports/1").json()["status"] == "draft"
        assert c.get("/api/dashboard").json()["stats"]["findings_confirmed"] == 1
        assert c.get("/api/ai/settings").json()["provider"] == "ollama"
    db.dispose()
