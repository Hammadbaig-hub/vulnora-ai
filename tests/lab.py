"""Test helpers around the local practice lab (no real network traffic is ever sent)."""

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from database.models import Program
from labs.practice_lab import app as lab_app

LAB_HOST = "lab.localhost"


class RecordingLab:
    """Wraps the practice lab, records every request and can 'fix' its vulnerabilities."""

    def __init__(self) -> None:
        self.requests: list[str] = []
        self.fixed = False

    def __call__(self, environ, start_response):
        query = environ.get("QUERY_STRING", "")
        self.requests.append(f"{environ.get('HTTP_HOST', '')}{environ.get('PATH_INFO', '')}" + (f"?{query}" if query else ""))
        if self.fixed:
            start_response("200 OK", [("Content-Type", "text/html")])
            return [b"<html><body>patched</body></html>"]
        return lab_app(environ, start_response)

    def hosts(self) -> set[str]:
        return {r.split("/", 1)[0] for r in self.requests}

    def transport(self) -> httpx.WSGITransport:
        return httpx.WSGITransport(app=self)


@pytest.fixture
def lab():
    return RecordingLab()


@pytest.fixture
def lab_client(database, lab, tmp_path):
    app = create_app(database=database, http_transport=lab.transport(), evidence_dir=tmp_path / "evidence")
    with TestClient(app) as c:
        app.state.recon_engine.adapters = {}            # no subfinder in tests
        app.state.enforcer.global_max_rps = 1000        # speed: lift the rate limit
        yield c


def make_lab_program(client, database, name="Lab", rules=("http://lab.localhost/",), platform="hackerone") -> int:
    pid = client.post("/api/programs", json={"name": name, "platform": platform}).json()["id"]
    with database.session() as db:
        db.get(Program, pid).max_requests_per_second = 1000
    for rule in rules:
        rule_type = "out_of_scope" if rule.startswith("!") else "in_scope"
        res = client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": rule_type, "value": rule.lstrip("!")})
        assert res.status_code == 201, res.text
    return pid


def recon(client, pid) -> dict:
    res = client.post(f"/api/programs/{pid}/recon", json={"passive": False, "use_subfinder": False})
    assert res.status_code == 202, res.text
    return client.get(f"/api/scans/{res.json()['id']}").json()


def run_checks(client, pid, checks=None, **extra) -> dict:
    body = {"checks": checks or ["headers", "cors", "open_redirect", "reflection", "git_exposure"],
            "confirm_authorized": True, **extra}
    res = client.post(f"/api/programs/{pid}/checks", json=body)
    assert res.status_code == 202, res.text
    return client.get(f"/api/scans/{res.json()['id']}").json()
