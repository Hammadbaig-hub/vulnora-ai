"""Phase 4: AI API endpoints."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from database.models import Asset, Endpoint, Program, ScopeRule


class FakeOllama:
    def __init__(self):
        self.up = True

    def handler(self, request):
        if not self.up:
            raise httpx.ConnectError("refused", request=request)
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "llama3.2:3b"}]})
        body = json.loads(request.content)
        if body["format"].get("title") == "PingResult":
            return httpx.Response(200, json={"message": {"content": '{"status": "ok"}'}})
        reply = {"summary": "Model summary", "hypotheses": [
            {"category": "authentication", "title": "Login form", "target_url": "https://app.acme.test/login",
             "rationale": "Entry point", "safe_checks": ["check lockout with 3 attempts"], "priority": "medium",
             "confidence": 0.3}]}
        return httpx.Response(200, json={"message": {"content": json.dumps(reply)}})


@pytest.fixture
def fake():
    return FakeOllama()


@pytest.fixture
def client(database, fake):
    app = create_app(database=database, http_transport=httpx.MockTransport(fake.handler))
    with TestClient(app) as c:
        yield c


@pytest.fixture
def pid(database):
    with database.session() as db:
        p = Program(name="Acme", platform="custom")
        p.scope_rules.append(ScopeRule(rule_type="in_scope", target_type="wildcard", value="*.acme.test"))
        p.assets.append(Asset(host="app.acme.test", url="https://app.acme.test", in_scope=True, is_live=True,
                              technologies=["nginx"]))
        p.endpoints.append(Endpoint(url="https://app.acme.test/login", host="app.acme.test", path="/login",
                                    category="login", source="test", in_scope=True))
        db.add(p)
        db.flush()
        return p.id


def configure(client, provider="ollama", **extra):
    body = {"provider": provider, "base_url": "http://localhost:11434", "model": "llama3.2:3b", **extra}
    return client.put("/api/ai/settings", json=body)


def test_default_settings(client):
    s = client.get("/api/ai/settings").json()
    assert s["provider"] in ("none", "ollama", "openai_compatible") and s["is_local"] is True


def test_rules_only_analysis(client, pid):
    configure(client, provider="none")
    res = client.post(f"/api/programs/{pid}/ai/analyze")
    assert res.status_code == 202
    analysis = client.get(f"/api/ai/analyses/{res.json()['id']}").json()
    assert analysis["status"] == "completed" and analysis["engine"] == "rules"
    assert analysis["result"]["hypotheses"]


def test_ollama_analysis_and_test_button(client, pid):
    assert configure(client).status_code == 200
    test = client.post("/api/ai/test").json()
    assert test["ok"] is True and test["models"] == ["llama3.2:3b"]

    res = client.post(f"/api/programs/{pid}/ai/analyze").json()
    analysis = client.get(f"/api/ai/analyses/{res['id']}").json()
    assert analysis["engine"] == "ollama:llama3.2:3b"
    assert analysis["summary"] == "Model summary"
    assert analysis["result"]["hypotheses"][0]["target_url"] == "https://app.acme.test/login"
    assert client.get(f"/api/programs/{pid}/ai/analyses").json()[0]["id"] == res["id"]


def test_model_down_test_and_fallback(client, pid, fake):
    configure(client)
    fake.up = False
    test = client.post("/api/ai/test").json()
    assert test["ok"] is False and "cannot" in test["message"]
    res = client.post(f"/api/programs/{pid}/ai/analyze").json()
    analysis = client.get(f"/api/ai/analyses/{res['id']}").json()
    assert analysis["status"] == "completed" and analysis["engine"] == "rules"
    assert any("unavailable" in n for n in analysis["notes"])


def test_api_key_never_returned_or_logged(client):
    key = "sk-verysecretkey-1234567890abcdef"
    s = configure(client, provider="openai_compatible", api_key=key).json()
    assert s["api_key_set"] is True and s["api_key_hint"] == "…cdef"
    assert key not in json.dumps(client.get("/api/ai/settings").json())
    assert key not in json.dumps(client.get("/api/audit", params={"limit": 500}).json())
    # Saving again without a key keeps it; clear_api_key removes it.
    assert configure(client, provider="openai_compatible").json()["api_key_set"] is True
    assert configure(client, provider="openai_compatible", clear_api_key=True).json()["api_key_set"] is False


def test_settings_validation(client):
    assert configure(client, provider="magic").status_code == 422
    bad_url = {"provider": "ollama", "base_url": "http://user:pw@localhost:11434", "model": "m"}
    assert client.put("/api/ai/settings", json=bad_url).status_code == 422
    assert client.put("/api/ai/settings", json={**bad_url, "base_url": "ftp://x", }).status_code == 422
    assert configure(client, model="bad model; rm -rf").status_code == 422
    remote = client.put("/api/ai/settings", json={"provider": "openai_compatible",
                                                  "base_url": "https://api.example.com", "model": "m"}).json()
    assert remote["is_local"] is False


def test_analysis_404(client):
    assert client.post("/api/programs/999/ai/analyze").status_code == 404
    assert client.get("/api/ai/analyses/999").status_code == 404
