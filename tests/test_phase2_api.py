"""Phase 2: scope API endpoints."""

import pytest


@pytest.fixture
def pid(client):
    return client.post("/api/programs", json={"name": "Scope API"}).json()["id"]


def test_program_has_safe_default_methods(client, pid):
    assert client.get(f"/api/programs/{pid}").json()["allowed_methods"] == ["GET", "HEAD", "OPTIONS"]


def test_add_list_delete_rule(client, pid):
    res = client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "in_scope", "value": "*.Example.com"})
    assert res.status_code == 201, res.text
    rule = res.json()
    assert (rule["target_type"], rule["value"]) == ("wildcard", "*.example.com")

    dup = client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "in_scope", "value": "*.example.com"})
    assert dup.status_code == 409

    assert len(client.get(f"/api/programs/{pid}/scope").json()) == 1
    assert client.delete(f"/api/programs/{pid}/scope/rules/{rule['id']}").status_code == 204
    assert client.get(f"/api/programs/{pid}/scope").json() == []


def test_invalid_rule_rejected(client, pid):
    res = client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "in_scope", "value": "*.example.*"})
    assert res.status_code == 422
    assert "ambiguous" in res.json()["detail"]


def test_import_and_check(client, pid):
    content = "In scope:\n*.example.com\nOut of scope:\nadmin.example.com\n"
    res = client.post(f"/api/programs/{pid}/scope/import", json={"content": content})
    body = res.json()
    assert res.status_code == 200 and len(body["added"]) == 2

    again = client.post(f"/api/programs/{pid}/scope/import", json={"content": content}).json()
    assert again["added"] == [] and again["skipped_existing"] == 2

    check = lambda t, m="GET": client.post(f"/api/programs/{pid}/scope/check", json={"target": t, "method": m}).json()
    assert check("https://app.example.com/")["allowed"] is True
    assert check("https://admin.example.com/")["allowed"] is False
    assert check("https://google.com/")["allowed"] is False
    assert check("https://app.example.com/", "DELETE")["allowed"] is False

    actions = [e["action"] for e in client.get("/api/audit").json()]
    assert actions.count("scope.test") == 4 and "scope.imported" in actions
    # Manual tests do not inflate the dashboard's "blocked" counter.
    assert client.get("/api/stats").json()["out_of_scope_blocked"] == 0


def test_import_replace(client, pid):
    client.post(f"/api/programs/{pid}/scope/import", json={"content": "a.example.com"})
    client.post(f"/api/programs/{pid}/scope/import", json={"content": "b.example.com", "replace": True})
    assert [r["value"] for r in client.get(f"/api/programs/{pid}/scope").json()] == ["b.example.com"]


def test_update_program(client, pid):
    res = client.patch(f"/api/programs/{pid}", json={"allowed_methods": ["GET", "POST"], "is_active": False})
    assert res.status_code == 200
    assert res.json()["allowed_methods"] == ["GET", "POST"] and res.json()["is_active"] is False
    assert client.patch(f"/api/programs/{pid}", json={"allowed_methods": ["DELETE"]}).status_code == 422


def test_emergency_stop_endpoint(client, pid):
    client.post(f"/api/programs/{pid}/scope/rules", json={"rule_type": "in_scope", "value": "app.example.com"})
    assert client.post("/api/scope/emergency-stop", json={"active": True}).json()["emergency_stop"] is True
    res = client.post(f"/api/programs/{pid}/scope/check", json={"target": "app.example.com"}).json()
    assert res["allowed"] is False and "emergency" in res["reason"]
    assert client.get("/api/scope/status").json()["emergency_stop"] is True
    client.post("/api/scope/emergency-stop", json={"active": False})
    assert client.post(f"/api/programs/{pid}/scope/check", json={"target": "app.example.com"}).json()["allowed"]


def test_scope_routes_404_for_missing_program(client):
    assert client.get("/api/programs/999/scope").status_code == 404
    assert client.post("/api/programs/999/scope/check", json={"target": "x.com"}).status_code == 404
