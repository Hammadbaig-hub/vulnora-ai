"""Phase 1 tests: health, stats, programs and audit log over the HTTP API."""


def test_health_reports_ok(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"
    assert body["version"] == "0.1.0"


def test_stats_start_at_zero(client):
    res = client.get("/api/stats")
    assert res.status_code == 200
    assert all(value == 0 for value in res.json().values())


def test_create_list_get_program(client):
    res = client.post(
        "/api/programs",
        json={"name": "Example Corp", "platform": "hackerone", "program_url": "https://hackerone.com/example"},
    )
    assert res.status_code == 201, res.text
    program = res.json()
    assert program["name"] == "Example Corp"
    assert program["platform"] == "hackerone"

    listed = client.get("/api/programs").json()
    assert [p["id"] for p in listed] == [program["id"]]
    assert client.get(f"/api/programs/{program['id']}").status_code == 200
    assert client.get("/api/stats").json()["programs"] == 1


def test_duplicate_program_name_rejected(client):
    client.post("/api/programs", json={"name": "Dup"})
    assert client.post("/api/programs", json={"name": "Dup"}).status_code == 409


def test_invalid_input_rejected(client):
    assert client.post("/api/programs", json={"name": "X", "platform": "nope"}).status_code == 422
    # Rate limit above the hard cap of 20 req/s is refused.
    assert client.post("/api/programs", json={"name": "Fast", "max_requests_per_second": 500}).status_code == 422


def test_rate_limit_clamped_to_global_ceiling(client):
    res = client.post("/api/programs", json={"name": "Clamp", "max_requests_per_second": 15})
    assert res.json()["max_requests_per_second"] == 2.0  # default global ceiling


def test_actions_are_audited(client):
    program = client.post("/api/programs", json={"name": "Audited"}).json()
    client.delete(f"/api/programs/{program['id']}")

    actions = [entry["action"] for entry in client.get("/api/audit").json()]
    assert actions[:2] == ["program.deleted", "program.created"]
    assert "app.started" in actions


def test_delete_missing_program_404(client):
    assert client.delete("/api/programs/999").status_code == 404


def test_timestamps_are_timezone_aware(client):
    """Times must carry a UTC offset so the browser shows correct local time."""
    program = client.post("/api/programs", json={"name": "TZ"}).json()
    entry = client.get("/api/audit").json()[0]
    for value in (program["created_at"], entry["timestamp"]):
        assert value.endswith("Z") or value.endswith("+00:00"), value
