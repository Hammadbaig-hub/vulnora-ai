"""Shared test fixtures. Each test gets a fresh, temporary SQLite database and evidence folder."""

import pytest
from fastapi.testclient import TestClient

from backend.config import get_settings
from backend.main import create_app
from database.session import Database


@pytest.fixture(autouse=True)
def _isolated_evidence_dir(tmp_path):
    """No test ever writes into the real data/evidence folder."""
    settings = get_settings()
    original = settings.evidence_dir
    settings.evidence_dir = tmp_path / "evidence"
    yield
    settings.evidence_dir = original


@pytest.fixture
def database(tmp_path):
    db = Database(f"sqlite:///{tmp_path / 'test.db'}")
    db.create_all()
    yield db
    db.dispose()


@pytest.fixture
def client(database, tmp_path):
    app = create_app(database=database, evidence_dir=tmp_path / "evidence")
    with TestClient(app) as test_client:  # "with" runs startup/shutdown
        yield test_client
