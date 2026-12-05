"""Shared test fixtures. Each test gets a fresh, temporary SQLite database and evidence folder."""

import pytest
from fastapi.testclient import TestClient

from backend.config import get_settings
from backend.main import create_app
from database.session import Database


@pytest.fixture(autouse=True)
def _isolated_settings(tmp_path):
    """No test writes into the real data/evidence folder.

    Network features are OFF by default in the real app. Most tests exercise recon /
    safe checks against fake or in-process targets, so they start with the feature on;
    tests of the default-off behaviour use the `network_off` fixture.
    """
    settings = get_settings()
    original = settings.evidence_dir, settings.network_features_default, settings.dns_guard
    settings.evidence_dir = tmp_path / "evidence"
    settings.network_features_default = True
    # Tests never resolve real DNS. The DNS guard has its own tests with a fake resolver.
    settings.dns_guard = False
    yield
    settings.evidence_dir, settings.network_features_default, settings.dns_guard = original


@pytest.fixture
def network_off():
    settings = get_settings()
    settings.network_features_default = False
    yield
    settings.network_features_default = True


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
