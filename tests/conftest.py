"""Shared test fixtures. Each test gets a fresh, temporary SQLite database."""

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from database.session import Database


@pytest.fixture
def database(tmp_path):
    db = Database(f"sqlite:///{tmp_path / 'test.db'}")
    db.create_all()
    yield db
    db.dispose()


@pytest.fixture
def client(database):
    app = create_app(database=database)
    with TestClient(app) as test_client:  # "with" runs startup/shutdown
        yield test_client
