"""Shared FastAPI dependencies."""

from collections.abc import Iterator

from fastapi import Request
from sqlalchemy.orm import Session

from database.session import Database
from scope_manager.enforcer import ScopeEnforcer


def get_database(request: Request) -> Database:
    return request.app.state.database


def get_db(request: Request) -> Iterator[Session]:
    """One database session per request; commits if the request succeeds."""
    with get_database(request).session() as db:
        yield db


def get_enforcer(request: Request) -> ScopeEnforcer:
    return request.app.state.enforcer
