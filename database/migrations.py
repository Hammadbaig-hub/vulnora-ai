"""Tiny forward-only schema upgrades for existing databases.

`create_all` makes new tables but never changes existing ones. Each entry here
adds a column that a later phase introduced, if it is missing. Works on SQLite
and PostgreSQL. Safe to run on every startup.
"""

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

# (table, column, SQL type + default)
_ADDED_COLUMNS: list[tuple[str, str, str]] = [
    ("programs", "allowed_methods", "VARCHAR(100) NOT NULL DEFAULT 'GET,HEAD,OPTIONS'"),
    # Phase 3
    ("programs", "extra_headers", "JSON NOT NULL DEFAULT '{}'"),
    ("assets", "http_status", "INTEGER"),
    ("assets", "title", "VARCHAR(300)"),
    ("assets", "web_server", "VARCHAR(200)"),
    ("assets", "last_checked_at", "TIMESTAMP WITH TIME ZONE"),
    ("scans", "options", "JSON NOT NULL DEFAULT '{}'"),
    ("scans", "stats", "JSON NOT NULL DEFAULT '{}'"),
]


def upgrade(engine: Engine) -> list[str]:
    applied: list[str] = []
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table, column, ddl in _ADDED_COLUMNS:
            if table not in tables:
                continue
            existing = {c["name"] for c in inspector.get_columns(table)}
            if column not in existing:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))
                applied.append(f"{table}.{column}")
    return applied
