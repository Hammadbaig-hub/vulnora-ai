"""Tiny forward-only schema upgrades for existing databases.

`create_all` makes new tables but never changes existing ones. Each entry here
adds a column or index that a later phase introduced, if it is missing.

Rules that keep your data safe:
  * Additive only: columns are added, never dropped, renamed or retyped.
  * Every added column is NULL-able or has a DEFAULT, so old rows stay valid.
  * Works on SQLite and PostgreSQL. Safe (idempotent) to run on every startup.
The schema version reached is stored in app_settings under "schema_version".
"""

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

SCHEMA_VERSION = 5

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
    # Phase 5-7: programs, findings, evidence, reports
    ("programs", "platform_handle", "VARCHAR(200)"),
    ("findings", "affected_url", "VARCHAR(2000)"),
    ("findings", "impact", "TEXT"),
    ("findings", "steps_to_reproduce", "TEXT"),
    ("findings", "remediation", "TEXT"),
    ("findings", "cwe", "VARCHAR(20)"),
    ("findings", "source", "VARCHAR(30) NOT NULL DEFAULT 'manual'"),
    ("findings", "check_id", "VARCHAR(60)"),
    ("findings", "fingerprint", "VARCHAR(64)"),
    ("findings", "details", "JSON NOT NULL DEFAULT '{}'"),
    ("findings", "reviewed_at", "TIMESTAMP WITH TIME ZONE"),
    ("evidence", "kind", "VARCHAR(20) NOT NULL DEFAULT 'http'"),
    ("evidence", "sha256", "VARCHAR(64)"),
    ("evidence", "file_name", "VARCHAR(255)"),
    ("evidence", "content_type", "VARCHAR(100)"),
    ("evidence", "file_size", "INTEGER"),
    ("evidence", "storage_path", "VARCHAR(500)"),
    ("evidence", "redacted", "BOOLEAN NOT NULL DEFAULT TRUE"),
    ("reports", "status", "VARCHAR(20) NOT NULL DEFAULT 'draft'"),
    ("reports", "updated_at", "TIMESTAMP WITH TIME ZONE"),
]

# (index name, table, column) - names match what SQLAlchemy's index=True creates.
_ADDED_INDEXES: list[tuple[str, str, str]] = [
    ("ix_findings_fingerprint", "findings", "fingerprint"),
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
        for name, table, column in _ADDED_INDEXES:
            if table not in tables:
                continue
            if name not in {ix["name"] for ix in inspector.get_indexes(table)}:
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({column})"))
                applied.append(f"index {name}")
        if "app_settings" in tables:
            row = conn.execute(text("SELECT value FROM app_settings WHERE key = 'schema_version'")).first()
            if row is None:
                conn.execute(
                    text("INSERT INTO app_settings (key, value, updated_at) VALUES ('schema_version', :v, CURRENT_TIMESTAMP)"),
                    {"v": str(SCHEMA_VERSION)},
                )
            elif row[0] != str(SCHEMA_VERSION):
                conn.execute(
                    text("UPDATE app_settings SET value = :v, updated_at = CURRENT_TIMESTAMP WHERE key = 'schema_version'"),
                    {"v": str(SCHEMA_VERSION)},
                )
    return applied
