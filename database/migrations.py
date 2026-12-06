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

SCHEMA_VERSION = 7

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
    # Version 6: archive, asset inventory, references
    ("programs", "description", "TEXT"),
    ("programs", "archived", "BOOLEAN NOT NULL DEFAULT FALSE"),
    ("assets", "verification_status", "VARCHAR(20) NOT NULL DEFAULT 'unverified'"),
    ("assets", "updated_at", "TIMESTAMP WITH TIME ZONE"),
    ("assets", "history", "JSON NOT NULL DEFAULT '[]'"),
    ("findings", "reference_links", "TEXT"),
    # Version 7: scope registry, endpoint classification, evidence-based finding classification
    ("assets", "scope_status", "VARCHAR(20)"),
    ("endpoints", "function", "VARCHAR(40)"),
    ("endpoints", "analysis", "JSON NOT NULL DEFAULT '{}'"),
    ("findings", "classification", "VARCHAR(30)"),
    ("findings", "fp_warnings", "JSON NOT NULL DEFAULT '[]'"),
    ("findings", "evidence_refs", "JSON NOT NULL DEFAULT '[]'"),
    ("findings", "analysis_run_id", "INTEGER"),
]

# One-time data changes, applied when the stored schema version is below the key.
# They only rename status values; no row is deleted.
_DATA_MIGRATIONS: dict[int, list[str]] = {
    6: [
        "UPDATE findings SET status = 'submitted' WHERE status = 'reported'",
        "UPDATE reports SET status = 'approved' WHERE status = 'ready'",
        "UPDATE assets SET verification_status = 'verified' WHERE is_live = TRUE",
        "UPDATE assets SET verification_status = 'unreachable' WHERE is_live = FALSE",
    ],
    # Fill the new classification columns from data that already exists. Nothing is deleted.
    7: [
        "UPDATE assets SET scope_status = 'in_scope' WHERE scope_status IS NULL AND in_scope = TRUE",
        "UPDATE assets SET scope_status = 'out_of_scope' WHERE scope_status IS NULL AND in_scope = FALSE "
        "AND scope_reason LIKE '%out-of-scope rule%'",
        "UPDATE assets SET scope_status = 'invalid' WHERE scope_status IS NULL AND in_scope = FALSE "
        "AND scope_reason LIKE 'invalid target%'",
        "UPDATE assets SET scope_status = 'unknown' WHERE scope_status IS NULL",
        "UPDATE findings SET classification = 'false_positive' WHERE classification IS NULL "
        "AND status = 'false_positive'",
        "UPDATE findings SET classification = 'hypothesis' WHERE classification IS NULL AND source = 'ai_hypothesis'",
        "UPDATE findings SET classification = 'potential' WHERE classification IS NULL AND status = 'potential'",
        "UPDATE findings SET classification = 'needs_review' WHERE classification IS NULL",
    ],
}

# (index name, table, column) - names match what SQLAlchemy's index=True creates.
_ADDED_INDEXES: list[tuple[str, str, str]] = [
    ("ix_findings_fingerprint", "findings", "fingerprint"),
    ("ix_assets_scope_status", "assets", "scope_status"),
    ("ix_findings_classification", "findings", "classification"),
    ("ix_findings_analysis_run_id", "findings", "analysis_run_id"),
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
            current = int(row[0]) if row and str(row[0]).isdigit() else 0
            for version, statements in sorted(_DATA_MIGRATIONS.items()):
                if current < version:
                    for statement in statements:
                        table = statement.split()[1]
                        if table in tables:
                            conn.execute(text(statement))
                    applied.append(f"data v{version}")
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
