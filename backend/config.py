"""Application settings.

Values come from (highest priority first):
  1. Environment variables starting with BUGHUNTER_
  2. The .env file in the project root
  3. The defaults below
"""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = PROJECT_ROOT / "logs"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_prefix="BUGHUNTER_",
        extra="ignore",
    )

    app_name: str = "AI Bug Hunter"
    environment: str = "development"
    log_level: str = "INFO"

    # SQLite by default. Use postgresql+psycopg://user:pass@host/db for PostgreSQL.
    database_url: str = f"sqlite:///{DATA_DIR / 'bughunter.db'}"

    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # Safety: global ceiling for requests per second to a single target.
    default_requests_per_second: float = 2.0

    # Network features (recon, safe checks, re-checks) are OFF until the researcher
    # turns them on in the app (Reconnaissance page). This is only the default.
    network_features_default: bool = False

    # Scope-bypass protection: before any request, resolve the host and block it if it points at a
    # private / loopback / link-local / metadata address that the scope does not list explicitly.
    dns_guard: bool = True

    # Log format: "text" (human readable) or "json" (one JSON object per line).
    log_format: str = "text"

    # AI provider settings (used from Phase 4).
    ai_provider: str = "none"
    ai_base_url: str = "http://localhost:11434"
    ai_model: str = "llama3.2:3b"
    ai_api_key: str = ""

    # Where evidence attachments (screenshots, logs) are stored. Files are named by SHA-256.
    evidence_dir: Path = DATA_DIR / "evidence"
    # Largest evidence attachment accepted, in bytes.
    max_evidence_bytes: int = 8 * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    return Settings()
