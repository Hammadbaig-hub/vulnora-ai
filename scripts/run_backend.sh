#!/usr/bin/env bash
# Starts the API on http://127.0.0.1:8000 (local machine only). Ctrl+C to stop.
set -euo pipefail
cd "$(dirname "$0")/.."
exec .venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
