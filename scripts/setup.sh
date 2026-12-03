#!/usr/bin/env bash
# One-time setup: Python virtualenv + packages, frontend packages, .env, database.
# Run from anywhere:  bash scripts/setup.sh
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> Creating Python virtual environment (.venv)"
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

echo "==> Creating .env from .env.example (if missing)"
[ -f .env ] || cp .env.example .env

echo "==> Creating database tables"
.venv/bin/python -m database.init_db

echo "==> Installing frontend packages"
(cd frontend && npm install)

echo "==> Setup complete. Run: bash scripts/test.sh"
