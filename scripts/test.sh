#!/usr/bin/env bash
# Runs backend tests and the frontend type-check/build.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "==> Backend tests"
.venv/bin/pytest -v
echo "==> Frontend type-check + build"
(cd frontend && npm run build)
echo "==> All checks passed"
