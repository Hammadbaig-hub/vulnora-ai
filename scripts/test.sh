#!/usr/bin/env bash
# Runs backend tests, frontend tests and the frontend type-check/build.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "==> Backend tests"
.venv/bin/pytest -v
echo "==> Frontend tests"
(cd frontend && npm test)
echo "==> Frontend type-check + build"
(cd frontend && npm run build)
echo "==> All checks passed"
