#!/usr/bin/env bash
# Starts the deliberately vulnerable LOCAL practice lab on http://127.0.0.1:8081 (loopback only).
# In-scope rule to add for it in the Scope Manager:  http://127.0.0.1:8081/
set -euo pipefail
cd "$(dirname "$0")/.."
exec .venv/bin/python -m labs.practice_lab "$@"
