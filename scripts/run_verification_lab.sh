#!/usr/bin/env bash
# Starts the synthetic LOCAL verification lab on http://127.0.0.1:8082 (loopback only).
# Every vulnerability class has a vulnerable (/v/...) and a secure (/s/...) variant.
# Program setup: in-scope rule  http://127.0.0.1:8082/   allowed methods  GET,HEAD,OPTIONS,POST
set -euo pipefail
cd "$(dirname "$0")/.."
exec .venv/bin/python -m labs.verification_lab "$@"
