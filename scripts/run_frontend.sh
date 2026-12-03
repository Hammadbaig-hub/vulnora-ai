#!/usr/bin/env bash
# Starts the dashboard on http://127.0.0.1:5173. Ctrl+C to stop.
set -euo pipefail
cd "$(dirname "$0")/../frontend"
exec npm run dev
