#!/usr/bin/env bash
# Load .env if present and run uvicorn for local development.
set -e
cd "$(dirname "$0")/.."
if [[ -f .env ]]; then
  set -a
  source .env
  set +a
fi
if [[ -x .venv/bin/uvicorn ]]; then
  exec .venv/bin/uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
fi
exec uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
