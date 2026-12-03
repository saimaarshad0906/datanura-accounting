#!/usr/bin/env sh
set -eu

PORT="${PORT:-8080}"

if command -v gunicorn >/dev/null 2>&1; then
  exec gunicorn backend.app:app --bind "0.0.0.0:${PORT}" --workers 1 --timeout 120
fi

if command -v python >/dev/null 2>&1; then
  exec python -m flask --app backend.app run --host 0.0.0.0 --port "${PORT}"
fi

exec python3 -m flask --app backend.app run --host 0.0.0.0 --port "${PORT}"
