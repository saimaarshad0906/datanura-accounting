#!/usr/bin/env sh
set -eu

PORT="${PORT:-8080}"
# Kept at a single worker by default: the SQLite ledger is written in place and
# the balance checks assume serialised posting. Override only if you know the
# deployment can take it.
WORKERS="${DATANURA_WORKERS:-1}"
TIMEOUT="${DATANURA_TIMEOUT:-120}"

if command -v gunicorn >/dev/null 2>&1; then
  exec gunicorn backend.app:app --bind "0.0.0.0:${PORT}" --workers "${WORKERS}" --timeout "${TIMEOUT}"
fi

if command -v python >/dev/null 2>&1; then
  exec python -m flask --app backend.app run --host 0.0.0.0 --port "${PORT}"
fi

exec python3 -m flask --app backend.app run --host 0.0.0.0 --port "${PORT}"
