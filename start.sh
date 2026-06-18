#!/usr/bin/env bash
# Launch script for samsa-detect.
#
# No-PII rule (Code Measure 2.1): gunicorn/uvicorn access logging is disabled
# because the access log records the client IP, which this public detection
# service must never log. Application-level structlog events (which carry no
# client address) remain enabled.
set -euo pipefail

HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-8080}"
WORKERS="${WORKERS_COUNT:-2}"
LOG_LEVEL="${GUNICORN_LOG_LEVEL:-info}"

exec gunicorn "app.application:get_app()" \
    --worker-class uvicorn.workers.UvicornWorker \
    --workers "${WORKERS}" \
    --bind "${HOST}:${PORT}" \
    --log-level "${LOG_LEVEL}" \
    --access-logfile /dev/null \
    --timeout 30
