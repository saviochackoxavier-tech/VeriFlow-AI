#!/bin/sh
# VeriFlow AI container entrypoint.
#
# Zero-retention detail: gunicorn's --worker-tmp-dir is pointed at /dev/shm so
# any request body gunicorn buffers is spooled to RAM, never to the container
# filesystem. Django's own upload handler is memory-only and the 12 MiB guard
# rejects oversized payloads before they reach the forensic pipeline.
set -eu

cd /app

echo "[veriflow] applying migrations (audit metadata only)"
python manage.py migrate --noinput

echo "[veriflow] starting gunicorn on 0.0.0.0:${PORT:-8000}"
exec gunicorn veriflow.wsgi:application \
    --bind "0.0.0.0:${PORT:-8000}" \
    --workers "${GUNICORN_WORKERS:-2}" \
    --threads "${GUNICORN_THREADS:-2}" \
    --timeout "${GUNICORN_TIMEOUT:-120}" \
    --graceful-timeout 30 \
    --max-requests 2000 \
    --max-requests-jitter 200 \
    --worker-tmp-dir /dev/shm \
    --access-logfile - \
    --error-logfile -
