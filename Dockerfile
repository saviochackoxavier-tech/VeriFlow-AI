# syntax=docker/dockerfile:1
# VeriFlow AI - production image (Stage 4)
#
# Design notes:
#   * python:3.11-slim keeps the image small (~180 MB) — no CUDA, no PyTorch.
#   * Non-root user, read-only root filesystem friendly (see docker-compose.yml).
#   * Static files are collected at build time; WhiteNoise serves them from the
#     app process, so no nginx sidecar and no writable static volume.
#   * No media directory exists: uploads live in RAM and are discarded.
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DJANGO_SETTINGS_MODULE=veriflow.settings \
    DJANGO_DEBUG=0 \
    PORT=8000

WORKDIR /app

# Runtime libs for Pillow/psycopg wheels are bundled, so only minimal OS deps.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libjpeg62-turbo \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system veriflow \
 && useradd --system --gid veriflow --no-create-home --home-dir /app \
      --shell /usr/sbin/nologin veriflow

COPY requirements.txt requirements-prod.txt ./
RUN pip install --no-cache-dir -r requirements-prod.txt

COPY --chown=veriflow:veriflow . .

# Collect static assets at build time with throwaway values. The real secret and
# hostnames are injected at runtime by the platform.
RUN chmod +x /app/docker/entrypoint.sh \
 && mkdir -p /app/data /app/staticfiles \
 && DJANGO_SECRET_KEY="build-only-secret-not-used-at-runtime-000000" \
    DJANGO_ALLOWED_HOSTS="localhost" \
    python manage.py collectstatic --noinput --clear \
 && chown -R veriflow:veriflow /app/data /app/staticfiles

USER veriflow
EXPOSE 8000

# Liveness probe: cheap JSON endpoint, no cloud egress.
HEALTHCHECK --interval=30s --timeout=6s --start-period=25s --retries=3 \
  CMD python -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health/', timeout=4).status == 200 else 1)"

ENTRYPOINT ["/app/docker/entrypoint.sh"]
