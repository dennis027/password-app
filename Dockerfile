# syntax=docker/dockerfile:1
# One-container deployment (Render): SPA + API + WebSocket + Celery + embedded Redis behind nginx on :10000.
# Postgres stays external (DATABASE_URL, e.g. Neon). For the multi-container stack see docker-compose.prod.yml.

FROM node:22-alpine AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
# same-origin build: API on /api, SPA at /
RUN npm run build

FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DJANGO_DEBUG=0
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends nginx redis-server \
    && rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled/* \
    && groupadd --system app && useradd --system --gid app --home /app --shell /usr/sbin/nologin app
WORKDIR /app
COPY backend/requirements.txt ./
RUN pip install -r requirements.txt
COPY --chown=app:app backend/ ./
RUN DJANGO_SECRET_KEY=build-only-$(head -c 32 /dev/urandom | base64 | tr -d '\n=') \
    DENPASS_PEPPER=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \
    DENPASS_FIELD_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \
    DENPASS_AUDIT_SIGNING_SEED=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \
    python manage.py collectstatic --noinput
COPY --from=web /web/dist /srv/www
COPY deploy/render/nginx.conf deploy/render/security_headers.conf deploy/render/proxy_params /etc/denpass/
COPY --chmod=755 deploy/render/start.sh /usr/local/bin/denpass-start
# pip is only needed at build time; its vendored libs trip image scanners
RUN pip uninstall -y pip && rm -rf /usr/local/lib/python3.13/ensurepip
USER app
EXPOSE 10000
CMD ["denpass-start"]
