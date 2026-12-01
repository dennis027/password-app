#!/usr/bin/env bash
# Runs the whole app in one container: embedded Redis, migrations, Celery (worker + beat),
# gunicorn (API + WebSocket) and nginx (SPA + reverse proxy on :10000).
# If any process exits, the container exits and Render restarts it.
set -euo pipefail

# This image is production-only and same-origin (SPA + API on one URL): ignore leftovers from
# debug runs or the old GitHub Pages split, which would otherwise break login or refuse to start.
export DJANGO_DEBUG=0
unset REFRESH_COOKIE_SAMESITE REFRESH_COOKIE_SECURE DENPASS_CORS_ORIGINS DENPASS_APP_URL
if [ -n "${RENDER_EXTERNAL_URL:-}" ]; then
  # Default to this service's own URL; a custom domain can still be set via DENPASS_PUBLIC_ORIGIN.
  case "${DENPASS_PUBLIC_ORIGIN:-}" in *github.io*|"") unset DENPASS_PUBLIC_ORIGIN WEBAUTHN_RP_ID WEBAUTHN_ORIGINS ;; esac
fi

# Embedded Redis only: ignore any REDIS_URL left over from an external instance.
export REDIS_URL="redis://127.0.0.1:6379/0"
unset CELERY_BROKER_URL
# nginx sends health checks with Host 127.0.0.1
export DJANGO_ALLOWED_HOSTS="${DJANGO_ALLOWED_HOSTS:+${DJANGO_ALLOWED_HOSTS},}127.0.0.1"
export TRUSTED_PROXY_COUNT="${TRUSTED_PROXY_COUNT:-1}"

trap 'kill -TERM $(jobs -p) 2>/dev/null; wait' TERM INT

mkdir -p /tmp/nginx

redis-server --bind 127.0.0.1 --port 6379 --dir /tmp --save "" --appendonly no \
  --maxmemory "${REDIS_MAXMEMORY:-64mb}" --maxmemory-policy volatile-lru --daemonize no &
for _ in $(seq 50); do redis-cli -h 127.0.0.1 ping >/dev/null 2>&1 && break; sleep 0.2; done

python manage.py migrate --noinput

celery -A config worker -B -l info --concurrency "${CELERY_CONCURRENCY:-1}" \
  --schedule /tmp/celerybeat-schedule &

gunicorn config.asgi:application -k uvicorn.workers.UvicornWorker -b 127.0.0.1:8000 \
  -w "${WEB_CONCURRENCY:-2}" --access-logfile - --forwarded-allow-ips 127.0.0.1 --no-control-socket &

nginx -c /etc/denpass/nginx.conf -e stderr -g 'daemon off;' &

wait -n
echo "denpass: a process exited, stopping the container" >&2
kill -TERM $(jobs -p) 2>/dev/null || true
exit 1
