"""DenPass settings. Everything security-relevant comes from the environment.

The process refuses to start in production (DEBUG=0) when a required secret is
missing, too short, or obviously a placeholder.
"""

from __future__ import annotations

import base64
import os
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent


def env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(name, default)


def env_bool(name: str, default: bool = False) -> bool:
    return env(name, "1" if default else "0").strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    return int(env(name, str(default)))


def env_secret_bytes(name: str, min_len: int = 32) -> bytes:
    raw = env(name)
    if not raw:
        raise ImproperlyConfigured(f"{name} must be set (run scripts/init-env.sh)")
    try:
        value = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except ValueError as exc:
        raise ImproperlyConfigured(f"{name} must be base64url") from exc
    if len(value) < min_len:
        raise ImproperlyConfigured(f"{name} must decode to at least {min_len} bytes")
    return value


DEBUG = env_bool("DJANGO_DEBUG", False)
TESTING = env_bool("DENPASS_TESTING", False)

SECRET_KEY = env("DJANGO_SECRET_KEY") or ""
if len(SECRET_KEY) < 50 or "change-me" in SECRET_KEY:
    raise ImproperlyConfigured("DJANGO_SECRET_KEY must be set to a long random value")

# Server-side secrets (never stored in the database):
DENPASS_PEPPER = env_secret_bytes("DENPASS_PEPPER")  # HMAC key for auth verifiers
DENPASS_FIELD_KEY = env_secret_bytes("DENPASS_FIELD_KEY")  # encrypts TOTP secrets at rest
DENPASS_AUDIT_SIGNING_SEED = env_secret_bytes("DENPASS_AUDIT_SIGNING_SEED")  # Ed25519 seed for audit checkpoints

ALLOWED_HOSTS = [h.strip() for h in (env("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1") or "").split(",") if h.strip()]
if render_host := env("RENDER_EXTERNAL_HOSTNAME"):  # set automatically on Render (<service>.onrender.com)
    ALLOWED_HOSTS.append(render_host)
# scheme://host[:port] only. On Render it defaults to the service URL (RENDER_EXTERNAL_URL).
PUBLIC_ORIGIN = (env("DENPASS_PUBLIC_ORIGIN") or env("RENDER_EXTERNAL_URL") or "http://localhost:5173").rstrip("/")
CSRF_TRUSTED_ORIGINS = [PUBLIC_ORIGIN]
# Base URL of the web app for links in emails / redirects. Differs from PUBLIC_ORIGIN when the SPA is
# served under a path, e.g. GitHub Pages: https://user.github.io/password-app
APP_URL = (env("DENPASS_APP_URL") or PUBLIC_ORIGIN).rstrip("/")
# Shared demo accounts (comma-separated emails): new devices are approved automatically so anyone with
# the published password can sign in, and account-level changes (password, MFA, deletion, recovery) are refused.
DEMO_ACCOUNTS = frozenset(e.strip().lower() for e in (env("DENPASS_DEMO_ACCOUNTS", "") or "").split(",") if e.strip())
# Cross-origin SPA (frontend and API on different origins). Empty = same-origin deployment, no CORS headers.
CORS_ALLOWED_ORIGINS = [o.strip().rstrip("/") for o in (env("DENPASS_CORS_ORIGINS", "") or "").split(",") if o.strip()]

WEBAUTHN_RP_ID = env("WEBAUTHN_RP_ID") or (urlsplit(PUBLIC_ORIGIN).hostname or "localhost")
WEBAUTHN_RP_NAME = env("WEBAUTHN_RP_NAME", "DenPass")
WEBAUTHN_ORIGINS = [o.strip() for o in (env("WEBAUTHN_ORIGINS", PUBLIC_ORIGIN) or "").split(",") if o.strip()]

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "django.contrib.staticfiles",
    "rest_framework",
    "drf_spectacular",
    "drf_spectacular_sidecar",
    "channels",
    "django_prometheus",
    "core",
    "accounts",
    "devices",
    "vault",
    "audit",
    "sharing",
    "orgs",
    "adminconsole",
]

MIDDLEWARE = [
    "core.middleware.CorsMiddleware",
    "django_prometheus.middleware.PrometheusBeforeMiddleware",
    "core.middleware.RequestIdMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "core.middleware.SecurityHeadersMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "core.middleware.ApiUsageMiddleware",
    "django_prometheus.middleware.PrometheusAfterMiddleware",
]

ROOT_URLCONF = "config.urls"
ASGI_APPLICATION = "config.asgi.application"
AUTH_USER_MODEL = "accounts.Account"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {"context_processors": []},
    }
]

DATABASES = {
    "default": {
        "ENGINE": "django_prometheus.db.backends.postgresql",
        "NAME": env("POSTGRES_DB", "denpass"),
        "USER": env("POSTGRES_USER", "denpass"),
        "PASSWORD": env("POSTGRES_PASSWORD", ""),
        "HOST": env("POSTGRES_HOST", "db"),
        "PORT": env("POSTGRES_PORT", "5432"),
        "CONN_MAX_AGE": 60,
        "CONN_HEALTH_CHECKS": True,
        "OPTIONS": {"sslmode": env("POSTGRES_SSLMODE", "prefer")},
    }
}
if database_url := env("DATABASE_URL"):  # e.g. Neon: postgresql://user:pass@host/db?sslmode=require&channel_binding=require
    from urllib.parse import parse_qsl, unquote

    # Tolerate the "psql '<url>'" command that Neon's console copies, and stray quotes/whitespace.
    database_url = database_url.strip()
    if database_url.startswith("psql "):
        database_url = database_url[len("psql "):].strip()
    database_url = database_url.strip("'\"")
    _u = urlsplit(database_url)
    if _u.scheme not in {"postgres", "postgresql"} or not _u.hostname:
        # never echo the value: it contains the database password
        raise ImproperlyConfigured("DATABASE_URL must look like postgresql://user:password@host/dbname?sslmode=require")
    DATABASES["default"].update(
        NAME=unquote(_u.path.lstrip("/")),
        USER=unquote(_u.username or ""),
        PASSWORD=unquote(_u.password or ""),
        HOST=_u.hostname or "",
        PORT=str(_u.port or 5432),
        OPTIONS={"sslmode": "require", **dict(parse_qsl(_u.query))},
    )
# PgBouncer-style poolers (Neon "-pooler" hosts) run in transaction mode: server-side cursors break there.
DATABASES["default"]["DISABLE_SERVER_SIDE_CURSORS"] = env_bool(
    "DB_DISABLE_SERVER_SIDE_CURSORS", "-pooler." in DATABASES["default"]["HOST"]
)
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

REDIS_URL = env("REDIS_URL", "redis://redis:6379/0")
CACHES = {"default": {"BACKEND": "django.core.cache.backends.redis.RedisCache", "LOCATION": REDIS_URL}}
CHANNEL_LAYERS = {"default": {"BACKEND": "channels_redis.core.RedisChannelLayer", "CONFIG": {"hosts": [REDIS_URL]}}}

CELERY_BROKER_URL = env("CELERY_BROKER_URL", REDIS_URL)
CELERY_RESULT_BACKEND = None
CELERY_TASK_ALWAYS_EAGER = TESTING
CELERY_TASK_EAGER_PROPAGATES = TESTING
CELERY_TASK_ACKS_LATE = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_BEAT_SCHEDULE = {
    "audit-checkpoint": {"task": "audit.tasks.checkpoint", "schedule": timedelta(hours=1)},
    "purge-expired": {"task": "core.tasks.purge_expired", "schedule": timedelta(minutes=15)},
    "emergency-access-timeouts": {"task": "sharing.tasks.process_emergency_timeouts", "schedule": timedelta(hours=1)},
    "breach-monitor": {"task": "accounts.tasks.monitor_email_breaches", "schedule": timedelta(days=1)},
}

EMAIL_BACKEND = env("EMAIL_BACKEND", "django.core.mail.backends.smtp.EmailBackend")
EMAIL_HOST = env("EMAIL_HOST", "mailpit")
EMAIL_PORT = env_int("EMAIL_PORT", 1025)
EMAIL_HOST_USER = env("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = env("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = env_bool("EMAIL_USE_TLS", False)
DEFAULT_FROM_EMAIL = env("DEFAULT_FROM_EMAIL", "DenPass <no-reply@denpass.local>")

HIBP_API_KEY = env("HIBP_API_KEY", "")
STRIPE_SECRET_KEY = env("STRIPE_SECRET_KEY", "")
STRIPE_WEBHOOK_SECRET = env("STRIPE_WEBHOOK_SECRET", "")
STRIPE_PRICE_IDS = {
    k: env(f"STRIPE_PRICE_{k.upper()}", "") for k in ("premium", "family", "business", "enterprise")
}
BILLING_DEV_MODE = env_bool("BILLING_DEV_MODE", False)  # lets demo users switch plans without Stripe
GEOIP_PATH = env("GEOIP_PATH", "")  # optional MaxMind GeoLite2-City.mmdb

# Token lifetimes
ACCESS_TOKEN_TTL = timedelta(minutes=env_int("ACCESS_TOKEN_MINUTES", 15))
REFRESH_TOKEN_TTL = timedelta(days=env_int("REFRESH_TOKEN_DAYS", 14))
SESSION_ABSOLUTE_TTL = timedelta(days=env_int("SESSION_ABSOLUTE_DAYS", 30))
REFRESH_COOKIE_NAME = "dp_refresh"
REFRESH_COOKIE_SECURE = env_bool("REFRESH_COOKIE_SECURE", not DEBUG)
# "Strict" for same-site deployments. A cross-site SPA (e.g. github.io -> onrender.com) needs "None",
# which browsers only accept together with Secure. Refresh is still guarded by the Origin check,
# the custom header and the device-key signature (accounts/views.py:refresh).
# Defaults to None when a cross-origin SPA is configured (DENPASS_CORS_ORIGINS), else Strict.
REFRESH_COOKIE_SAMESITE = (env("REFRESH_COOKIE_SAMESITE") or ("None" if CORS_ALLOWED_ORIGINS else "Strict")).capitalize()
if REFRESH_COOKIE_SAMESITE not in {"Strict", "Lax", "None"}:
    raise ImproperlyConfigured("REFRESH_COOKIE_SAMESITE must be Strict, Lax or None")
if REFRESH_COOKIE_SAMESITE == "None" and not REFRESH_COOKIE_SECURE:
    raise ImproperlyConfigured(
        "REFRESH_COOKIE_SAMESITE=None requires a Secure cookie: set DJANGO_DEBUG=0 in production "
        "(REFRESH_COOKIE_SECURE defaults to off when debug is on) or REFRESH_COOKIE_SECURE=1"
    )
TRUSTED_PROXY_COUNT = env_int("TRUSTED_PROXY_COUNT", 0)

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["core.auth.TokenAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "EXCEPTION_HANDLER": "core.exceptions.exception_handler",
    "UNAUTHENTICATED_USER": None,
}
SPECTACULAR_SETTINGS = {
    "TITLE": "DenPass API",
    "DESCRIPTION": "Zero-knowledge password manager API. All vault data is client-side encrypted; "
    "the server only stores and authorizes access to ciphertext.",
    "VERSION": "1.0.0",
    "SWAGGER_UI_DIST": "SIDECAR",
    "SWAGGER_UI_FAVICON_HREF": "SIDECAR",
    "REDOC_DIST": "SIDECAR",
    "COMPONENT_SPLIT_REQUEST": True,
}

DATA_UPLOAD_MAX_MEMORY_SIZE = 16 * 1024 * 1024  # attachments (10 MiB) + base64 overhead
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
MAX_CIPHERTEXT_CHARS = 256 * 1024

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
MEDIA_ROOT = Path(env("MEDIA_ROOT", str(BASE_DIR / "media")))

# Security headers / transport
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "no-referrer"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
if not DEBUG:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_SSL_REDIRECT = env_bool("SECURE_SSL_REDIRECT", True)
    SECURE_REDIRECT_EXEMPT = [r"^api/health/?$", r"^metrics$"]
    SECURE_HSTS_SECONDS = 63072000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True

# W003: no CSRF middleware because the API authenticates with bearer tokens (not ambient cookies).
# The single cookie-authenticated endpoint (/api/auth/refresh) uses SameSite=Strict, a mandatory
# custom header, an Origin check, and a device-key signature (see accounts/views.py:refresh).
# drf_spectacular W001/W002: function views are documented in docs/API.md.
SILENCED_SYSTEM_CHECKS = ["security.W003", "drf_spectacular.W001", "drf_spectacular.W002"]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = False
USE_TZ = True

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"json": {"()": "core.logging.JsonFormatter"}},
    "filters": {"redact": {"()": "core.logging.RedactFilter"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "json", "filters": ["redact"]}},
    "root": {"handlers": ["console"], "level": env("LOG_LEVEL", "INFO")},
    "loggers": {
        "django.request": {"level": "WARNING"},
        "denpass": {"level": "INFO"},
        # task arguments can contain email bodies with one-time links: never log them
        "celery.app.trace": {"level": "WARNING"},
    },
}
