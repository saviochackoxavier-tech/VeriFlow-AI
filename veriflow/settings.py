"""
VeriFlow AI - Django settings (Stage 4: cloud-ready hardening).

Invariants kept from the prototype:
  * Uploaded media is never written to disk. The only upload handler is Django's
    MemoryFileUploadHandler and the default file storage is InMemoryStorage, so
    even a stray FileField in future code could not touch the filesystem.
  * SQLite (or PostgreSQL via DATABASE_URL) stores audit metadata only: digests,
    scores, verdicts, findings and signatures.

Production behaviour is driven entirely by environment variables so the same
image runs locally, on Render/Railway/Fly and on Hugging Face Spaces.
"""
import os
from pathlib import Path
from urllib.parse import unquote, urlsplit

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

try:  # python-dotenv is optional at import time but listed in requirements.txt
    from dotenv import load_dotenv

    load_dotenv(BASE_DIR / ".env")
except Exception:  # pragma: no cover - missing dotenv should not break the app
    pass


# ---------------------------------------------------------------------------
# Environment helpers
# ---------------------------------------------------------------------------
def env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def env_int(name: str, default: int) -> int:
    try:
        return int(str(os.getenv(name, "")).strip())
    except (TypeError, ValueError):
        return default


def env_list(name: str, default: str = "") -> list[str]:
    raw = os.getenv(name, default) or ""
    return [item.strip() for item in raw.split(",") if item.strip()]


# ---------------------------------------------------------------------------
# Core identity / safety rails
# ---------------------------------------------------------------------------
DEBUG = env_bool("DJANGO_DEBUG", True)
VERIFLOW_ENV = os.getenv("VERIFLOW_ENV", "local").strip() or "local"

SECRET_KEY = os.getenv("DJANGO_SECRET_KEY", "").strip()
if not SECRET_KEY:
    if DEBUG:
        SECRET_KEY = "dev-only-veriflow-ciphervanguard-change-me"
    else:
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY must be set when DJANGO_DEBUG=False. Generate one with: "
            "python -c \"import secrets; print(secrets.token_urlsafe(48))\""
        )
if not DEBUG and (SECRET_KEY.startswith("dev-only") or len(SECRET_KEY) < 32):
    raise ImproperlyConfigured(
        "DJANGO_SECRET_KEY is too weak for production (min 32 chars, not the dev default)."
    )

ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "127.0.0.1,localhost")
if not DEBUG and not ALLOWED_HOSTS:
    raise ImproperlyConfigured(
        "DJANGO_ALLOWED_HOSTS must list your deployed hostnames when DJANGO_DEBUG=False."
    )
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS", "")

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.staticfiles",
    "core",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "veriflow.urls"
WSGI_APPLICATION = "veriflow.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
            ],
        },
    },
]


# ---------------------------------------------------------------------------
# Database: SQLite by default, PostgreSQL when DATABASE_URL is supplied
# ---------------------------------------------------------------------------
def _database_config() -> dict:
    url = os.getenv("DATABASE_URL", "").strip()
    if url:
        parts = urlsplit(url)
        scheme = parts.scheme.split("+")[0].lower()
        if scheme in ("postgres", "postgresql"):
            return {
                "ENGINE": "django.db.backends.postgresql",
                "NAME": unquote(parts.path.lstrip("/")) or "veriflow",
                "USER": unquote(parts.username or ""),
                "PASSWORD": unquote(parts.password or ""),
                "HOST": parts.hostname or "",
                "PORT": str(parts.port or ""),
                "CONN_MAX_AGE": env_int("DB_CONN_MAX_AGE", 60),
                "OPTIONS": {"sslmode": os.getenv("DB_SSLMODE", "prefer")},
            }
        if scheme == "sqlite":
            path = unquote(parts.path.lstrip("/")) or str(DATA_DIR / "audit.sqlite3")
            return {"ENGINE": "django.db.backends.sqlite3", "NAME": path}

    return {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.getenv("VERIFLOW_DB_PATH", str(DATA_DIR / "audit.sqlite3")),
        "OPTIONS": {"timeout": env_int("SQLITE_TIMEOUT", 20)},
    }


DATABASES = {"default": _database_config()}

# ---------------------------------------------------------------------------
# Zero-retention configuration (RAM only)
# ---------------------------------------------------------------------------
MAX_UPLOAD_BYTES = env_int("VERIFLOW_MAX_UPLOAD_MB", 12) * 1024 * 1024
FILE_UPLOAD_HANDLERS = [
    "django.core.files.uploadhandler.MemoryFileUploadHandler",
]
DATA_UPLOAD_MAX_MEMORY_SIZE = MAX_UPLOAD_BYTES
FILE_UPLOAD_MAX_MEMORY_SIZE = MAX_UPLOAD_BYTES
DATA_UPLOAD_MAX_NUMBER_FIELDS = 200

# No MEDIA_ROOT on purpose. Default storage is memory-backed so any future
# FileField cannot silently persist user media to the container filesystem.
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.InMemoryStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}

# ---------------------------------------------------------------------------
# Static files (WhiteNoise when installed, e.g. inside the Docker image)
# ---------------------------------------------------------------------------
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = Path(os.getenv("DJANGO_STATIC_ROOT", str(BASE_DIR / "staticfiles")))

try:  # pragma: no cover - exercised in the production image
    import whitenoise  # noqa: F401

    MIDDLEWARE.insert(1, "whitenoise.middleware.WhiteNoiseMiddleware")
    STORAGES["staticfiles"] = {
        "BACKEND": "whitenoise.storage.CompressedStaticFilesStorage"
    }
    WHITENOISE_MAX_AGE = 0 if DEBUG else 60 * 60 * 24 * 365
    WHITENOISE_USE_FINDERS = DEBUG
    HAS_WHITENOISE = True
except Exception:
    HAS_WHITENOISE = False

# ---------------------------------------------------------------------------
# Security hardening (enabled automatically outside DEBUG)
# ---------------------------------------------------------------------------
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_HTTPONLY = not DEBUG

if not DEBUG:
    SECURE_SSL_REDIRECT = env_bool("DJANGO_SECURE_SSL_REDIRECT", True)
    SESSION_COOKIE_SECURE = env_bool("DJANGO_SESSION_COOKIE_SECURE", True)
    CSRF_COOKIE_SECURE = env_bool("DJANGO_CSRF_COOKIE_SECURE", True)
    SECURE_HSTS_SECONDS = env_int("DJANGO_HSTS_SECONDS", 31_536_000)
    SECURE_HSTS_INCLUDE_SUBDOMAINS = env_bool("DJANGO_HSTS_INCLUDE_SUBDOMAINS", True)
    SECURE_HSTS_PRELOAD = env_bool("DJANGO_HSTS_PRELOAD", False)
    if env_bool("DJANGO_TRUST_PROXY_HEADERS", True):
        SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    # Orchestrator probes arrive over plain HTTP inside the network; they must
    # answer 200 rather than a 301 to https, or every container looks unhealthy.
    SECURE_REDIRECT_EXEMPT = [r"^api/health/?$", r"^api/ready/?$"]

# ---------------------------------------------------------------------------
# i18n / time
# ---------------------------------------------------------------------------
LANGUAGE_CODE = "en-in"
# Platform timezone stays UTC; IST is rendered explicitly with a fixed offset so
# no external tzdata package is required (including on Windows).
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ---------------------------------------------------------------------------
# VeriFlow AI settings
# ---------------------------------------------------------------------------
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
VERIFLOW_PIPELINE_VERSION = "1.2.0-scix-stage4"
VERIFLOW_RELEASE = os.getenv("VERIFLOW_RELEASE", "stage4").strip()
VERIFLOW_AUDIT_KEY_ID = "vf-audit-v1"
VERIFLOW_GIT_SHA = os.getenv("VERIFLOW_GIT_SHA", "").strip()

# ---------------------------------------------------------------------------
# Logging (stdout only: containers and PaaS platforms capture stdout)
# ---------------------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "plain"},
    },
    "loggers": {
        "veriflow": {
            "handlers": ["console"],
            "level": os.getenv("VERIFLOW_LOG_LEVEL", "INFO").upper(),
        },
        "django.request": {"handlers": ["console"], "level": "WARNING"},
    },
}
