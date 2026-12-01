# SPDX-License-Identifier: AGPL-3.0-only
"""Settings of the standalone relay, read from the environment.

- ``DATABASE_URL``: SQLite by default (``data/relay.sqlite3``), or a PostgreSQL URL with the
  ``postgres`` extra installed.
- ``ALLOWED_HOSTS``: comma-separated host names, ``localhost`` by default.
- ``DEBUG``: ``false`` by default.
- ``SECRET_KEY``: optional. The relay signs nothing with it (no session, no cookie, no form):
  without one, each process draws its own.
"""

import secrets
from pathlib import Path

import environ

BASE_DIR = Path(__file__).resolve().parent.parent.parent

env = environ.Env()

DEBUG = env.bool("DEBUG", default=False)
SECRET_KEY = env.str("SECRET_KEY", default="") or secrets.token_urlsafe(50)
ALLOWED_HOSTS = env.list("ALLOWED_HOSTS", default=["localhost", "127.0.0.1", "[::1]"])

INSTALLED_APPS = [
    "rest_framework",
    "housecairn_relay",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
    "housecairn_relay.middleware.ProtocolHeaderMiddleware",
]

ROOT_URLCONF = "relay_project.urls"
WSGI_APPLICATION = "relay_project.wsgi.application"
APPEND_SLASH = False

DATABASES = {
    "default": env.db("DATABASE_URL", default=f"sqlite:///{BASE_DIR / 'data' / 'relay.sqlite3'}"),
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

USE_TZ = True
TIME_ZONE = "UTC"
LANGUAGE_CODE = "en"
USE_I18N = False

# JSON in, JSON out; the relay has no user model and no browsable pages.
REST_FRAMEWORK = {
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    # DRF's JSON parser, with a body nested too deep refused as a 400 (parsers.py).
    "DEFAULT_PARSER_CLASSES": ["housecairn_relay.parsers.SafeJSONParser"],
    "DEFAULT_AUTHENTICATION_CLASSES": ["housecairn_relay.auth.DeviceTokenAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["housecairn_relay.auth.IsDevice"],
    "EXCEPTION_HANDLER": "housecairn_relay.errors.exception_handler",
    "UNAUTHENTICATED_USER": None,
    "UNAUTHENTICATED_TOKEN": None,
}

SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "no-referrer"

# Errors only, with the method and the path: never a header, a body, a token or a key
# (tests/test_logs.py).
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": "WARNING"},
}
