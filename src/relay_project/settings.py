# SPDX-License-Identifier: AGPL-3.0-only
"""Settings of the standalone relay, read from the environment.

- ``DATABASE_URL``: SQLite by default (``data/relay.sqlite3``), or a PostgreSQL URL with the
  ``postgres`` extra installed.
- ``ALLOWED_HOSTS``: comma-separated host names, ``localhost`` by default.
- ``DEBUG``: ``false`` by default.
- ``SECRET_KEY``: optional. The relay signs nothing with it (no session, no cookie, no form):
  without one, each process draws its own.
- ``RELAY_FILES_DIR``: the directory of the snapshot and blob files (``data/files`` by
  default). The relay names every file itself, with random names.
- Limits, announced by ``GET /v1/info`` (defaults of ADR 0005 of the mobile repository):
  ``RELAY_SPACE_BYTES`` (2 GiB), ``RELAY_BATCH_BYTES`` (256 KiB after padding),
  ``RELAY_SNAPSHOT_BYTES`` (50 MiB), ``RELAY_FILE_BYTES`` (20 MiB of file),
  ``RELAY_DEVICES_PER_SPACE`` (12), ``RELAY_REQUESTS_PER_HOUR`` (600 per device),
  ``RELAY_ANONYMOUS_REQUESTS_PER_HOUR`` (120 per address, on the routes without a token),
  ``RELAY_ENVELOPES_PER_DEVICE_EPOCH`` (16), ``RELAY_HEADER_BYTES`` (4096, the JSON header
  of a batch or a snapshot), ``RELAY_PAGE_BATCHES`` (1000 batches) and ``RELAY_PAGE_BYTES``
  (4 MiB) per pull, ``RELAY_PAGE_BLOBS`` (1000 per list). Not announced:
  ``RELAY_CHALLENGES_PER_DEVICE`` (4 nonces a device holds at once).
- ``RELAY_PROXIES``: the number of reverse proxies in front of the relay, so that the address
  of a client is read from ``X-Forwarded-For`` (0 by default: the address of the connection).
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
if DATABASES["default"]["ENGINE"] == "django.db.backends.sqlite3":
    # A write transaction takes the database lock when it starts, so that two requests do not
    # both read the last position of a space and fail on writing it.
    DATABASES["default"].setdefault("OPTIONS", {}).update(
        {"transaction_mode": "IMMEDIATE", "timeout": 20}
    )

RELAY_FILES_DIR = Path(env.str("RELAY_FILES_DIR", default=str(BASE_DIR / "data" / "files")))
RELAY_SPACE_BYTES = env.int("RELAY_SPACE_BYTES", default=2 * 1024**3)
RELAY_BATCH_BYTES = env.int("RELAY_BATCH_BYTES", default=256 * 1024)
RELAY_SNAPSHOT_BYTES = env.int("RELAY_SNAPSHOT_BYTES", default=50 * 1024**2)
RELAY_FILE_BYTES = env.int("RELAY_FILE_BYTES", default=20 * 1024**2)
RELAY_DEVICES_PER_SPACE = env.int("RELAY_DEVICES_PER_SPACE", default=12)
RELAY_REQUESTS_PER_HOUR = env.int("RELAY_REQUESTS_PER_HOUR", default=600)
RELAY_ANONYMOUS_REQUESTS_PER_HOUR = env.int("RELAY_ANONYMOUS_REQUESTS_PER_HOUR", default=120)
RELAY_ENVELOPES_PER_DEVICE_EPOCH = env.int("RELAY_ENVELOPES_PER_DEVICE_EPOCH", default=16)
RELAY_HEADER_BYTES = env.int("RELAY_HEADER_BYTES", default=4096)
RELAY_PAGE_BATCHES = env.int("RELAY_PAGE_BATCHES", default=1000)
RELAY_PAGE_BYTES = env.int("RELAY_PAGE_BYTES", default=4 * 1024 * 1024)
RELAY_PAGE_BLOBS = env.int("RELAY_PAGE_BLOBS", default=1000)
RELAY_CHALLENGES_PER_DEVICE = env.int("RELAY_CHALLENGES_PER_DEVICE", default=4)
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
    # Read by DRF's get_ident() for the address of a client (throttling.py).
    "NUM_PROXIES": env.int("RELAY_PROXIES", default=0),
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
