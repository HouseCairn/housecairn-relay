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
- Invitations (section 3.4): ``RELAY_INVITES_PER_DAY`` (10 per space) and
  ``RELAY_INVITE_BOX_BYTES`` (4096, the sealed request of a joiner), both announced.
- Push wake-ups (section 3.5, ``housecairn_relay/push.py``), all off by default:
  ``RELAY_APNS_KEY_FILE`` (the publisher's ``.p8`` token key), ``RELAY_APNS_KEY_ID``,
  ``RELAY_APNS_TEAM_ID`` and ``RELAY_APNS_TOPIC`` (the bundle id of the app), all four for
  APNs; ``RELAY_FCM_SERVICE_ACCOUNT_FILE`` (the JSON of a service account) for FCM;
  ``RELAY_PUSH_GATEWAY`` (an ``https://`` URL) to forward the wake-ups of a platform without
  credentials to a push gateway. ``RELAY_VAPID_KEY_FILE`` (the relay's own P-256 key in
  PEM, made by ``manage.py vapid_key``) turns UnifiedPush on, with ``RELAY_VAPID_SUBJECT``
  (optional: a ``mailto:`` or ``https:`` contact given to the push servers, RFC 8292).
  ``RELAY_WAKE_INTERVAL`` (1200 seconds between two wake-ups of a device, announced).
  UnifiedPush endpoints are chosen by phones: ``RELAY_UNIFIEDPUSH_WAKES_PER_HOST`` (1200)
  wake-ups to one host, and ``RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS`` (1200) to one resolved
  address, within ``RELAY_UNIFIEDPUSH_HOST_WINDOW`` (3600 seconds, sliding),
  sent by ``RELAY_UNIFIEDPUSH_THREADS`` (8) threads of their own, at most
  ``RELAY_UNIFIEDPUSH_PER_HOST`` (2) at once per host and per address.
- ``RELAY_MODE``: ``relay`` (default), or ``gateway`` to serve only ``GET /v1/info`` and
  ``POST /v1/wake`` with the push credentials above, limited by
  ``RELAY_GATEWAY_WAKES_PER_RELAY`` (3600 an hour per address) and
  ``RELAY_GATEWAY_WAKES_PER_TOKEN`` (12 an hour per push token).
- ``RELAY_PROXIES``: the number of reverse proxies in front of the relay, so that the address
  of a client is read from ``X-Forwarded-For`` (0 by default: the address of the connection).
- The subscription (``housecairn_relay/entitlement/config.py``, ``docs/subscription.md``):
  ``RELAY_REQUIRE_ENTITLEMENT`` (``false`` by default: no store is called), and the
  ``RELAY_APPLE_*`` and ``RELAY_GOOGLE_*`` credentials of the stores. The relay refuses to
  start when it requires the subscription without the credentials of one store.
- Tests only (``housecairn_relay/testmode.py``): ``RELAY_TEST_MODE`` (``false`` by default)
  and ``RELAY_TEST_PUSH_ORIGINS`` (exact origins ``scheme://host:port`` of push servers of a
  test network, reached over HTTP, on their port and at private addresses). The relay refuses
  to start with the origins and without the test mode, or with the test mode and a setting of
  production (push credentials, a gateway, ``RELAY_PROXIES``).
"""

import secrets
from pathlib import Path

import environ
from django.core.exceptions import ImproperlyConfigured

from housecairn_relay import testmode
from housecairn_relay.entitlement import config as entitlement_config

BASE_DIR = Path(__file__).resolve().parent.parent.parent

env = environ.Env()

DEBUG = env.bool("DEBUG", default=False)
SECRET_KEY = env.str("SECRET_KEY", default="") or secrets.token_urlsafe(50)
ALLOWED_HOSTS = env.list("ALLOWED_HOSTS", default=["localhost", "127.0.0.1", "[::1]"])

INSTALLED_APPS = [
    "rest_framework",
    "housecairn_relay",
    "housecairn_relay.entitlement",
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
RELAY_INVITES_PER_DAY = env.int("RELAY_INVITES_PER_DAY", default=10)
RELAY_INVITE_BOX_BYTES = env.int("RELAY_INVITE_BOX_BYTES", default=4096)
RELAY_MODE = env.str("RELAY_MODE", default="relay")
RELAY_APNS_KEY_FILE = env.str("RELAY_APNS_KEY_FILE", default="")
RELAY_APNS_KEY_ID = env.str("RELAY_APNS_KEY_ID", default="")
RELAY_APNS_TEAM_ID = env.str("RELAY_APNS_TEAM_ID", default="")
RELAY_APNS_TOPIC = env.str("RELAY_APNS_TOPIC", default="")
RELAY_FCM_SERVICE_ACCOUNT_FILE = env.str("RELAY_FCM_SERVICE_ACCOUNT_FILE", default="")
RELAY_PUSH_GATEWAY = env.str("RELAY_PUSH_GATEWAY", default="")
RELAY_VAPID_KEY_FILE = env.str("RELAY_VAPID_KEY_FILE", default="")
RELAY_VAPID_SUBJECT = env.str("RELAY_VAPID_SUBJECT", default="")
RELAY_WAKE_INTERVAL = env.int("RELAY_WAKE_INTERVAL", default=20 * 60)
RELAY_UNIFIEDPUSH_WAKES_PER_HOST = env.int("RELAY_UNIFIEDPUSH_WAKES_PER_HOST", default=1200)
RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS = env.int("RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS", default=1200)
RELAY_UNIFIEDPUSH_HOST_WINDOW = env.int("RELAY_UNIFIEDPUSH_HOST_WINDOW", default=3600)
RELAY_UNIFIEDPUSH_THREADS = env.int("RELAY_UNIFIEDPUSH_THREADS", default=8)
RELAY_UNIFIEDPUSH_PER_HOST = env.int("RELAY_UNIFIEDPUSH_PER_HOST", default=2)
RELAY_GATEWAY_WAKES_PER_RELAY = env.int("RELAY_GATEWAY_WAKES_PER_RELAY", default=3600)
RELAY_GATEWAY_WAKES_PER_TOKEN = env.int("RELAY_GATEWAY_WAKES_PER_TOKEN", default=12)
RELAY_PROXIES = env.int("RELAY_PROXIES", default=0)

# Tests only: never true on a relay others use (housecairn_relay/testmode.py).
RELAY_TEST_MODE = env.bool("RELAY_TEST_MODE", default=False)
try:
    RELAY_TEST_PUSH_ORIGINS = testmode.read_origins(env.str("RELAY_TEST_PUSH_ORIGINS", default=""))
except ValueError as exc:
    raise ImproperlyConfigured(str(exc)) from None
_refused = testmode.refusal(RELAY_TEST_MODE, RELAY_TEST_PUSH_ORIGINS, globals())
if _refused:
    raise ImproperlyConfigured(_refused)

# The subscription (housecairn_relay/entitlement/config.py): off by default, and then no
# store is ever called.
RELAY_REQUIRE_ENTITLEMENT = env.bool("RELAY_REQUIRE_ENTITLEMENT", default=False)
RELAY_APPLE_KEY_FILE = env.str("RELAY_APPLE_KEY_FILE", default="")
RELAY_APPLE_KEY_ID = env.str("RELAY_APPLE_KEY_ID", default="")
RELAY_APPLE_ISSUER_ID = env.str("RELAY_APPLE_ISSUER_ID", default="")
RELAY_APPLE_BUNDLE_ID = env.str("RELAY_APPLE_BUNDLE_ID", default=entitlement_config.DEFAULT_APP)
RELAY_APPLE_ENVIRONMENT = env.str("RELAY_APPLE_ENVIRONMENT", default="Production")
RELAY_APPLE_APP_ID = env.str("RELAY_APPLE_APP_ID", default="")
# A Production relay also takes the Sandbox purchases of the same app (App Review, TestFlight).
RELAY_APPLE_ACCEPT_SANDBOX = entitlement_config.boolean(
    env.str("RELAY_APPLE_ACCEPT_SANDBOX", default="true")
)
RELAY_GOOGLE_SERVICE_ACCOUNT_FILE = env.str("RELAY_GOOGLE_SERVICE_ACCOUNT_FILE", default="")
RELAY_GOOGLE_PACKAGE_NAME = env.str(
    "RELAY_GOOGLE_PACKAGE_NAME", default=entitlement_config.DEFAULT_APP
)
RELAY_GOOGLE_PUBSUB_AUDIENCE = env.str("RELAY_GOOGLE_PUBSUB_AUDIENCE", default="")
RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT = env.str("RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT", default="")
_refused = entitlement_config.refusal(globals())
if _refused:
    raise ImproperlyConfigured(_refused)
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
    "NUM_PROXIES": RELAY_PROXIES,
}

SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "no-referrer"

# Errors only, with the method and the path: never a header, a body, a token or a key
# (tests/test_logs.py). httpx logs every request with its URL at INFO, and an APNs URL
# holds a push token, a UnifiedPush endpoint is one: httpx and the libraries under it stay
# at WARNING whatever the root level (tests/test_push.py, tests/test_unifiedpush.py). So do
# requests and urllib3, which Apple's library uses: a URL of the App Store Server API holds a
# transaction id (tests/test_entitlement_logs.py).
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": "WARNING"},
    "loggers": {
        name: {"level": "WARNING"}
        for name in ("httpx", "httpcore", "h2", "hpack", "hyperframe", "requests", "urllib3")
    },
}
