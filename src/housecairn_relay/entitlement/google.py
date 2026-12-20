# SPDX-License-Identifier: AGPL-3.0-only
"""Google Play purchases (ADR 0006 of the mobile repository).

The phone sends the purchase token Google Play gave it. The relay reads the subscription
with the Google Play Developer API (``purchases.subscriptionsv2.get``), with an OAuth 2.0
access token of its service account (a JWT signed RS256, exchanged at the account's
``token_uri``), checks the product and the base plan, and acknowledges the purchase:
Google refunds a purchase that is not acknowledged within three days.

Real-time developer notifications come through a Cloud Pub/Sub push subscription. Each
push carries an OIDC token signed by Google: the relay verifies its signature with Google's
published keys, its issuer, its audience (``RELAY_GOOGLE_PUBSUB_AUDIENCE``) and the service
account it names (``RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT``) before it reads the body. A
notification only says that something changed: the relay reads the subscription again, as
Google requires.

A purchase token is never kept, logged or given back: the relay keeps its SHA-256.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import jwt
from django.conf import settings

from housecairn_relay.wire import Rejected

from . import config
from .common import Refused, Unavailable, Verified, digest, text

logger = logging.getLogger(__name__)

STORE = "google"
# The subscription of Google Play Console and its base plans (created by the maintainer).
PRODUCT = "familysync"
BASE_PLANS = ("monthly", "yearly")
API = "https://androidpublisher.googleapis.com/androidpublisher/v3/applications"
SCOPE = "https://www.googleapis.com/auth/androidpublisher"
CERTS = "https://www.googleapis.com/oauth2/v3/certs"
ISSUERS = ["https://accounts.google.com", "accounts.google.com"]
TIMEOUT = 10.0
NOTIFICATION_MAX = 16 * 1024
# A purchase token is URL-safe text (it goes into a URL path): nothing else is taken.
_TOKEN = re.compile(r"[A-Za-z0-9._\-]{16,1024}")
# The keys of Google are fetched again at most once every five minutes, whatever kid a
# forged token names.
KEYS_LIFETIME = 3600.0
KEYS_RETRY = 300.0
SUBSCRIPTION_NOTIFICATION_REVOKED = 12
PRODUCT_TYPE_SUBSCRIPTION = 1

# Set by the tests to a fake server (httpx.MockTransport): no request leaves the process.
transport: httpx.BaseTransport | None = None


class NoToken(Exception):  # noqa: N818 -- a push without its OIDC token: 401
    pass


class BadToken(Exception):  # noqa: N818 -- an OIDC token that does not verify: 403
    pass


def ready() -> bool:
    return config.google_ready(config.current(settings))


def _client() -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT, transport=transport, follow_redirects=False)


class _Account:
    """The service account of the relay, and its access token while it lasts."""

    def __init__(self, info: dict[str, Any]) -> None:
        self.email = str(info["client_email"])
        self.key = str(info["private_key"])
        self.token_uri = str(info.get("token_uri") or "https://oauth2.googleapis.com/token")
        if not self.token_uri.startswith("https://"):
            raise ValueError("token_uri is not https")
        self._access = ""
        self._until = 0.0
        self._lock = threading.Lock()

    def access_token(self, client: httpx.Client) -> str:
        with self._lock:
            now = time.time()
            if self._access and now < self._until:
                return self._access
            assertion = jwt.encode(
                {
                    "iss": self.email,
                    "scope": SCOPE,
                    "aud": self.token_uri,
                    "iat": int(now),
                    "exp": int(now) + 3600,
                },
                self.key,
                algorithm="RS256",
            )
            answer = client.post(
                self.token_uri,
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": assertion,
                },
            )
            if answer.status_code != 200:
                raise Unavailable(f"the OAuth server answered {answer.status_code}")
            body = answer.json()
            access = body.get("access_token") if isinstance(body, dict) else None
            if not isinstance(access, str) or not access:
                raise Unavailable("the OAuth server gave no access token")
            lifetime = body.get("expires_in", 3600)
            lifetime = lifetime if isinstance(lifetime, int) else 3600
            self._access, self._until = access, now + max(lifetime - 60, 0)
            return access


_lock = threading.Lock()
_accounts: dict[str, _Account] = {}
_keys: dict[str, Any] = {"set": None, "until": 0.0, "fetched": 0.0}


def _account() -> _Account:
    path = settings.RELAY_GOOGLE_SERVICE_ACCOUNT_FILE
    with _lock:
        if path not in _accounts:
            try:
                info = json.loads(Path(path).read_text("utf-8"))
                _accounts.clear()
                _accounts[path] = _Account(info)
            except (OSError, ValueError, KeyError, TypeError):  # never the message
                logger.warning("Google Play is off: the service account file cannot be used.")
                raise Unavailable(
                    "the Google Play credentials cannot be used", reason="store_credentials"
                ) from None
        return _accounts[path]


def _url(token: str, suffix: str = "") -> str:
    package = settings.RELAY_GOOGLE_PACKAGE_NAME
    return f"{API}/{package}/purchases/subscriptionsv2/tokens/{token}{suffix}"


def _call(method: str, url: str) -> httpx.Response:
    try:
        with _client() as client:
            access = _account().access_token(client)
            return client.request(method, url, headers={"authorization": "Bearer " + access})
    except httpx.HTTPError:
        raise Unavailable("Google Play could not be reached") from None


def _token(value: object) -> str:
    token = text(value, "token", 1024)
    if not _TOKEN.fullmatch(token):
        raise Rejected("token is not a purchase token")
    return token


def _time(value: object) -> datetime | None:
    """An RFC 3339 time of the API (``2026-01-01T00:00:00.123Z``), to the second."""
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z", value)
    if not match:
        return None
    try:
        return datetime.fromisoformat(match.group(1)).replace(tzinfo=UTC)
    except ValueError:
        return None


def subscription(token: str) -> dict[str, Any]:
    """``purchases.subscriptionsv2.get`` of ``token``, for the package of the relay."""
    answer = _call("GET", _url(token))
    if answer.status_code in (400, 404, 410):
        raise Refused("Google Play does not know this purchase", "unknown_purchase")
    if answer.status_code != 200:
        raise Unavailable(f"Google Play answered {answer.status_code}")
    try:
        body = answer.json()
    except ValueError:
        raise Unavailable("Google Play answered something else than JSON") from None
    if not isinstance(body, dict):
        raise Unavailable("Google Play answered something else than an object")
    return body


def state_of(body: dict[str, Any], now: datetime) -> tuple[str, datetime | None, str]:
    """The state of protocol section 3.5, ``expires`` and the product of a
    ``SubscriptionPurchaseV2``; :class:`Rejected` when it is not the subscription of the
    app."""
    product = ""
    expires: datetime | None = None
    items = body.get("lineItems")
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or item.get("productId") != PRODUCT:
            continue
        offer = item.get("offerDetails")
        plan = offer.get("basePlanId") if isinstance(offer, dict) else None
        if plan not in BASE_PLANS:
            continue
        end = _time(item.get("expiryTime"))
        if end is not None and (expires is None or end > expires):
            expires, product = end, f"{PRODUCT}:{plan}"
    if not product:
        raise Refused("the product is not the subscription of this app", "product")
    state = body.get("subscriptionState")
    if state == "SUBSCRIPTION_STATE_ACTIVE":
        return "active", expires, product
    if state == "SUBSCRIPTION_STATE_IN_GRACE_PERIOD":
        return "grace", expires, product
    if state == "SUBSCRIPTION_STATE_CANCELED":  # not renewed, paid until its expiry
        return ("active" if expires is not None and expires > now else "expired"), expires, product
    if state in (
        "SUBSCRIPTION_STATE_ON_HOLD",
        "SUBSCRIPTION_STATE_PAUSED",
        "SUBSCRIPTION_STATE_EXPIRED",
        "SUBSCRIPTION_STATE_PENDING_PURCHASE_CANCELED",
    ):
        return "expired", expires, product
    # Pending, or a state not known yet.
    raise Refused("the purchase is not paid", "not_paid")


def check_purchase(product: object, token: object, now: datetime) -> tuple[Verified, bool]:
    """``POST …/entitlement`` with ``{"store": "google", "product", "token"}``; also whether
    the purchase waits for its acknowledgement."""
    if product != PRODUCT:
        raise Refused("the product is not the subscription of this app", "product")
    clear = _token(token)
    body = subscription(clear)
    state, expires, name = state_of(body, now)
    linked = body.get("linkedPurchaseToken")
    previous = digest(linked) if isinstance(linked, str) and linked else None
    pending = body.get("acknowledgementState") == "ACKNOWLEDGEMENT_STATE_PENDING"
    return Verified(STORE, digest(clear), name, state, expires, previous), pending


def acknowledge(token: object) -> None:
    """Acknowledges the purchase (``purchases.subscriptions.acknowledge``); a failure is
    logged without the token, and the next check acknowledges again."""
    clear = _token(token)
    package = settings.RELAY_GOOGLE_PACKAGE_NAME
    url = f"{API}/{package}/purchases/subscriptions/{PRODUCT}/tokens/{clear}:acknowledge"
    try:
        answer = _call("POST", url)
    except Unavailable:
        logger.warning("Google Play: a purchase could not be acknowledged (unreachable).")
        return
    if answer.status_code not in (200, 204):
        logger.warning(
            "Google Play: a purchase could not be acknowledged (%s).", answer.status_code
        )


def _signing_keys(kid: str) -> Any:
    """The key ``kid`` of Google's published OIDC keys, fetched again when it is unknown,
    at most once every ``KEYS_RETRY`` seconds."""
    with _lock:
        now = time.time()
        keys = _keys["set"]
        known = keys is not None and now < _keys["until"]
        if known:
            try:
                return keys[kid]
            except KeyError:
                pass
        if not known or now - _keys["fetched"] >= KEYS_RETRY:
            _keys["fetched"] = now
            try:
                with _client() as client:
                    answer = client.get(CERTS)
                if answer.status_code != 200:
                    raise Unavailable(f"Google's keys: {answer.status_code}")
                keys = jwt.PyJWKSet.from_dict(answer.json())
            except (httpx.HTTPError, ValueError, jwt.PyJWKSetError):
                raise Unavailable("Google's keys could not be read") from None
            _keys["set"], _keys["until"] = keys, now + KEYS_LIFETIME
        try:
            return keys[kid] if keys is not None else None
        except KeyError:
            return None


def verify_push(header: object) -> None:
    """The OIDC token of a Pub/Sub push: :class:`NoToken` without one, :class:`BadToken`
    when it does not verify or names another audience or account."""
    if not isinstance(header, str) or not header:
        raise NoToken
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value or not value.isascii() or len(value) > 8192:
        raise BadToken
    try:
        kid = jwt.get_unverified_header(value).get("kid")
    except jwt.PyJWTError:
        raise BadToken from None
    if not isinstance(kid, str):
        raise BadToken
    key = _signing_keys(kid)
    if key is None:
        raise BadToken
    try:
        claims = jwt.decode(
            value,
            key.key,
            algorithms=["RS256"],
            audience=settings.RELAY_GOOGLE_PUBSUB_AUDIENCE,
            issuer=ISSUERS,
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
    except jwt.PyJWTError:
        raise BadToken from None
    if (
        claims.get("email") != settings.RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT
        or claims.get("email_verified") is not True
    ):
        raise BadToken


def parse_push(body: dict[str, object]) -> dict[str, Any] | None:
    """The developer notification of a Pub/Sub push body; ``None`` when it is for another
    package."""
    message = body.get("message")
    data = message.get("data") if isinstance(message, dict) else None
    if not isinstance(data, str) or not data.isascii():
        raise Rejected("the push has no message data")
    try:
        notification = json.loads(base64.b64decode(data, validate=True).decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, ValueError, RecursionError):
        raise Rejected("the message data is not a notification") from None
    if not isinstance(notification, dict):
        raise Rejected("the message data is not a notification")
    if notification.get("packageName") != settings.RELAY_GOOGLE_PACKAGE_NAME:
        return None
    return notification


def event_time(notification: dict[str, Any]) -> datetime:
    millis = notification.get("eventTimeMillis")
    try:
        value = int(millis) if isinstance(millis, str | int) else 0
        return datetime.fromtimestamp(value / 1000, tz=UTC)
    except (ValueError, OverflowError, OSError):
        raise Rejected("eventTimeMillis is not a time") from None


def notified_token(notification: dict[str, Any]) -> tuple[str, bool] | None:
    """The purchase token a notification is about, and whether it says the purchase was
    refunded or revoked; ``None`` for a test or another kind of product."""
    sub = notification.get("subscriptionNotification")
    if isinstance(sub, dict):
        kind = sub.get("notificationType")
        return _token(sub.get("purchaseToken")), kind == SUBSCRIPTION_NOTIFICATION_REVOKED
    voided = notification.get("voidedPurchaseNotification")
    if isinstance(voided, dict) and voided.get("productType") == PRODUCT_TYPE_SUBSCRIPTION:
        return _token(voided.get("purchaseToken")), True
    return None
