# SPDX-License-Identifier: AGPL-3.0-only
"""App Store purchases, with Apple's App Store Server Library (ADR 0006 of the mobile
repository).

The phone sends the signed transaction (JWS) StoreKit gave it. The library verifies it: the
certificate chain up to Apple Root CA - G3, the signature, the bundle id and the environment
(``RELAY_APPLE_ENVIRONMENT``). A Sandbox relay takes Sandbox purchases only. A Production
relay verifies in Production first and, when the library says the purchase is of another
environment and ``RELAY_APPLE_ACCEPT_SANDBOX`` is true (the default), verifies it again as
a Sandbox purchase of the same app: App Review and TestFlight buy in the Sandbox with the
build that ships. Such a purchase is kept with ``sandbox=True``. The relay then reads the
subscription's state with the App Store Server API (*Get All Subscription Statuses*) of the
purchase's environment and verifies the transaction Apple returns in that environment. App
Store Server Notifications V2 are verified by the library too, with the same fallback, and
carry the state; a notification of one environment never changes an entitlement of the
other.

Nothing of a JWS is kept, logged or given back: the relay keeps the SHA-256 of the original
transaction id, the product, the expiry, the state and whether it is a Sandbox purchase.
"""

from __future__ import annotations

import base64
import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import requests
from appstoreserverlibrary.api_client import APIException, AppStoreServerAPIClient
from appstoreserverlibrary.models.Environment import Environment
from appstoreserverlibrary.models.JWSRenewalInfoDecodedPayload import (
    JWSRenewalInfoDecodedPayload,
)
from appstoreserverlibrary.models.JWSTransactionDecodedPayload import (
    JWSTransactionDecodedPayload,
)
from appstoreserverlibrary.models.NotificationTypeV2 import NotificationTypeV2
from appstoreserverlibrary.models.Status import Status
from appstoreserverlibrary.models.Type import Type
from appstoreserverlibrary.signed_data_verifier import (
    SignedDataVerifier,
    VerificationException,
    VerificationStatus,
)
from django.conf import settings

from housecairn_relay.wire import Rejected

from . import config
from .common import Refused, Unavailable, Verified, digest, text

logger = logging.getLogger(__name__)

STORE = "apple"
# The products of the subscription group "Family sync" (created by the maintainer in App
# Store Connect).
PRODUCTS = (
    "app.housecairn.mobile.familysync.monthly",
    "app.housecairn.mobile.familysync.yearly",
)
# A signed transaction is a few kilobytes (three certificates and a payload).
JWS_MAX = 16 * 1024
NOTIFICATION_MAX = 64 * 1024

# Apple Root CA - G3, from https://www.apple.com/certificateauthority/ (SHA-256 fingerprint
# 63:34:3A:BF:B8:9A:6A:03:EB:B5:7E:9B:3F:5F:A7:BE:7C:4F:5C:75:6F:30:17:B3:A8:C4:88:C3:65:3E:
# 91:79, checked by tests/test_entitlement_apple.py): the root of every App Store signature.
APPLE_ROOT_CA_G3 = """
MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9v
dCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UE
CgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2
WjBnMRswGQYDVQQDDBJBcHBsZSBSb290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmlj
YXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqG
SM49AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtfTjjTuxxE
tX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517IDvYuVTZXpmkOlEKMaNC
MEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySrMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P
AQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3m
eoyhpmvOwgPUnPWTxnS4at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkL
F1vLUagM6BgD56KyKA==
"""

# Set by the tests only: their own root instead of Apple's, and no OCSP request (the
# chain is then checked at the signing date, as the library does).
test_roots: list[bytes] | None = None
online_checks = True

_lock = threading.Lock()
# The verifier and the API client of each environment, for the current settings: a
# Production relay that takes Sandbox purchases holds both pairs, never mixed.
_cache: dict[
    tuple[object, ...], dict[Environment, tuple[SignedDataVerifier, AppStoreServerAPIClient]]
] = {}

# What makes the library's Production verifier refuse a Sandbox item of the same app. A
# transaction says INVALID_ENVIRONMENT. A notification may say INVALID_APP_IDENTIFIER first:
# Apple leaves ``appAppleId`` out of Sandbox notifications, and the library checks the app id
# before the environment. The Sandbox verifier checks the bundle id and the environment
# again, so nothing of another app or of Production gets through the second check.
_TRANSACTION_FALLBACK = (VerificationStatus.INVALID_ENVIRONMENT,)
_NOTIFICATION_FALLBACK = (
    VerificationStatus.INVALID_ENVIRONMENT,
    VerificationStatus.INVALID_APP_IDENTIFIER,
)


def ready() -> bool:
    return config.apple_ready(config.current(settings))


def _environment() -> Environment:
    if settings.RELAY_APPLE_ENVIRONMENT == "Sandbox":
        return Environment.SANDBOX
    return Environment.PRODUCTION


def _environments() -> tuple[Environment, ...]:
    """The environments a purchase is verified in, in order."""
    relay = _environment()
    if relay == Environment.PRODUCTION and settings.RELAY_APPLE_ACCEPT_SANDBOX is True:
        return (Environment.PRODUCTION, Environment.SANDBOX)
    return (relay,)


def _tools(
    environment: Environment | None = None,
) -> tuple[SignedDataVerifier, AppStoreServerAPIClient]:
    """The verifier and the API client of ``environment`` (the relay's by default) for the
    current settings, built once."""
    try:
        return _build(environment or _environment())
    except (OSError, ValueError, TypeError):  # never the message: it may quote the key
        logger.warning("The App Store is off: the API key file cannot be used.")
        raise Unavailable(
            "the App Store credentials cannot be used", reason="store_credentials"
        ) from None


def _build(environment: Environment) -> tuple[SignedDataVerifier, AppStoreServerAPIClient]:
    roots = test_roots if test_roots is not None else [base64.b64decode(APPLE_ROOT_CA_G3)]
    app_id = settings.RELAY_APPLE_APP_ID.strip()
    key = (
        tuple(roots),
        online_checks,
        settings.RELAY_APPLE_ENVIRONMENT,
        settings.RELAY_APPLE_BUNDLE_ID,
        app_id,
        settings.RELAY_APPLE_KEY_FILE,
        settings.RELAY_APPLE_KEY_ID,
        settings.RELAY_APPLE_ISSUER_ID,
    )
    with _lock:
        if key not in _cache:
            _cache.clear()
            _cache[key] = {}
        pairs = _cache[key]
        if environment not in pairs:
            # The library needs the app id in Production only, and ignores it in Sandbox.
            verifier = SignedDataVerifier(
                roots,
                online_checks,
                environment,
                settings.RELAY_APPLE_BUNDLE_ID,
                int(app_id) if app_id else None,
            )
            client = AppStoreServerAPIClient(
                Path(settings.RELAY_APPLE_KEY_FILE).read_bytes(),
                settings.RELAY_APPLE_KEY_ID,
                settings.RELAY_APPLE_ISSUER_ID,
                settings.RELAY_APPLE_BUNDLE_ID,
                environment,
            )
            pairs[environment] = (verifier, client)
        return pairs[environment]


def _verify[T](
    check: Callable[[SignedDataVerifier], T],
    environment: Environment | None,
    fallback: tuple[VerificationStatus, ...],
) -> tuple[T, Environment]:
    """``check`` with the verifier of ``environment`` or, when it is ``None``, of the
    relay's environments in order: the second only when the first refuses with a status of
    ``fallback``. A refusal of the second gives back the first one, unless the second could
    not check a certificate (to retry)."""
    order = (environment,) if environment is not None else _environments()
    first, *rest = order
    try:
        return check(_tools(first)[0]), first
    except VerificationException as exc:
        if not rest or exc.status not in fallback:
            raise
        refused = exc
    try:
        return check(_tools(rest[0])[0]), rest[0]
    except VerificationException as exc:
        if exc.status == VerificationStatus.RETRYABLE_VERIFICATION_FAILURE:
            raise
        raise refused from None


def _refused(exc: VerificationException) -> Exception:
    if exc.status == VerificationStatus.RETRYABLE_VERIFICATION_FAILURE:
        return Unavailable(
            "the certificate status could not be checked", reason="certificate_status"
        )
    if exc.status == VerificationStatus.INVALID_ENVIRONMENT:
        return Refused("the purchase is not of this relay's environment", "environment")
    if exc.status == VerificationStatus.INVALID_APP_IDENTIFIER:
        return Refused("the purchase is not of this app", "app")
    return Refused("the purchase does not verify", "signature")


def _transaction(
    jws: object, environment: Environment | None = None
) -> tuple[JWSTransactionDecodedPayload, Environment]:
    """The verified transaction and its environment: ``environment`` only, or the relay's
    environments when it is ``None`` (a purchase the phone sends)."""
    signed = text(jws, "jws", JWS_MAX)
    try:
        transaction, found = _verify(
            lambda verifier: verifier.verify_and_decode_signed_transaction(signed),
            environment,
            _TRANSACTION_FALLBACK,
        )
    except VerificationException as exc:
        raise _refused(exc) from None
    except Unavailable:  # the credentials cannot be used: this relay's setting, to retry
        raise
    except Exception:  # a payload of the wrong shape: the library's converter refuses it
        raise Refused("the purchase does not verify", "signature") from None
    if transaction.productId not in PRODUCTS:
        raise Refused("the product is not the subscription of this app", "product")
    if transaction.type != Type.AUTO_RENEWABLE_SUBSCRIPTION:
        raise Refused("the purchase is not a subscription", "not_subscription")
    if not isinstance(transaction.originalTransactionId, str) or not (
        transaction.originalTransactionId.isdecimal()
    ):
        raise Refused("the purchase has no original transaction id", "transaction")
    return transaction, found


def _renewal(jws: str | None, environment: Environment) -> JWSRenewalInfoDecodedPayload | None:
    if not jws:
        return None
    verifier, _ = _tools(environment)
    try:
        return verifier.verify_and_decode_renewal_info(jws)
    except VerificationException as exc:
        raise _refused(exc) from None
    except Exception:
        raise Refused("the renewal information does not verify", "signature") from None


def _moment(milliseconds: int | None) -> datetime | None:
    if milliseconds is None:
        return None
    return datetime.fromtimestamp(milliseconds / 1000, tz=UTC)


def state_of(
    status: Status | None,
    transaction: JWSTransactionDecodedPayload,
    renewal: JWSRenewalInfoDecodedPayload | None,
    now: datetime,
) -> tuple[str, datetime | None]:
    """The state of protocol section 3.5 and its ``expires``, from the status Apple gives
    (``Get All Subscription Statuses``, or a notification) and the verified transaction."""
    expires = _moment(transaction.expiresDate)
    if status == Status.REVOKED or transaction.revocationDate is not None:
        return "refunded", _moment(transaction.revocationDate) or expires
    if status == Status.ACTIVE:
        return "active", expires
    if status == Status.BILLING_GRACE_PERIOD:
        grace = _moment(renewal.gracePeriodExpiresDate) if renewal else None
        return "grace", grace or expires
    if status in (Status.EXPIRED, Status.BILLING_RETRY):
        return "expired", expires
    # No status: the transaction says it.
    return ("active" if expires is not None and expires > now else "expired"), expires


def check_purchase(jws: object, now: datetime) -> Verified:
    """``POST …/entitlement`` with ``{"store": "apple", "jws"}``."""
    sent, environment = _transaction(jws)
    original = str(sent.originalTransactionId)
    # The state of a Sandbox purchase is read from the Sandbox API, which alone knows it.
    _, client = _tools(environment)
    try:
        answer = client.get_all_subscription_statuses(original)
    except APIException as exc:
        if exc.http_status_code in (400, 404):
            raise Refused("the App Store does not know this purchase", "unknown_purchase") from None
        raise Unavailable(f"the App Store Server API answered {exc.http_status_code}") from None
    except (requests.RequestException, OSError, ValueError):
        raise Unavailable("the App Store Server API could not be reached") from None
    for group in answer.data or []:
        for item in group.lastTransactions or []:
            if item.originalTransactionId != original:
                continue
            latest, _ = _transaction(item.signedTransactionInfo, environment)
            if latest.originalTransactionId != original:
                raise Refused("the App Store answered another purchase", "other_purchase")
            renewal = _renewal(item.signedRenewalInfo, environment)
            state, expires = state_of(item.status, latest, renewal, now)
            sandbox = _sandbox(environment)
            if sandbox and _environment() == Environment.PRODUCTION:
                logger.info("App Store: sandbox purchase accepted.")
            return Verified(
                STORE, digest(original), str(latest.productId), state, expires, sandbox=sandbox
            )
    raise Refused("the App Store does not know this purchase", "unknown_purchase")


def _sandbox(environment: Environment) -> bool:
    return environment == Environment.SANDBOX


def notification(payload: object, now: datetime) -> tuple[Verified, datetime] | None:
    """``POST /v1/stores/apple``: the purchase the notification is about, its new state, and
    when Apple signed it; ``None`` when it is about nothing the relay keeps (a test, another
    product, a summary)."""
    signed = text(payload, "signedPayload", NOTIFICATION_MAX)
    try:
        decoded, environment = _verify(
            lambda verifier: verifier.verify_and_decode_notification(signed),
            None,
            _NOTIFICATION_FALLBACK,
        )
    except VerificationException as exc:
        raise _refused(exc) from None
    except Unavailable:
        raise
    except Exception:
        raise Refused("the notification does not verify", "signature") from None
    sandbox = _sandbox(environment)
    if sandbox and _environment() == Environment.PRODUCTION:
        logger.info("App Store: sandbox notification accepted.")
    data = decoded.data
    if decoded.notificationType == NotificationTypeV2.TEST or data is None:
        return None
    if not data.signedTransactionInfo or decoded.signedDate is None:
        return None
    try:
        # The transaction of a notification is of the notification's environment.
        transaction, _ = _transaction(data.signedTransactionInfo, environment)
    except Rejected:
        return None  # another app, group or environment: not a subscription of a space
    renewal = _renewal(data.signedRenewalInfo, environment)
    if decoded.notificationType in (NotificationTypeV2.REFUND, NotificationTypeV2.REVOKE):
        state = "refunded"
        expires = _moment(transaction.revocationDate) or _moment(decoded.signedDate)
    else:
        state, expires = state_of(data.status, transaction, renewal, now)
    original = str(transaction.originalTransactionId)
    verified = Verified(
        STORE, digest(original), str(transaction.productId), state, expires, sandbox=sandbox
    )
    return verified, datetime.fromtimestamp(decoded.signedDate / 1000, tz=UTC)
