# SPDX-License-Identifier: AGPL-3.0-only
"""Settings of the subscription (protocol section 3.5, ADR 0006 of the mobile repository).

``RELAY_REQUIRE_ENTITLEMENT`` (``false`` by default) turns the subscription on. A relay that
requires it needs the credentials of at least one store, each store wholly or not at all:

- App Store: ``RELAY_APPLE_KEY_FILE`` (the ``.p8`` key of the App Store Server API),
  ``RELAY_APPLE_KEY_ID``, ``RELAY_APPLE_ISSUER_ID``, ``RELAY_APPLE_BUNDLE_ID``
  (``app.housecairn.mobile`` by default), ``RELAY_APPLE_ENVIRONMENT`` (``Production`` by
  default, or ``Sandbox``) and, in ``Production``, ``RELAY_APPLE_APP_ID`` (the numeric
  Apple id of the app, which Apple's library requires to check a notification).
  ``RELAY_APPLE_ACCEPT_SANDBOX`` (``true`` by default, ``true`` or ``false``): a Production
  relay also takes the Sandbox purchases and notifications of the same app (App Review and
  TestFlight buy in the Sandbox), kept apart; no effect on a Sandbox relay.
- Google Play: ``RELAY_GOOGLE_SERVICE_ACCOUNT_FILE`` (the JSON key of a service account
  allowed to read the app's orders), ``RELAY_GOOGLE_PACKAGE_NAME``
  (``app.housecairn.mobile`` by default), ``RELAY_GOOGLE_PUBSUB_AUDIENCE`` (the audience of
  the OIDC token of the Pub/Sub push subscription) and
  ``RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT`` (the e-mail of the service account that signs it).

With ``RELAY_REQUIRE_ENTITLEMENT=false`` none of them is read and no store is ever called.

This module imports nothing of Django: the settings read it.
"""

from __future__ import annotations

from collections.abc import Mapping

DEFAULT_APP = "app.housecairn.mobile"
APPLE_ENVIRONMENTS = ("Production", "Sandbox")

APPLE = (
    "RELAY_APPLE_KEY_FILE",
    "RELAY_APPLE_KEY_ID",
    "RELAY_APPLE_ISSUER_ID",
)
GOOGLE = (
    "RELAY_GOOGLE_SERVICE_ACCOUNT_FILE",
    "RELAY_GOOGLE_PUBSUB_AUDIENCE",
    "RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT",
)


NAMES = (
    "RELAY_REQUIRE_ENTITLEMENT",
    *APPLE,
    "RELAY_APPLE_BUNDLE_ID",
    "RELAY_APPLE_ENVIRONMENT",
    "RELAY_APPLE_APP_ID",
    "RELAY_APPLE_ACCEPT_SANDBOX",
    *GOOGLE,
    "RELAY_GOOGLE_PACKAGE_NAME",
)
_TRUE = ("true", "1", "yes", "on")
_FALSE = ("false", "0", "no", "off")


def boolean(value: str) -> bool | None:
    """``value`` read as a boolean, or ``None`` when it is neither (refused at start)."""
    word = value.strip().lower()
    if word in _TRUE:
        return True
    if word in _FALSE:
        return False
    return None


def current(settings: object) -> dict[str, object]:
    """The settings of this module, read from Django's ``settings`` object."""
    return {name: getattr(settings, name, None) for name in NAMES}


def _set(settings: Mapping[str, object], name: str) -> bool:
    value = settings.get(name)
    return isinstance(value, str) and bool(value.strip())


def apple_names(settings: Mapping[str, object]) -> tuple[str, ...]:
    """The settings an App Store configuration needs, with the app id in Production."""
    names: tuple[str, ...] = (*APPLE, "RELAY_APPLE_BUNDLE_ID")
    if settings.get("RELAY_APPLE_ENVIRONMENT") == "Production":
        names = (*names, "RELAY_APPLE_APP_ID")
    return names


def google_names() -> tuple[str, ...]:
    return (*GOOGLE, "RELAY_GOOGLE_PACKAGE_NAME")


def apple_ready(settings: Mapping[str, object]) -> bool:
    return all(_set(settings, name) for name in apple_names(settings))


def google_ready(settings: Mapping[str, object]) -> bool:
    return all(_set(settings, name) for name in google_names())


def stores_off(settings: Mapping[str, object]) -> tuple[str, ...]:
    """On a relay that requires the subscription, the stores whose credentials are not set:
    their purchases are answered 503 ``unavailable``. A relay with none is refused at start
    (:func:`refusal`), so this names one store at most when the relay runs."""
    if not settings.get("RELAY_REQUIRE_ENTITLEMENT"):
        return ()
    return tuple(
        store
        for store, ready in (
            ("App Store", apple_ready(settings)),
            ("Google Play", google_ready(settings)),
        )
        if not ready
    )


def refusal(settings: Mapping[str, object]) -> str:
    """Why the relay must not start with these settings, or ``""``."""
    environment = settings.get("RELAY_APPLE_ENVIRONMENT")
    if environment not in APPLE_ENVIRONMENTS:
        return "RELAY_APPLE_ENVIRONMENT is neither Production nor Sandbox."
    app_id = settings.get("RELAY_APPLE_APP_ID")
    if isinstance(app_id, str) and app_id.strip() and not app_id.strip().isdecimal():
        return "RELAY_APPLE_APP_ID is not a number."
    if not isinstance(settings.get("RELAY_APPLE_ACCEPT_SANDBOX", True), bool):
        return "RELAY_APPLE_ACCEPT_SANDBOX is neither true nor false."
    if not settings.get("RELAY_REQUIRE_ENTITLEMENT"):
        return ""
    for store, credentials, names, ready in (
        ("App Store", APPLE, apple_names(settings), apple_ready(settings)),
        ("Google Play", GOOGLE, google_names(), google_ready(settings)),
    ):
        # The bundle id and the package name have defaults: the credentials say whether a
        # store is meant.
        if any(_set(settings, name) for name in credentials) and not ready:
            missing = ", ".join(name for name in names if not _set(settings, name))
            return f"RELAY_REQUIRE_ENTITLEMENT=true with a partial {store} setting: {missing}."
    if not (apple_ready(settings) or google_ready(settings)):
        return (
            "RELAY_REQUIRE_ENTITLEMENT=true without the credentials of a store: set the "
            "RELAY_APPLE_* or the RELAY_GOOGLE_* settings (docs/subscription.md)."
        )
    return ""
