# SPDX-License-Identifier: AGPL-3.0-only
"""Why a purchase or a store notification is refused (protocol section 3.5,
docs/subscription.md): every refusal is logged at WARNING with the store and a short,
stable reason, and never a value of the request. A store of the protocol that this relay
cannot check (its credentials not set, or not usable) is a 503 ``unavailable``, so that the
phone keeps the purchase and sends it again, not a 400 that would refuse it for good.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from appstoreserverlibrary.signed_data_verifier import (
    SignedDataVerifier,
    VerificationException,
    VerificationStatus,
)
from django.apps import apps
from django.test import override_settings
from rest_framework.test import APIClient

from conftest import ENTITLEMENT, SPACE, b64, new_space
from housecairn_relay.entitlement import config, service
from housecairn_relay.entitlement.models import Entitlement
from housecairn_relay.models import Space
from stores import (
    ORIGINAL,
    AppleApi,
    Authority,
    GoogleFake,
    google_purchase,
    millis,
    notification,
    now,
    purchase_token,
    renewal,
    transaction,
)

pytestmark = pytest.mark.django_db
VIEWS = "housecairn_relay.entitlement.views"
ADDRESS = "192.0.2.7"


def _lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == VIEWS]


def _apple(client: APIClient, jws: str) -> Any:
    return client.post(
        ENTITLEMENT, {"store": "apple", "jws": jws}, format="json", REMOTE_ADDR=ADDRESS
    )


def _google(client: APIClient, token: str, product: str = "familysync") -> Any:
    return client.post(
        ENTITLEMENT,
        {"store": "google", "product": product, "token": token},
        format="json",
        REMOTE_ADDR=ADDRESS,
    )


def _subscribed(api: AppleApi, **fields: Any) -> dict[str, Any]:
    tx = transaction(**fields)
    api.statuses[tx["originalTransactionId"]] = (1, tx, renewal())
    return tx


def _assert_refused(
    caplog: pytest.LogCaptureFixture, answer: Any, status: int, store: str, reason: str
) -> None:
    assert answer.status_code == status, answer.content
    lines = _lines(caplog)
    assert lines, "the refusal is logged"
    record = lines[-1]
    assert record.levelno == logging.WARNING
    assert f"store={store} reason={reason} status={status}" in record.getMessage()


# A store of the protocol this relay cannot check: 503, not 400 ----------------------------


def test_an_apple_purchase_on_a_relay_without_the_app_store_is_a_503(
    space_admin: APIClient,
    play: GoogleFake,
    authority: Authority,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The case of a hosted relay whose RELAY_APPLE_* settings are empty: its own setting
    to fix, and the phone keeps the purchase to send it again."""
    caplog.set_level(logging.WARNING)
    answer = _apple(space_admin, authority.sign(transaction()))
    _assert_refused(caplog, answer, 503, "apple", "store_off")
    assert answer.json()["error"] == "unavailable"
    assert not Entitlement.objects.exists()
    assert play.calls == []


def test_a_google_purchase_on_a_relay_without_google_play_is_a_503(
    space_admin: APIClient, apple_api: AppleApi, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    answer = _google(space_admin, purchase_token())
    _assert_refused(caplog, answer, 503, "google", "store_off")
    assert answer.json()["error"] == "unavailable"
    assert apple_api.calls == []


def test_an_unreadable_app_store_key_is_a_503(
    client: APIClient,
    space_admin: APIClient,
    apple_api: AppleApi,
    authority: Authority,
    settings: Any,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    tx = _subscribed(apple_api)
    settings.RELAY_APPLE_KEY_FILE = str(tmp_path / "missing.p8")
    answer = _apple(space_admin, authority.sign(tx))
    _assert_refused(caplog, answer, 503, "apple", "store_credentials")
    assert answer.json()["error"] == "unavailable"
    # A notification too: Apple sends it again later.
    signed = notification(authority, "DID_RENEW", tx, status=1)
    pushed = client.post("/v1/stores/apple", {"signedPayload": signed}, format="json")
    _assert_refused(caplog, pushed, 503, "apple", "store_credentials")
    assert apple_api.calls == []


def test_an_unreadable_google_service_account_is_a_503(
    space_admin: APIClient,
    play: GoogleFake,
    settings: Any,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    token = purchase_token()
    play.purchases[token] = (200, google_purchase())
    settings.RELAY_GOOGLE_SERVICE_ACCOUNT_FILE = str(tmp_path / "missing.json")
    answer = _google(space_admin, token)
    _assert_refused(caplog, answer, 503, "google", "store_credentials")
    assert answer.json()["error"] == "unavailable"
    assert play.calls == []


@pytest.mark.parametrize("body", [{"store": "other"}, {"store": 5}, {}])
def test_a_store_unknown_to_the_protocol_stays_a_400(
    space_admin: APIClient,
    apple_api: AppleApi,
    play: GoogleFake,
    body: dict[str, object],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    answer = space_admin.post(ENTITLEMENT, body, format="json")
    _assert_refused(caplog, answer, 400, "-", "store_unknown")
    assert answer.json()["error"] == "bad_request"
    assert "other" not in _lines(caplog)[-1].getMessage()


def test_a_token_of_another_space_is_logged_without_a_store(
    space_admin: APIClient,
    apple_api: AppleApi,
    authority: Authority,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Refused before the body is read: neither the store nor the space is named."""
    caplog.set_level(logging.DEBUG)
    other, other_client = new_space(APIClient())
    jws = authority.sign(_subscribed(apple_api))
    answer = _apple(other_client, jws)
    _assert_refused(caplog, answer, 403, "-", "not_of_space")
    text = "\n".join(f"{r.getMessage()} {r.args!r}" for r in _lines(caplog))
    for value in (jws, ORIGINAL, b64(SPACE), other, ADDRESS):
        assert value not in text
    assert apple_api.calls == []


# Each refusal, its reason, and nothing of the request -------------------------------------


def _forged(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    jws = Authority("Impostor").sign(_subscribed(api))
    return _apple(client, jws), jws


def _other_app(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    jws = authority.sign(_subscribed(api, bundle="com.example.other"))
    return _apple(client, jws), jws


def _other_product(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    jws = authority.sign(_subscribed(api, product="app.housecairn.mobile.other"))
    return _apple(client, jws), jws


def _not_subscription(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    jws = authority.sign(_subscribed(api, kind="Consumable"))
    return _apple(client, jws), jws


def _unknown(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    jws = authority.sign(transaction())  # Apple has no status for it
    return _apple(client, jws), jws


def _api_down(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    jws = authority.sign(_subscribed(api))
    api.status_code = 500
    return _apple(client, jws), jws


def _other_space(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    jws = authority.sign(_subscribed(api))
    assert _apple(client, jws).status_code == 200
    space, other = new_space(APIClient())
    answer = other.post(
        f"/v1/spaces/{space}/entitlement",
        {"store": "apple", "jws": jws},
        format="json",
        REMOTE_ADDR=ADDRESS,
    )
    return answer, jws


def _malformed(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    answer = client.post(ENTITLEMENT, {"store": "apple", "jws": 5}, format="json")
    return answer, ""


def _other_environment(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    jws = authority.sign(_subscribed(api, environment="Sandbox"))
    with override_settings(RELAY_APPLE_ACCEPT_SANDBOX=False):
        return _apple(client, jws), jws


def _environment_changed(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    """The same purchase, attached in Production, then sent again as a Sandbox one."""
    assert _apple(client, authority.sign(_subscribed(api))).status_code == 200
    tx = transaction(environment="Sandbox")
    api.statuses[ORIGINAL] = (1, tx, renewal(environment="Sandbox"))
    jws = authority.sign(tx)
    return _apple(client, jws), jws


def _other_purchase(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    """Apple's status of this purchase carries the transaction of another one."""
    sent = transaction()
    api.statuses[ORIGINAL] = (1, transaction(original="2000000000000002"), renewal())
    jws = authority.sign(sent)
    return _apple(client, jws), jws


def _certificate_status(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    """The revocation status of the chain could not be checked (OCSP): to retry."""

    def retry(self: SignedDataVerifier, signed: str) -> Any:
        raise VerificationException(VerificationStatus.RETRYABLE_VERIFICATION_FAILURE)

    jws = authority.sign(_subscribed(api))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(SignedDataVerifier, "verify_and_decode_signed_transaction", retry)
        return _apple(client, jws), jws


def _api_refuses(code: int) -> Callable[..., tuple[Any, str]]:
    """The App Store Server API answers ``code``: it does not know the purchase."""

    def case(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
        jws = authority.sign(_subscribed(api))
        api.status_code = code
        return _apple(client, jws), jws

    return case


def _no_original(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    jws = authority.sign(transaction(original="not-a-number"))
    return _apple(client, jws), jws


def _space_gone(api: AppleApi, authority: Authority, client: APIClient) -> tuple[Any, str]:
    """The space is deleted after its token was checked, before the purchase is attached."""
    attach = service.attach

    def deleted_first(space_id: str, verified: Any, now: Any) -> Any:
        Space.objects.filter(id=space_id).delete()
        return attach(space_id, verified, now)

    jws = authority.sign(_subscribed(api))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(service, "attach", deleted_first)
        return _apple(client, jws), jws


def _transaction_of_wrong_shape(
    api: AppleApi, authority: Authority, client: APIClient
) -> tuple[Any, str]:
    """Signed by the chain, but not a transaction the library can read."""
    jws = authority.sign(_subscribed(api) | {"expiresDate": "soon"})
    return _apple(client, jws), jws


def _renewal_of_wrong_shape(
    api: AppleApi, authority: Authority, client: APIClient
) -> tuple[Any, str]:
    tx = transaction()
    api.statuses[ORIGINAL] = (1, tx, renewal() | {"gracePeriodExpiresDate": "soon"})
    jws = authority.sign(tx)
    return _apple(client, jws), jws


APPLE_CASES: list[tuple[str, Callable[..., tuple[Any, str]], int, str]] = [
    ("forged", _forged, 400, "signature"),
    ("other app", _other_app, 400, "app"),
    ("other product", _other_product, 400, "product"),
    ("not a subscription", _not_subscription, 400, "not_subscription"),
    ("unknown", _unknown, 400, "unknown_purchase"),
    ("api down", _api_down, 503, "store_api_unavailable"),
    ("other space", _other_space, 409, "other_space"),
    ("malformed", _malformed, 400, "malformed"),
    ("other environment", _other_environment, 400, "environment"),
    ("environment changed", _environment_changed, 400, "environment_changed"),
    ("other purchase", _other_purchase, 400, "other_purchase"),
    ("certificate status", _certificate_status, 503, "certificate_status"),
    ("api 400", _api_refuses(400), 400, "unknown_purchase"),
    ("api 404", _api_refuses(404), 400, "unknown_purchase"),
    ("no original transaction id", _no_original, 400, "transaction"),
    ("space gone", _space_gone, 403, "space_gone"),
    ("transaction of wrong shape", _transaction_of_wrong_shape, 400, "signature"),
    ("renewal of wrong shape", _renewal_of_wrong_shape, 400, "signature"),
]


@pytest.mark.parametrize(
    ("name", "case", "status", "reason"), APPLE_CASES, ids=[c[0] for c in APPLE_CASES]
)
def test_an_app_store_refusal_is_logged_with_its_reason_only(
    space_admin: APIClient,
    apple_api: AppleApi,
    authority: Authority,
    caplog: pytest.LogCaptureFixture,
    name: str,
    case: Callable[..., tuple[Any, str]],
    status: int,
    reason: str,
) -> None:
    caplog.set_level(logging.DEBUG)
    answer, jws = case(apple_api, authority, space_admin)
    _assert_refused(caplog, answer, status, "apple", reason)
    text = "\n".join(f"{r.getMessage()} {r.args!r}" for r in _lines(caplog))
    for value in (jws, ORIGINAL, ORIGINAL + "7", b64(SPACE), ADDRESS, *jws.split(".")):
        if len(value) >= 8:
            assert value not in text


@pytest.mark.parametrize(
    ("name", "setup", "product", "status", "reason"),
    [
        ("unknown", lambda play, token: None, "familysync", 400, "unknown_purchase"),
        (
            "other base plan",
            lambda play, token: play.purchases.update(
                {token: (200, google_purchase(plan="weekly"))}
            ),
            "familysync",
            400,
            "product",
        ),
        ("other product", lambda play, token: None, "other", 400, "product"),
        (
            "pending",
            lambda play, token: play.purchases.update(
                {token: (200, google_purchase(state="SUBSCRIPTION_STATE_PENDING"))}
            ),
            "familysync",
            400,
            "not_paid",
        ),
        (
            "api down",
            lambda play, token: play.purchases.update({token: (500, {})}),
            "familysync",
            503,
            "store_api_unavailable",
        ),
    ],
)
def test_a_google_play_refusal_is_logged_with_its_reason_only(
    space_admin: APIClient,
    play: GoogleFake,
    caplog: pytest.LogCaptureFixture,
    name: str,
    setup: Callable[[GoogleFake, str], None],
    product: str,
    status: int,
    reason: str,
) -> None:
    caplog.set_level(logging.DEBUG)
    token = purchase_token()
    setup(play, token)
    answer = _google(space_admin, token, product)
    _assert_refused(caplog, answer, status, "google", reason)
    text = "\n".join(f"{r.getMessage()} {r.args!r}" for r in _lines(caplog))
    for value in (token, token[:16], token[-16:], b64(SPACE), ADDRESS):
        assert value not in text


# Store notifications ----------------------------------------------------------------------


def test_store_notification_refusals_are_logged_with_their_reason(
    client: APIClient,
    apple_api: AppleApi,
    play: GoogleFake,
    authority: Authority,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    forged = Authority("Impostor").sign({"notificationType": "TEST"})
    answer = client.post("/v1/stores/apple", {"signedPayload": forged}, format="json")
    _assert_refused(caplog, answer, 400, "apple", "signature")
    answer = client.post("/v1/stores/apple", {"signedPayload": 5}, format="json")
    _assert_refused(caplog, answer, 400, "apple", "malformed")
    answer = client.post("/v1/stores/google", {}, format="json")
    _assert_refused(caplog, answer, 401, "google", "no_token")
    bad = play.oidc_token(audience="https://other.example.com")
    answer = client.post("/v1/stores/google", {}, format="json", HTTP_AUTHORIZATION="Bearer " + bad)
    _assert_refused(caplog, answer, 403, "google", "oidc_token")
    answer = client.post(
        "/v1/stores/google",
        {"message": {}},
        format="json",
        HTTP_AUTHORIZATION="Bearer " + play.oidc_token(),
    )
    _assert_refused(caplog, answer, 400, "google", "malformed")
    text = "\n".join(r.getMessage() for r in _lines(caplog))
    for value in (forged, bad, *forged.split("."), *bad.split(".")):
        if len(value) >= 8:
            assert value not in text


def test_a_notification_of_wrong_shape_is_logged_as_a_signature_refusal(
    client: APIClient, apple_api: AppleApi, authority: Authority, caplog: pytest.LogCaptureFixture
) -> None:
    """Signed by the chain, but not a notification the library can read."""
    caplog.set_level(logging.WARNING)
    signed = authority.sign({"notificationType": "TEST", "signedDate": millis(now()), "data": 5})
    answer = client.post("/v1/stores/apple", {"signedPayload": signed}, format="json")
    _assert_refused(caplog, answer, 400, "apple", "signature")
    text = "\n".join(r.getMessage() for r in _lines(caplog))
    for value in (signed, *signed.split(".")):
        assert value not in text


def test_a_notification_of_a_store_off_is_a_404_logged_as_such(
    client: APIClient, play: GoogleFake, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    answer = client.post("/v1/stores/apple", {"signedPayload": "a.b.c"}, format="json")
    _assert_refused(caplog, answer, 404, "apple", "store_off")


def test_a_google_notification_of_a_store_off_is_a_404_logged_as_such(
    client: APIClient, apple_api: AppleApi, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    answer = client.post("/v1/stores/google", {}, format="json", HTTP_AUTHORIZATION="Bearer a.b.c")
    _assert_refused(caplog, answer, 404, "google", "store_off")


# At start ---------------------------------------------------------------------------------


def test_a_store_off_is_named_at_start(
    settings: Any, play: GoogleFake, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    apps.get_app_config("entitlement").ready()
    lines = [r for r in caplog.records if r.name == "housecairn_relay.entitlement.apps"]
    assert [r.levelno for r in lines] == [logging.WARNING]
    assert "App Store is off" in lines[0].getMessage()
    assert "503" in lines[0].getMessage()


def test_nothing_is_said_at_start_without_the_requirement(
    settings: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    settings.RELAY_REQUIRE_ENTITLEMENT = False
    apps.get_app_config("entitlement").ready()
    assert not [r for r in caplog.records if r.name == "housecairn_relay.entitlement.apps"]


def test_stores_off() -> None:
    both = {
        "RELAY_REQUIRE_ENTITLEMENT": True,
        "RELAY_APPLE_KEY_FILE": "/run/secrets/apple.p8",
        "RELAY_APPLE_KEY_ID": "ABCDEF1234",
        "RELAY_APPLE_ISSUER_ID": "issuer",
        "RELAY_APPLE_BUNDLE_ID": "app.housecairn.mobile",
        "RELAY_APPLE_ENVIRONMENT": "Production",
        "RELAY_APPLE_APP_ID": "1234567890",
        "RELAY_GOOGLE_SERVICE_ACCOUNT_FILE": "/run/secrets/google.json",
        "RELAY_GOOGLE_PACKAGE_NAME": "app.housecairn.mobile",
        "RELAY_GOOGLE_PUBSUB_AUDIENCE": "https://relay.example.com/v1/stores/google",
        "RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT": "push@example.com",
    }
    assert config.stores_off(both) == ()
    assert config.stores_off(both | {"RELAY_APPLE_KEY_ID": ""}) == ("App Store",)
    assert config.stores_off(both | {"RELAY_GOOGLE_PUBSUB_AUDIENCE": " "}) == ("Google Play",)
    assert (
        config.stores_off(both | {"RELAY_REQUIRE_ENTITLEMENT": False, "RELAY_APPLE_KEY_ID": ""})
        == ()
    )
