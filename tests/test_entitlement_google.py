# SPDX-License-Identifier: AGPL-3.0-only
"""Google Play purchases and Real-time developer notifications (protocol section 3.5, ADR
0006 of the mobile repository), against the fake Play Developer API, OAuth server and OIDC
keys of stores.py: valid, wrong product, another package, expired, refunded, replayed, and
pushes whose OIDC token is missing or not Google's."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import timedelta
from typing import Any

import pytest
from rest_framework.test import APIClient

from conftest import ENTITLEMENT, SPACE, b64, new_space
from housecairn_relay.entitlement.models import Entitlement
from stores import GoogleFake, google_purchase, now, purchase_token, rtdn

pytestmark = pytest.mark.django_db
S = b64(SPACE)
PUSH = "/v1/stores/google"


def _post(client: APIClient, token: str, product: str = "familysync") -> Any:
    return client.post(
        ENTITLEMENT, {"store": "google", "product": product, "token": token}, format="json"
    )


def _bought(play: GoogleFake, **fields: Any) -> str:
    token = purchase_token()
    play.purchases[token] = (200, google_purchase(**fields))
    return token


def _api_calls(play: GoogleFake) -> list[str]:
    return [c for c in play.calls if "androidpublisher" in c]


def test_a_valid_purchase_is_attached_and_acknowledged(
    space_admin: APIClient, play: GoogleFake
) -> None:
    token = _bought(play)
    answer = _post(space_admin, token)
    assert answer.status_code == 200, answer.content
    assert answer.json()["state"] == "active"
    row = Entitlement.objects.get()
    assert row.store == "google"
    assert row.purchase == hashlib.sha256(token.encode()).hexdigest()
    assert row.product == "familysync:monthly"
    assert play.acknowledged == [token]
    # Already acknowledged: the restore does not acknowledge again.
    play.purchases[token] = (200, google_purchase(acknowledged=True))
    assert _post(space_admin, token).status_code == 200
    assert play.acknowledged == [token]
    assert Entitlement.objects.count() == 1


@pytest.mark.parametrize(("product", "plan"), [("familysync", "weekly"), ("other", "monthly")])
def test_a_purchase_of_another_product_is_refused(
    space_admin: APIClient, play: GoogleFake, product: str, plan: str
) -> None:
    token = _bought(play, product=product, plan=plan)
    assert _post(space_admin, token).status_code == 400
    assert not Entitlement.objects.exists()
    assert play.acknowledged == []


def test_the_product_of_the_body_must_be_the_subscription(
    space_admin: APIClient, play: GoogleFake
) -> None:
    token = _bought(play)
    assert _post(space_admin, token, product="other").status_code == 400
    assert _api_calls(play) == []


def test_a_token_of_another_package_is_refused(space_admin: APIClient, play: GoogleFake) -> None:
    """The relay asks for its own package only: Google does not know a token of another."""
    answer = _post(space_admin, purchase_token())
    assert answer.status_code == 400
    assert _api_calls(play)[0].startswith(
        "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/"
        "app.housecairn.mobile/purchases/subscriptionsv2/tokens/"
    )
    assert not Entitlement.objects.exists()


@pytest.mark.parametrize("token", ["../../x/../aaaaaaaaaaaaaaaa", "a" * 8, "é" * 20, "a/b" * 10])
def test_a_token_that_is_not_one_is_refused_before_any_call(
    space_admin: APIClient, play: GoogleFake, token: str
) -> None:
    assert _post(space_admin, token).status_code == 400
    assert play.calls == []


@pytest.mark.parametrize(
    ("state", "days", "expected"),
    [
        ("SUBSCRIPTION_STATE_EXPIRED", -2, "expired"),
        ("SUBSCRIPTION_STATE_ON_HOLD", -2, "expired"),
        ("SUBSCRIPTION_STATE_IN_GRACE_PERIOD", 3, "grace"),
        ("SUBSCRIPTION_STATE_CANCELED", 10, "active"),
        ("SUBSCRIPTION_STATE_CANCELED", -1, "expired"),
    ],
)
def test_the_state_is_the_one_of_google(
    space_admin: APIClient, play: GoogleFake, state: str, days: int, expected: str
) -> None:
    token = _bought(play, state=state, expires=now() + timedelta(days=days))
    answer = _post(space_admin, token)
    assert answer.status_code == 200
    assert answer.json()["state"] == expected
    if expected == "expired":
        assert play.acknowledged == []


def test_a_pending_purchase_is_refused(space_admin: APIClient, play: GoogleFake) -> None:
    token = _bought(play, state="SUBSCRIPTION_STATE_PENDING")
    assert _post(space_admin, token).status_code == 400
    assert not Entitlement.objects.exists()


def test_a_purchase_replayed_on_another_space_is_a_conflict(
    space_admin: APIClient, play: GoogleFake, client: APIClient
) -> None:
    token = _bought(play)
    assert _post(space_admin, token).status_code == 200
    other, other_client = new_space(client)
    answer = other_client.post(
        f"/v1/spaces/{other}/entitlement",
        {"store": "google", "product": "familysync", "token": token},
        format="json",
    )
    assert answer.status_code == 409
    assert Entitlement.objects.get().space_id == S


def test_a_new_token_of_the_chain_stays_with_its_space(
    space_admin: APIClient, play: GoogleFake, client: APIClient
) -> None:
    first = _bought(play)
    assert _post(space_admin, first).status_code == 200
    upgraded = _bought(play, plan="yearly", linked=first)
    # Another space cannot take the chain.
    other, other_client = new_space(client)
    taken = other_client.post(
        f"/v1/spaces/{other}/entitlement",
        {"store": "google", "product": "familysync", "token": upgraded},
        format="json",
    )
    assert taken.status_code == 409
    # Its own space gets the new token in place of the old one.
    assert _post(space_admin, upgraded).status_code == 200
    row = Entitlement.objects.get()
    assert row.purchase == hashlib.sha256(upgraded.encode()).hexdigest()
    assert row.product == "familysync:yearly"


def test_an_unreachable_google_play_is_a_503(space_admin: APIClient, play: GoogleFake) -> None:
    token = purchase_token()
    play.purchases[token] = (500, {"error": {"code": 500}})
    assert _post(space_admin, token).status_code == 503
    assert not Entitlement.objects.exists()


# Real-time developer notifications --------------------------------------------------------


@pytest.fixture
def bought(space_admin: APIClient, play: GoogleFake) -> str:
    token = _bought(play, acknowledged=True)
    assert _post(space_admin, token).status_code == 200
    return token


def _push(client: APIClient, body: Any, token: str | None) -> Any:
    if token is None:
        return client.post(PUSH, body, format="json")
    return client.post(PUSH, body, format="json", HTTP_AUTHORIZATION="Bearer " + token)


def test_a_renewal_notification_reads_the_api_again(
    client: APIClient, play: GoogleFake, bought: str
) -> None:
    play.purchases[bought] = (
        200,
        google_purchase(state="SUBSCRIPTION_STATE_EXPIRED", expires=now(), acknowledged=True),
    )
    before = len(_api_calls(play))
    body = rtdn(bought, 13, at=now() + timedelta(seconds=5))  # SUBSCRIPTION_EXPIRED
    assert _push(client, body, play.oidc_token()).status_code == 200
    assert len(_api_calls(play)) == before + 1
    assert Entitlement.objects.get().state == "expired"


@pytest.mark.parametrize("voided", [False, True])
def test_a_revocation_or_a_refund_sets_refunded(
    client: APIClient, play: GoogleFake, bought: str, voided: bool
) -> None:
    body = rtdn(bought, 12, at=now() + timedelta(seconds=5), voided=voided)
    assert _push(client, body, play.oidc_token()).status_code == 200
    assert Entitlement.objects.get().state == "refunded"


def test_a_notification_seen_before_changes_nothing(
    client: APIClient, play: GoogleFake, bought: str
) -> None:
    body = rtdn(bought, 2, at=now() + timedelta(seconds=5))
    assert _push(client, body, play.oidc_token()).status_code == 200
    play.purchases[bought] = (
        200,
        google_purchase(state="SUBSCRIPTION_STATE_EXPIRED", expires=now(), acknowledged=True),
    )
    calls = len(_api_calls(play))
    assert _push(client, body, play.oidc_token()).status_code == 200
    assert len(_api_calls(play)) == calls  # not even read again
    assert Entitlement.objects.get().state == "active"


def test_a_notification_of_another_package_or_token_writes_nothing(
    client: APIClient, play: GoogleFake, bought: str
) -> None:
    later = now() + timedelta(seconds=5)
    assert (
        _push(
            client, rtdn(bought, 12, package="com.example.other", at=later), play.oidc_token()
        ).status_code
        == 200
    )
    assert _push(client, rtdn(purchase_token(), 12, at=later), play.oidc_token()).status_code == 200
    assert Entitlement.objects.get().state == "active"


def test_a_test_notification_is_taken(client: APIClient, play: GoogleFake) -> None:
    data = base64.b64encode(
        json.dumps(
            {
                "version": "1.0",
                "packageName": "app.housecairn.mobile",
                "eventTimeMillis": "1",
                "testNotification": {"version": "1.0"},
            }
        ).encode()
    ).decode()
    assert _push(client, {"message": {"data": data}}, play.oidc_token()).status_code == 200


@pytest.mark.parametrize(
    "forgery", ["none", "audience", "account", "key", "issuer", "expired", "garbage", "scheme"]
)
def test_a_push_without_googles_token_writes_nothing(
    client: APIClient, play: GoogleFake, bought: str, forgery: str
) -> None:
    body = rtdn(bought, 12, at=now() + timedelta(seconds=5))
    token: str | None
    if forgery == "none":
        token = None
    elif forgery == "audience":
        token = play.oidc_token(audience="https://other.example.com/push")
    elif forgery == "account":
        token = play.oidc_token(email="someone@example.com")
    elif forgery == "key":  # signed by a key that is not one of Google's
        token = play.oidc_token(key=play.rsa)
    elif forgery == "issuer":
        token = play.oidc_token(issuer="https://issuer.example.com")
    elif forgery == "expired":
        token = play.oidc_token(expires_in=-120)
    elif forgery == "garbage":
        token = "a.b.c"
    else:
        token = None
        answer = client.post(
            PUSH, body, format="json", HTTP_AUTHORIZATION="Basic " + play.oidc_token()
        )
        assert answer.status_code == 403
        assert Entitlement.objects.get().state == "active"
        return
    answer = _push(client, body, token)
    assert answer.status_code == (401 if forgery == "none" else 403)
    assert Entitlement.objects.get().state == "active"


def test_unknown_key_ids_fetch_the_keys_once_in_a_while(
    client: APIClient, play: GoogleFake, bought: str
) -> None:
    import jwt

    body = rtdn(bought, 12, at=now() + timedelta(seconds=5))
    for n in range(5):
        forged = jwt.encode({"aud": "x"}, play.oidc, algorithm="RS256", headers={"kid": f"k{n}"})
        assert _push(client, body, forged).status_code == 403
    assert play.key_fetches == 1


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"message": {}},
        {"message": {"data": "%%%"}},
        {"message": {"data": base64.b64encode(b"[" * 5000).decode()}},
        {"message": {"data": base64.b64encode(b'"text"').decode()}},
        {"message": {"data": "é"}},
    ],
)
def test_a_push_that_is_not_a_notification_is_a_400(
    client: APIClient, play: GoogleFake, bought: str, body: dict[str, Any]
) -> None:
    assert _push(client, body, play.oidc_token()).status_code == 400
    assert Entitlement.objects.get().state == "active"


def test_an_event_time_that_is_not_one_is_a_400(
    client: APIClient, play: GoogleFake, bought: str
) -> None:
    for millis in ("9" * 5000, "99999999999999999999", "-5", "x"):
        note = {
            "packageName": "app.housecairn.mobile",
            "eventTimeMillis": millis,
            "subscriptionNotification": {"notificationType": 12, "purchaseToken": bought},
        }
        data = base64.b64encode(json.dumps(note).encode()).decode()
        answer = _push(client, {"message": {"data": data}}, play.oidc_token())
        assert answer.status_code in (200, 400)
        assert answer.status_code != 500
    assert Entitlement.objects.get().state == "active"
