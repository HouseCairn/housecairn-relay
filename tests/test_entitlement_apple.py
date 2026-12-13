# SPDX-License-Identifier: AGPL-3.0-only
"""App Store purchases and notifications (protocol section 3.5, ADR 0006 of the mobile
repository), with transactions signed by a test authority of stores.py in place of Apple's:
valid, wrong bundle, wrong environment, expired, refunded, replayed, broken, not Apple's."""

from __future__ import annotations

import base64
import hashlib
import logging
from datetime import timedelta
from typing import Any

import pytest
import requests
from appstoreserverlibrary.api_client import AppStoreServerAPIClient
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from rest_framework.test import APIClient

from conftest import ENTITLEMENT, SPACE, b64, new_space
from housecairn_relay.entitlement import apple
from housecairn_relay.entitlement.models import Entitlement
from stores import (
    MONTHLY,
    ORIGINAL,
    YEARLY,
    AppleApi,
    Authority,
    notification,
    now,
    renewal,
    transaction,
)

pytestmark = pytest.mark.django_db
S = b64(SPACE)
APPLE_G3_SHA256 = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"


def _post(client: APIClient, jws: str) -> Any:
    return client.post(ENTITLEMENT, {"store": "apple", "jws": jws}, format="json")


def _subscribed(api: AppleApi, status: int = 1, **fields: Any) -> dict[str, Any]:
    tx = transaction(**fields)
    info = renewal(environment=fields.get("environment", "Production"))
    api.statuses[tx["originalTransactionId"]] = (status, tx, info)
    return tx


def test_the_root_is_apple_root_ca_g3() -> None:
    der = base64.b64decode(apple.APPLE_ROOT_CA_G3)
    assert hashlib.sha256(der).hexdigest() == APPLE_G3_SHA256
    cert = x509.load_der_x509_certificate(der)
    assert cert.subject.rfc4514_string() == (
        "C=US,O=Apple Inc.,OU=Apple Certification Authority,CN=Apple Root CA - G3"
    )
    assert cert.fingerprint(hashes.SHA256()).hex() == APPLE_G3_SHA256


def test_a_valid_purchase_is_attached(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    tx = _subscribed(apple_api)
    answer = _post(space_admin, authority.sign(tx))
    assert answer.status_code == 200, answer.content
    assert answer.json()["state"] == "active"
    assert answer.json()["expires"].endswith("Z")
    row = Entitlement.objects.get()
    assert row.space_id == S
    assert row.store == "apple"
    assert row.purchase == hashlib.sha256(ORIGINAL.encode()).hexdigest()
    assert row.product == MONTHLY
    # The state was read from the App Store Server API, for the original transaction.
    assert apple_api.calls == [f"https://api.storekit.apple.com/inApps/v1/subscriptions/{ORIGINAL}"]
    head = space_admin.get(f"/v1/spaces/{S}/head").json()["entitlement"]
    assert head == {
        "required": True,
        "state": "active",
        "expires": answer.json()["expires"],
        "delete_after": None,
    }


def test_the_state_is_the_one_of_the_api_not_of_the_phone(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    sent = transaction()  # what the phone holds: still valid
    later = transaction(expires=now() - timedelta(days=1))
    apple_api.statuses[ORIGINAL] = (2, later, renewal())  # what Apple says now
    answer = _post(space_admin, authority.sign(sent))
    assert answer.status_code == 200
    assert answer.json()["state"] == "expired"


@pytest.mark.parametrize("product", [YEARLY, MONTHLY])
def test_both_products_are_taken(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, product: str
) -> None:
    tx = _subscribed(apple_api, product=product)
    assert _post(space_admin, authority.sign(tx)).json()["state"] == "active"
    assert Entitlement.objects.get().product == product


def test_a_purchase_of_another_bundle_is_refused(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    tx = _subscribed(apple_api, bundle="com.example.other")
    answer = _post(space_admin, authority.sign(tx))
    assert answer.status_code == 400
    assert answer.json()["error"] == "bad_request"
    assert not Entitlement.objects.exists()
    assert apple_api.calls == []


PRODUCTION_API = "https://api.storekit.apple.com/"
SANDBOX_API = "https://api.storekit-sandbox.apple.com/"
OTHER_ENVIRONMENT = {
    "error": "bad_request",
    "detail": "the purchase is not of this relay's environment",
}


def test_a_sandbox_purchase_is_taken_by_a_production_relay(
    space_admin: APIClient,
    apple_api: AppleApi,
    authority: Authority,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """App Review and TestFlight buy in the Sandbox with the build that ships."""
    caplog.set_level(logging.DEBUG)
    tx = _subscribed(apple_api, environment="Sandbox")
    answer = _post(space_admin, authority.sign(tx))
    assert answer.status_code == 200, answer.content
    assert answer.json()["state"] == "active"
    row = Entitlement.objects.get()
    assert row.sandbox is True
    assert row.purchase == hashlib.sha256(ORIGINAL.encode()).hexdigest()
    # The state was read from the Sandbox API, which alone knows a Sandbox purchase.
    assert apple_api.calls == [f"{SANDBOX_API}inApps/v1/subscriptions/{ORIGINAL}"]
    assert "App Store: sandbox purchase accepted." in caplog.messages
    logged = "\n".join(caplog.messages)
    for secret in (ORIGINAL, row.purchase, S, MONTHLY):
        assert secret not in logged


def test_a_production_purchase_stays_production(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    tx = _subscribed(apple_api)
    assert _post(space_admin, authority.sign(tx)).status_code == 200
    assert Entitlement.objects.get().sandbox is False
    assert apple_api.calls == [f"{PRODUCTION_API}inApps/v1/subscriptions/{ORIGINAL}"]


def test_a_sandbox_purchase_is_refused_when_the_relay_does_not_accept_them(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, settings: Any
) -> None:
    settings.RELAY_APPLE_ACCEPT_SANDBOX = False
    tx = _subscribed(apple_api, environment="Sandbox")
    answer = _post(space_admin, authority.sign(tx))
    assert answer.status_code == 400
    assert answer.json() == OTHER_ENVIRONMENT
    assert not Entitlement.objects.exists()
    assert apple_api.calls == []


def test_a_sandbox_purchase_of_another_bundle_is_refused(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    tx = _subscribed(apple_api, environment="Sandbox", bundle="com.example.other")
    answer = _post(space_admin, authority.sign(tx))
    assert answer.status_code == 400
    assert answer.json()["detail"] == "the purchase is not of this app"
    assert not Entitlement.objects.exists()
    assert apple_api.calls == []


def test_a_sandbox_purchase_that_does_not_verify_is_refused(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    """Only a refusal for the environment leads to the Sandbox: not a chain of another
    authority, nor a product that is not the subscription."""
    tx = _subscribed(apple_api, environment="Sandbox")
    assert _post(space_admin, Authority("Impostor").sign(tx)).status_code == 400
    other = transaction(environment="Sandbox", product="app.housecairn.mobile.other")
    assert _post(space_admin, authority.sign(other)).status_code == 400
    assert not Entitlement.objects.exists()
    assert apple_api.calls == []


def test_the_sandbox_api_must_answer_a_sandbox_transaction(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    """The transaction Apple returns is verified in the purchase's environment."""
    sent = transaction(environment="Sandbox")
    apple_api.statuses[ORIGINAL] = (1, transaction(), renewal())  # a Production one
    assert _post(space_admin, authority.sign(sent)).status_code == 400
    assert not Entitlement.objects.exists()


def test_a_sandbox_purchase_replayed_on_another_space_is_a_conflict(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, client: APIClient
) -> None:
    jws = authority.sign(_subscribed(apple_api, environment="Sandbox"))
    assert _post(space_admin, jws).status_code == 200
    assert _post(space_admin, jws).status_code == 200  # a restore on the same space
    other, other_client = new_space(client)
    answer = other_client.post(
        f"/v1/spaces/{other}/entitlement", {"store": "apple", "jws": jws}, format="json"
    )
    assert answer.status_code == 409
    assert Entitlement.objects.get().space_id == S


def test_a_purchase_never_changes_environment(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    """The same original transaction id, once Production and once Sandbox: refused."""
    assert _post(space_admin, authority.sign(_subscribed(apple_api))).status_code == 200
    sandbox = _subscribed(apple_api, environment="Sandbox")
    assert _post(space_admin, authority.sign(sandbox)).status_code == 400
    assert Entitlement.objects.get().sandbox is False


def test_a_production_purchase_is_refused_by_a_sandbox_relay(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, settings: Any
) -> None:
    """``RELAY_APPLE_ACCEPT_SANDBOX`` (true here) changes nothing on a Sandbox relay."""
    settings.RELAY_APPLE_ENVIRONMENT = "Sandbox"
    settings.RELAY_APPLE_APP_ID = ""
    tx = _subscribed(apple_api)
    answer = _post(space_admin, authority.sign(tx))
    assert answer.status_code == 400
    assert answer.json() == OTHER_ENVIRONMENT
    assert apple_api.calls == []
    sandbox = _subscribed(apple_api, environment="Sandbox")
    answer = _post(space_admin, authority.sign(sandbox))
    assert answer.status_code == 200, answer.content
    assert apple_api.calls[-1].startswith(SANDBOX_API)
    assert Entitlement.objects.get().sandbox is True


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(("environment", "sandbox"), [("Sandbox", True), ("Production", False)])
def test_the_migration_marks_the_purchases_a_sandbox_relay_kept(
    space_admin: APIClient,
    apple_api: AppleApi,
    authority: Authority,
    settings: Any,
    environment: str,
    sandbox: bool,
) -> None:
    """Before the column, a Sandbox relay kept Sandbox purchases only, and a Production relay
    Production ones only."""
    assert _post(space_admin, authority.sign(_subscribed(apple_api))).status_code == 200
    before = [("entitlement", "0001_initial")]
    MigrationExecutor(connection).migrate(before)
    settings.RELAY_APPLE_ENVIRONMENT = environment
    executor = MigrationExecutor(connection)
    executor.migrate(executor.loader.graph.leaf_nodes("entitlement"))
    assert Entitlement.objects.get().sandbox is sandbox


def test_an_expired_purchase_is_attached_as_expired(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    tx = _subscribed(apple_api, status=2, expires=now() - timedelta(days=2))
    answer = _post(space_admin, authority.sign(tx))
    assert answer.status_code == 200
    assert answer.json()["state"] == "expired"
    head = space_admin.get(f"/v1/spaces/{S}/head").json()["entitlement"]
    assert head["state"] == "expired"
    assert head["delete_after"] is not None


def test_a_refunded_purchase_is_attached_as_refunded(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    revoked = now() - timedelta(hours=3)
    tx = _subscribed(apple_api, status=5, revoked=revoked)
    answer = _post(space_admin, authority.sign(tx))
    assert answer.status_code == 200
    assert answer.json()["state"] == "refunded"
    assert answer.json()["expires"] == revoked.replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def test_a_grace_period_gives_its_end(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    until = now() + timedelta(days=6)
    tx = transaction(expires=now() - timedelta(days=10))
    apple_api.statuses[ORIGINAL] = (4, tx, renewal(grace_until=until))
    answer = _post(space_admin, authority.sign(tx))
    assert answer.json()["state"] == "grace"
    assert answer.json()["expires"] == until.replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def test_a_purchase_replayed_on_another_space_is_a_conflict(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, client: APIClient
) -> None:
    tx = _subscribed(apple_api)
    jws = authority.sign(tx)
    assert _post(space_admin, jws).status_code == 200
    # Restoring on the same space: the same row, 200.
    again = _post(space_admin, jws)
    assert again.status_code == 200
    assert Entitlement.objects.count() == 1
    other, other_client = new_space(client)
    answer = other_client.post(
        f"/v1/spaces/{other}/entitlement", {"store": "apple", "jws": jws}, format="json"
    )
    assert answer.status_code == 409
    assert answer.json()["error"] == "conflict"
    assert Entitlement.objects.count() == 1
    assert Entitlement.objects.get().space_id == S


def test_a_broken_signature_is_refused(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    tx = _subscribed(apple_api)
    jws = authority.sign(tx)
    head, payload, sig = jws.split(".")
    flipped = sig[:-6] + ("AAAAAA" if sig[-6:] != "AAAAAA" else "BBBBBB")
    assert _post(space_admin, f"{head}.{payload}.{flipped}").status_code == 400
    # A payload changed under the same signature.
    other = authority.sign(transaction(original="2000000000000999")).split(".")[1]
    assert _post(space_admin, f"{head}.{other}.{sig}").status_code == 400
    assert not Entitlement.objects.exists()
    assert apple_api.calls == []


def test_a_chain_that_is_not_apples_is_refused(space_admin: APIClient, apple_api: AppleApi) -> None:
    impostor = Authority("Impostor")
    tx = _subscribed(apple_api)
    assert _post(space_admin, impostor.sign(tx)).status_code == 400
    assert not Entitlement.objects.exists()


def test_the_test_chain_is_refused_with_apples_root(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, monkeypatch: Any
) -> None:
    """Without the tests' root, only Apple Root CA - G3 is trusted."""
    monkeypatch.setattr(apple, "test_roots", None)
    tx = _subscribed(apple_api)
    assert _post(space_admin, authority.sign(tx)).status_code == 400


@pytest.mark.parametrize(
    "fields",
    [
        {"product": "app.housecairn.mobile.other"},
        {"kind": "Non-Renewing Subscription"},
        {"original": "not-a-number"},
    ],
)
def test_a_purchase_that_is_not_the_subscription_is_refused(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, fields: dict[str, Any]
) -> None:
    tx = transaction(**fields)
    assert _post(space_admin, authority.sign(tx)).status_code == 400
    assert apple_api.calls == []


def test_a_purchase_apple_does_not_know_is_refused(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    tx = transaction()  # not in apple_api.statuses
    assert _post(space_admin, authority.sign(tx)).status_code == 400
    apple_api.status_code = 404
    assert _post(space_admin, authority.sign(tx)).status_code == 400
    assert not Entitlement.objects.exists()


def test_an_unreachable_app_store_is_a_503(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, monkeypatch: Any
) -> None:
    tx = _subscribed(apple_api)

    def down(self: AppStoreServerAPIClient, *args: Any) -> Any:
        raise requests.ConnectionError("down")

    monkeypatch.setattr(AppStoreServerAPIClient, "_execute_request", down)
    answer = _post(space_admin, authority.sign(tx))
    assert answer.status_code == 503
    apple_api.status_code = 500
    monkeypatch.setattr(
        AppStoreServerAPIClient, "_execute_request", lambda self, *a: apple_api.execute(*a)
    )
    assert _post(space_admin, authority.sign(tx)).status_code == 503
    assert not Entitlement.objects.exists()


def test_a_token_of_another_space_is_refused(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, client: APIClient
) -> None:
    tx = _subscribed(apple_api)
    _, other = new_space(client)
    answer = other.post(ENTITLEMENT, {"store": "apple", "jws": authority.sign(tx)}, format="json")
    assert answer.status_code == 403
    assert apple_api.calls == []


# Notifications V2 ------------------------------------------------------------------------


def _notify(client: APIClient, signed: str) -> Any:
    return client.post("/v1/stores/apple", {"signedPayload": signed}, format="json")


@pytest.fixture
def attached(space_admin: APIClient, apple_api: AppleApi, authority: Authority) -> Entitlement:
    tx = _subscribed(apple_api)
    assert _post(space_admin, authority.sign(tx)).status_code == 200
    return Entitlement.objects.get()


@pytest.mark.parametrize(
    ("kind", "subtype", "status", "state"),
    [
        ("DID_RENEW", None, 1, "active"),
        ("DID_FAIL_TO_RENEW", "GRACE_PERIOD", 4, "grace"),
        ("DID_FAIL_TO_RENEW", None, 3, "expired"),
        ("EXPIRED", "VOLUNTARY", 2, "expired"),
        ("GRACE_PERIOD_EXPIRED", None, 2, "expired"),
        ("REFUND", None, 5, "refunded"),
        ("REVOKE", None, 5, "refunded"),
    ],
)
def test_a_notification_sets_the_state(
    client: APIClient,
    attached: Entitlement,
    authority: Authority,
    kind: str,
    subtype: str | None,
    status: int,
    state: str,
) -> None:
    ends = now() + timedelta(days=30)
    revoked = now() if state == "refunded" else None
    tx = transaction(expires=ends, revoked=revoked)
    info = renewal(grace_until=ends) if state == "grace" else renewal()
    signed = notification(
        authority,
        kind,
        tx,
        status=status,
        subtype=subtype,
        renewal_info=info,
        signed=now() + timedelta(seconds=5),
    )
    assert _notify(client, signed).status_code == 200
    row = Entitlement.objects.get()
    assert row.state == state
    assert row.expires is not None


def test_a_renewal_moves_the_expiry(
    client: APIClient, attached: Entitlement, authority: Authority
) -> None:
    ends = now() + timedelta(days=58)
    signed = notification(
        authority,
        "DID_RENEW",
        transaction(expires=ends, product="app.housecairn.mobile.familysync.yearly"),
        status=1,
        signed=now() + timedelta(seconds=5),
    )
    assert _notify(client, signed).status_code == 200
    row = Entitlement.objects.get()
    assert row.expires is not None
    assert abs((row.expires - ends).total_seconds()) < 1
    assert row.product == YEARLY


def test_a_notification_seen_before_changes_nothing(
    client: APIClient, attached: Entitlement, authority: Authority
) -> None:
    first = notification(
        authority,
        "EXPIRED",
        transaction(expires=now()),
        status=2,
        signed=now() + timedelta(seconds=5),
    )
    assert _notify(client, first).status_code == 200
    renewed = notification(
        authority,
        "DID_RENEW",
        transaction(expires=now() + timedelta(days=30)),
        status=1,
        signed=now() + timedelta(seconds=10),
    )
    assert _notify(client, renewed).status_code == 200
    assert Entitlement.objects.get().state == "active"
    # The first one again (Apple retries, or a replay): no effect.
    assert _notify(client, first).status_code == 200
    assert Entitlement.objects.get().state == "active"


def test_a_notification_older_than_the_last_check_changes_nothing(
    client: APIClient, attached: Entitlement, authority: Authority
) -> None:
    old = notification(
        authority,
        "EXPIRED",
        transaction(expires=now()),
        status=2,
        signed=now() - timedelta(minutes=5),
    )
    assert _notify(client, old).status_code == 200
    assert Entitlement.objects.get().state == "active"


@pytest.mark.parametrize("forgery", ["impostor", "bundle", "environment", "broken"])
def test_a_forged_notification_writes_nothing(
    client: APIClient, attached: Entitlement, authority: Authority, forgery: str, settings: Any
) -> None:
    # A Sandbox notification is refused only by a relay that does not take the Sandbox.
    settings.RELAY_APPLE_ACCEPT_SANDBOX = False
    tx = transaction(expires=now())
    later = now() + timedelta(seconds=5)
    if forgery == "impostor":
        signed = notification(Authority("Impostor"), "EXPIRED", tx, status=2, signed=later)
    elif forgery == "bundle":
        signed = notification(authority, "EXPIRED", tx, status=2, signed=later, bundle="x.y")
    elif forgery == "environment":
        signed = notification(
            authority, "EXPIRED", tx, status=2, signed=later, environment="Sandbox"
        )
    else:
        head, payload, sig = notification(authority, "EXPIRED", tx, status=2).split(".")
        signed = f"{head}.{payload}.{sig[::-1]}"
    answer = _notify(client, signed)
    assert answer.status_code == 400
    assert Entitlement.objects.get().state == "active"


SANDBOX_ORIGINAL = "2000000000000002"


@pytest.fixture
def both(
    space_admin: APIClient, apple_api: AppleApi, authority: Authority, client: APIClient
) -> tuple[Entitlement, Entitlement]:
    """A Production entitlement (the space of the vectors) and a Sandbox one (another
    space)."""
    assert _post(space_admin, authority.sign(_subscribed(apple_api))).status_code == 200
    tx = _subscribed(apple_api, environment="Sandbox", original=SANDBOX_ORIGINAL)
    other, other_client = new_space(client)
    answer = other_client.post(
        f"/v1/spaces/{other}/entitlement",
        {"store": "apple", "jws": authority.sign(tx)},
        format="json",
    )
    assert answer.status_code == 200, answer.content
    return Entitlement.objects.get(sandbox=False), Entitlement.objects.get(sandbox=True)


def _sandbox_expired(authority: Authority, original: str) -> str:
    """An EXPIRED notification of the Sandbox, as Apple sends it: no ``appAppleId``."""
    return notification(
        authority,
        "EXPIRED",
        transaction(original=original, expires=now(), environment="Sandbox"),
        status=2,
        signed=now() + timedelta(seconds=5),
        environment="Sandbox",
        app_id=None,
    )


def test_a_sandbox_notification_changes_the_sandbox_entitlement_only(
    client: APIClient,
    both: tuple[Entitlement, Entitlement],
    authority: Authority,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    production, sandbox = both
    assert _notify(client, _sandbox_expired(authority, SANDBOX_ORIGINAL)).status_code == 200
    assert Entitlement.objects.get(pk=sandbox.pk).state == "expired"
    assert Entitlement.objects.get(pk=production.pk).state == "active"
    assert "App Store: sandbox notification accepted." in caplog.messages
    logged = "\n".join(caplog.messages)
    for secret in (SANDBOX_ORIGINAL, sandbox.purchase, sandbox.space_id, MONTHLY):
        assert secret not in logged


def test_a_notification_of_the_other_environment_is_ignored(
    client: APIClient,
    both: tuple[Entitlement, Entitlement],
    authority: Authority,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A Sandbox notification about the Production purchase, and a Production one about the
    Sandbox purchase: 200, nothing changes."""
    caplog.set_level(logging.DEBUG)
    production, sandbox = both
    assert _notify(client, _sandbox_expired(authority, ORIGINAL)).status_code == 200
    production_about_sandbox = notification(
        authority,
        "EXPIRED",
        transaction(original=SANDBOX_ORIGINAL, expires=now()),
        status=2,
        signed=now() + timedelta(seconds=5),
    )
    assert _notify(client, production_about_sandbox).status_code == 200
    assert Entitlement.objects.get(pk=production.pk).state == "active"
    assert Entitlement.objects.get(pk=sandbox.pk).state == "active"
    ignored = "A store notification of the other environment was ignored."
    assert caplog.messages.count(ignored) == 2
    logged = "\n".join(caplog.messages)
    for secret in (ORIGINAL, SANDBOX_ORIGINAL, production.purchase, sandbox.purchase):
        assert secret not in logged


def test_a_sandbox_notification_with_a_production_transaction_is_ignored(
    client: APIClient, both: tuple[Entitlement, Entitlement], authority: Authority
) -> None:
    """The transaction of a notification is verified in the notification's environment."""
    production, _ = both
    signed = notification(
        authority,
        "EXPIRED",
        transaction(expires=now()),  # Production
        status=2,
        signed=now() + timedelta(seconds=5),
        environment="Sandbox",
        app_id=None,
    )
    assert _notify(client, signed).status_code == 200
    assert Entitlement.objects.get(pk=production.pk).state == "active"


def test_a_sandbox_notification_is_refused_when_the_relay_does_not_accept_them(
    client: APIClient, both: tuple[Entitlement, Entitlement], authority: Authority, settings: Any
) -> None:
    _, sandbox = both
    settings.RELAY_APPLE_ACCEPT_SANDBOX = False
    answer = _notify(client, _sandbox_expired(authority, SANDBOX_ORIGINAL))
    assert answer.status_code == 400
    assert Entitlement.objects.get(pk=sandbox.pk).state == "active"


def test_a_sandbox_notification_of_another_bundle_is_refused(
    client: APIClient, both: tuple[Entitlement, Entitlement], authority: Authority
) -> None:
    _, sandbox = both
    signed = notification(
        authority,
        "EXPIRED",
        transaction(original=SANDBOX_ORIGINAL, expires=now(), environment="Sandbox"),
        status=2,
        signed=now() + timedelta(seconds=5),
        environment="Sandbox",
        app_id=None,
        bundle="com.example.other",
    )
    answer = _notify(client, signed)
    assert answer.status_code == 400
    assert answer.json()["detail"] == "the purchase is not of this app"
    assert Entitlement.objects.get(pk=sandbox.pk).state == "active"


def test_a_production_notification_without_the_app_id_is_refused(
    client: APIClient, attached: Entitlement, authority: Authority
) -> None:
    """The Sandbox fallback for a missing app id takes Sandbox notifications only."""
    signed = notification(
        authority,
        "EXPIRED",
        transaction(expires=now()),
        status=2,
        signed=now() + timedelta(seconds=5),
        app_id=None,
    )
    answer = _notify(client, signed)
    assert answer.status_code == 400
    assert answer.json()["detail"] == "the purchase is not of this app"
    assert Entitlement.objects.get().state == "active"


def test_a_notification_of_an_unknown_purchase_writes_nothing(
    client: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    signed = notification(authority, "SUBSCRIBED", transaction(), status=1, subtype="INITIAL_BUY")
    assert _notify(client, signed).status_code == 200
    assert not Entitlement.objects.exists()


def test_a_test_notification_is_taken(
    client: APIClient, apple_api: AppleApi, authority: Authority
) -> None:
    signed = authority.sign(
        {
            "notificationType": "TEST",
            "notificationUUID": "3838df56-31ab-4e2e-9535-e6e9377c4c77",
            "data": {
                "appAppleId": 1234567890,
                "bundleId": "app.housecairn.mobile",
                "environment": "Production",
            },
            "version": "2.0",
            "signedDate": int(now().timestamp() * 1000),
        }
    )
    assert _notify(client, signed).status_code == 200


def test_the_store_routes_are_off_on_a_relay_without_the_store(client: APIClient) -> None:
    assert _notify(client, "x.y.z").status_code == 404
    assert client.post("/v1/stores/google", {}, format="json").status_code == 404
