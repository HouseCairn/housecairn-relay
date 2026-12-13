# SPDX-License-Identifier: AGPL-3.0-only
"""The subscription of a space (protocol section 3.5, ADR 0006 of the mobile repository):
the columns kept, what each state opens, the read-only period and the deletion, a relay
that does not require it (no store called, ever), hostile bodies, the settings refused at
start."""

from __future__ import annotations

import io
import os
import secrets
import subprocess
import sys
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import requests
from appstoreserverlibrary.api_client import AppStoreServerAPIClient
from django.core.management import call_command
from django.db import connection
from django.utils import timezone
from rest_framework.test import APIClient

from conftest import (
    ENTITLEMENT,
    SPACE,
    b64,
    make_batch,
    make_blob,
    make_snapshot,
    new_space,
    with_member,
)
from housecairn_relay.entitlement import access, apple, config, google
from housecairn_relay.entitlement.common import Verified
from housecairn_relay.entitlement.models import Entitlement
from housecairn_relay.models import Blob, Snapshot, Space
from stores import Authority, GoogleFake, purchase_token, rtdn, transaction

pytestmark = pytest.mark.django_db
S = b64(SPACE)
ROOT = Path(__file__).resolve().parent.parent
BLOB = "AAAAAAAAAAAAAAAAAAAAAA"


def test_the_table_has_the_columns_of_adr_0006() -> None:
    """Store, hash of the purchase, product, expiry, state, last check, Apple's Sandbox or
    not, and the space it pays for: nothing else (no price, currency, country, account or
    receipt)."""
    with connection.cursor() as cursor:
        columns = {
            c.name
            for c in connection.introspection.get_table_description(cursor, "relay_entitlement")
        }
    assert columns == {
        "space_id",
        "store",
        "purchase",
        "product",
        "expires",
        "state",
        "checked_at",
        "sandbox",
    }


def _upload_all(member: APIClient) -> list[int]:
    return [
        member.post(
            f"/v1/spaces/{S}/batches", make_batch(1), content_type="application/octet-stream"
        ).status_code,
        member.put(
            f"/v1/spaces/{S}/snapshot", make_snapshot(0), content_type="application/octet-stream"
        ).status_code,
        member.put(
            f"/v1/spaces/{S}/blobs/{BLOB}", make_blob(), content_type="application/octet-stream"
        ).status_code,
    ]


def _entitle(state: str, expires: Any = None, space: str = S) -> Entitlement:
    return Entitlement.objects.create(
        space_id=space,
        store="apple",
        purchase=secrets.token_hex(32),
        product="app.housecairn.mobile.familysync.monthly",
        state=state,
        expires=expires,
        checked_at=timezone.now(),
    )


@pytest.fixture
def required(settings: Any) -> None:
    settings.RELAY_REQUIRE_ENTITLEMENT = True


def test_info_announces_the_requirement(client: APIClient, settings: Any) -> None:
    assert client.get("/v1/info").json()["entitlement_required"] is False
    settings.RELAY_REQUIRE_ENTITLEMENT = True
    assert client.get("/v1/info").json()["entitlement_required"] is True


def test_a_new_space_has_30_days_to_subscribe(client: APIClient, required: None) -> None:
    member = with_member(client)
    space = Space.objects.get(id=S)
    head = member.get(f"/v1/spaces/{S}/head").json()["entitlement"]
    assert head["required"] is True
    assert head["state"] == "none"
    assert head["expires"] is None
    assert head["delete_after"] == access.iso(space.created_at + timedelta(days=30))
    assert _upload_all(member) == [402, 402, 402]
    answer = member.post(
        f"/v1/spaces/{S}/batches", make_batch(1), content_type="application/octet-stream"
    )
    assert answer.json()["error"] == "payment_required"
    assert not Snapshot.objects.exists()
    assert not Blob.objects.exists()


@pytest.mark.parametrize("state", ["active", "grace"])
def test_an_active_or_grace_subscription_uploads(
    client: APIClient, required: None, state: str
) -> None:
    member = with_member(client)
    _entitle(state, timezone.now() + timedelta(days=3))
    assert _upload_all(member) == [201, 201, 201]
    head = member.get(f"/v1/spaces/{S}/head").json()["entitlement"]
    assert head["state"] == state
    assert head["delete_after"] is None


@pytest.mark.parametrize("state", ["expired", "refunded"])
def test_an_ended_subscription_is_read_only(
    client: APIClient, required: None, state: str, settings: Any
) -> None:
    member = with_member(client)
    settings.RELAY_REQUIRE_ENTITLEMENT = False
    assert _upload_all(member) == [201, 201, 201]
    settings.RELAY_REQUIRE_ENTITLEMENT = True
    ended = timezone.now() + timedelta(days=40)  # after the creation: 30 days after it
    _entitle(state, ended)
    assert _upload_all(member) == [402, 402, 402]
    # Downloads stay open.
    assert member.get(f"/v1/spaces/{S}/batches?after=0").status_code == 200
    assert member.get(f"/v1/spaces/{S}/snapshot").status_code == 200
    assert member.get(f"/v1/spaces/{S}/blobs/{BLOB}").status_code == 200
    assert member.get(f"/v1/spaces/{S}/blobs").status_code == 200
    head = member.get(f"/v1/spaces/{S}/head").json()["entitlement"]
    assert head["state"] == state
    assert head["delete_after"] == access.iso(ended + timedelta(days=30))


def test_a_relay_that_does_not_require_it_never_refuses(client: APIClient) -> None:
    member = with_member(client)
    _entitle("expired", timezone.now() - timedelta(days=90))
    assert _upload_all(member) == [201, 201, 201]
    head = member.get(f"/v1/spaces/{S}/head").json()["entitlement"]
    assert head == {"required": False, "state": "none", "expires": None, "delete_after": None}


def _prune(now: Any) -> None:
    from housecairn_relay.retention import prune

    prune(now)


def test_the_space_goes_after_its_read_only_period_files_included(
    client: APIClient,
    required: None,
    settings: Any,
    files_dir: Path,
    django_capture_on_commit_callbacks: Any,
) -> None:
    member = with_member(client)
    settings.RELAY_REQUIRE_ENTITLEMENT = False
    assert _upload_all(member) == [201, 201, 201]
    settings.RELAY_REQUIRE_ENTITLEMENT = True
    ended = timezone.now()
    _entitle("expired", ended)
    files = [p for p in files_dir.iterdir() if not p.name.startswith(".")]
    assert len(files) == 2  # the snapshot and the blob
    _prune(ended + timedelta(days=30) - timedelta(minutes=1))
    assert Space.objects.filter(id=S).exists()
    with django_capture_on_commit_callbacks(execute=True):
        _prune(ended + timedelta(days=30, minutes=1))
    assert not Space.objects.filter(id=S).exists()
    assert not Entitlement.objects.exists()
    assert [p for p in files_dir.iterdir() if not p.name.startswith(".")] == []


def test_the_command_deletes_a_new_space_never_subscribed(
    client: APIClient, required: None
) -> None:
    with_member(client)
    Space.objects.filter(id=S).update(created_at=timezone.now() - timedelta(days=31))
    other, _ = new_space(client)  # created now: kept
    call_command("prune_relay", stdout=io.StringIO())
    assert not Space.objects.filter(id=S).exists()
    assert Space.objects.filter(id=other).exists()


def test_an_active_space_and_a_relay_without_requirement_keep_everything(
    client: APIClient, settings: Any
) -> None:
    with_member(client)
    other, _ = new_space(client)
    Space.objects.update(created_at=timezone.now() - timedelta(days=400))
    _entitle("expired", timezone.now() - timedelta(days=300))
    _prune(timezone.now())
    assert Space.objects.count() == 2  # the requirement is off
    settings.RELAY_REQUIRE_ENTITLEMENT = True
    _entitle("active", timezone.now() - timedelta(days=300), space=other)
    _prune(timezone.now())
    assert list(Space.objects.values_list("id", flat=True)) == [other]


# A relay that does not require the subscription calls no store --------------------------


class StoreCalledError(AssertionError):
    pass


def _refuse(*args: Any, **kwargs: Any) -> Any:
    raise StoreCalledError("a store was called")


def test_without_the_requirement_no_store_is_ever_called(
    client: APIClient,
    settings: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    authority: Authority,
) -> None:
    """Credentials of both stores set, the requirement off: every route answers without a
    single request to Apple or Google (each client fails at its first call)."""
    fake = GoogleFake()
    settings.RELAY_APPLE_KEY_FILE = str(tmp_path / "missing.p8")
    settings.RELAY_APPLE_KEY_ID = "ABCDEF1234"
    settings.RELAY_APPLE_ISSUER_ID = "57246542-96fe-1a63-e053-0824d011072a"
    settings.RELAY_APPLE_APP_ID = "1234567890"
    settings.RELAY_GOOGLE_SERVICE_ACCOUNT_FILE = str(fake.account(tmp_path))
    settings.RELAY_GOOGLE_PUBSUB_AUDIENCE = "https://relay.example.com/v1/stores/google"
    settings.RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT = "push@example.com"
    monkeypatch.setattr(AppStoreServerAPIClient, "_execute_request", _refuse)
    monkeypatch.setattr(requests, "request", _refuse)
    monkeypatch.setattr(requests, "post", _refuse)
    monkeypatch.setattr(requests.Session, "request", _refuse)
    monkeypatch.setattr(google, "transport", httpx.MockTransport(_refuse))
    monkeypatch.setattr(apple, "_tools", _refuse)
    member = with_member(client)
    token = purchase_token()
    for body in (
        {"store": "apple", "jws": authority.sign(transaction())},
        {"store": "google", "product": "familysync", "token": token},
        {"store": "other"},
    ):
        answer = member.post(ENTITLEMENT, body, format="json")
        assert answer.status_code == 200
        assert answer.json() == {"state": "none", "expires": None}
    assert (
        client.post("/v1/stores/apple", {"signedPayload": "a.b.c"}, format="json").status_code
        == 404
    )
    assert (
        client.post(
            "/v1/stores/google",
            rtdn(token),
            format="json",
            HTTP_AUTHORIZATION="Bearer " + fake.oidc_token(),
        ).status_code
        == 404
    )
    assert _upload_all(member) == [201, 201, 201]
    assert not Entitlement.objects.exists()
    assert fake.calls == []


# Hostile bodies: 400, never 500 -----------------------------------------------------------


HOSTILE: list[tuple[str, Callable[[], Any]]] = [
    ("nested", lambda: "[" * 20000 + "]" * 20000),
    ("nested object", lambda: '{"store": "apple", "jws": ' + "[" * 5000 + "]" * 5000 + "}"),
    ("not json", lambda: "{not json"),
    ("not an object", lambda: '["apple"]'),
    ("non ascii", lambda: '{"store": "apple", "jws": "\u00e9\u00e9.\u00e9.\u00e9"}'),
    ("control", lambda: '{"store": "apple", "jws": "a.b\\u0000.c"}'),
    ("big int", lambda: '{"store": "apple", "jws": ' + "9" * 5000 + "}"),
    ("megabytes", lambda: '{"store": "apple", "jws": "' + "a" * (3 * 1024 * 1024) + '"}'),
    ("invalid utf-8", lambda: b'{"store": "\xff\xfe"}'),
    ("google token", lambda: '{"store": "google", "product": "familysync", "token": 5}'),
    ("no store", lambda: "{}"),
]


@pytest.mark.parametrize(("name", "body"), HOSTILE, ids=[name for name, _ in HOSTILE])
def test_a_hostile_purchase_is_a_400(
    space_admin: APIClient,
    apple_api: Any,
    play: GoogleFake,
    name: str,
    body: Callable[[], Any],
) -> None:
    answer = space_admin.post(ENTITLEMENT, body(), content_type="application/json")
    assert answer.status_code == 400, answer.content
    assert answer.json()["error"] == "bad_request"
    assert apple_api.calls == []
    assert play.calls == []
    assert not Entitlement.objects.exists()


@pytest.mark.parametrize(("name", "body"), HOSTILE, ids=[name for name, _ in HOSTILE])
def test_a_hostile_notification_is_a_400(
    client: APIClient, apple_api: Any, play: GoogleFake, name: str, body: Callable[[], Any]
) -> None:
    answer = client.post("/v1/stores/apple", body(), content_type="application/json")
    assert answer.status_code == 400, answer.content
    pushed = client.post(
        "/v1/stores/google",
        body(),
        content_type="application/json",
        HTTP_AUTHORIZATION="Bearer " + play.oidc_token(),
    )
    assert pushed.status_code == 400, pushed.content


def test_a_space_deleted_before_the_lock_is_a_403(
    space_admin: APIClient, apple_api: Any, authority: Authority, monkeypatch: pytest.MonkeyPatch
) -> None:
    def deleted(jws: object, now: Any) -> Verified:
        Space.objects.filter(id=S).delete()
        return Verified("apple", "a" * 64, "p", "active", None)

    monkeypatch.setattr(apple, "check_purchase", deleted)
    answer = space_admin.post(ENTITLEMENT, {"store": "apple", "jws": "a.b.c"}, format="json")
    assert answer.status_code == 403
    assert not Entitlement.objects.exists()


# Settings refused at start ---------------------------------------------------------------


def _environment(**variables: str) -> dict[str, str]:
    keep = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_")}
    keep.pop("DATABASE_URL", None)
    return {**keep, "PYTHONPATH": str(ROOT / "src"), **variables}


def _settings_process(**variables: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", "import relay_project.settings"],
        cwd=ROOT,
        env=_environment(**variables),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


APPLE_SET = {
    "RELAY_APPLE_KEY_FILE": "/run/secrets/apple.p8",
    "RELAY_APPLE_KEY_ID": "ABCDEF1234",
    "RELAY_APPLE_ISSUER_ID": "57246542-96fe-1a63-e053-0824d011072a",
    "RELAY_APPLE_APP_ID": "1234567890",
}
GOOGLE_SET = {
    "RELAY_GOOGLE_SERVICE_ACCOUNT_FILE": "/run/secrets/play.json",
    "RELAY_GOOGLE_PUBSUB_AUDIENCE": "https://relay.example.com/v1/stores/google",
    "RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT": "push@example.com",
}


@pytest.mark.parametrize(
    ("variables", "message"),
    [
        ({"RELAY_REQUIRE_ENTITLEMENT": "true"}, "without the credentials of a store"),
        (
            {"RELAY_REQUIRE_ENTITLEMENT": "true", "RELAY_APPLE_KEY_FILE": "/run/k.p8"},
            "partial App Store setting: RELAY_APPLE_KEY_ID",
        ),
        (
            {"RELAY_REQUIRE_ENTITLEMENT": "true", **APPLE_SET, "RELAY_APPLE_APP_ID": ""},
            "partial App Store setting: RELAY_APPLE_APP_ID",
        ),
        (
            {
                "RELAY_REQUIRE_ENTITLEMENT": "true",
                **GOOGLE_SET,
                "RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT": "",
            },
            "partial Google Play setting: RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT",
        ),
        ({"RELAY_APPLE_ENVIRONMENT": "Xcode"}, "neither Production nor Sandbox"),
        ({"RELAY_APPLE_APP_ID": "12ab"}, "RELAY_APPLE_APP_ID is not a number"),
        ({"RELAY_APPLE_ACCEPT_SANDBOX": "maybe"}, "RELAY_APPLE_ACCEPT_SANDBOX is neither"),
    ],
)
def test_the_settings_refuse_to_load(variables: dict[str, str], message: str) -> None:
    result = _settings_process(**variables)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr
    assert message in result.stderr


@pytest.mark.parametrize(
    "variables",
    [
        {},
        {"RELAY_REQUIRE_ENTITLEMENT": "false", "RELAY_APPLE_KEY_FILE": "/run/k.p8"},
        {"RELAY_REQUIRE_ENTITLEMENT": "true", **APPLE_SET},
        {"RELAY_REQUIRE_ENTITLEMENT": "true", **GOOGLE_SET},
        {"RELAY_REQUIRE_ENTITLEMENT": "true", **APPLE_SET, "RELAY_APPLE_ACCEPT_SANDBOX": "false"},
        {"RELAY_APPLE_ACCEPT_SANDBOX": " TRUE "},
        {
            "RELAY_REQUIRE_ENTITLEMENT": "true",
            **{k: v for k, v in APPLE_SET.items() if k != "RELAY_APPLE_APP_ID"},
            "RELAY_APPLE_ENVIRONMENT": "Sandbox",
        },
    ],
)
def test_the_settings_load(variables: dict[str, str]) -> None:
    result = _settings_process(**variables)
    assert result.returncode == 0, result.stderr


def test_the_refusal_reads_only_its_settings() -> None:
    assert config.refusal({"RELAY_APPLE_ENVIRONMENT": "Production"}) == ""
