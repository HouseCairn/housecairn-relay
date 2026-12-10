# SPDX-License-Identifier: AGPL-3.0-only
"""No token, request body or key reaches the logs, refusals included."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

import pytest
from rest_framework.test import APIClient

from conftest import ADMIN, LOG, MEMBER, SPACE, b64, create_space, envelope, token_for
from stores import (
    ORIGINAL,
    Authority,
    google_purchase,
    notification,
    now,
    purchase_token,
    renewal,
    rtdn,
    transaction,
)

pytestmark = pytest.mark.django_db


def test_nothing_secret_or_sent_is_logged(
    client: APIClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    env = envelope(SPACE, 1, ADMIN, ADMIN)
    assert create_space(client, [env]).status_code == 201
    answer = token_for(client, ADMIN)
    token = answer.json()["token"]
    authed = APIClient()
    authed.credentials(HTTP_AUTHORIZATION="Bearer " + token)
    authed.get(f"/v1/spaces/{b64(SPACE)}/keys")
    authed.post(f"/v1/spaces/{b64(SPACE)}/log", LOG[1], format="json")
    # Refusals, which Django logs as warnings: a bad token, a bad body, a record out of order,
    # a device that is not in the space.
    bad = APIClient()
    bad.credentials(HTTP_AUTHORIZATION="Bearer " + token[::-1])
    bad.get(f"/v1/spaces/{b64(SPACE)}/head")
    authed.post(f"/v1/spaces/{b64(SPACE)}/log", LOG[4], format="json")
    authed.post(
        f"/v1/spaces/{b64(SPACE)}/log", "{not json " + token, content_type="application/json"
    )
    authed.post(
        f"/v1/spaces/{b64(SPACE)}/keys", {"envelopes": [{"sealed": env["sealed"]}]}, format="json"
    )
    token_for(client, MEMBER)  # added by LOG[1], so it gets a token
    client.post(
        "/v1/auth/token",
        {"space": b64(SPACE), "device": b64(ADMIN.id), "nonce": b64(b"n" * 32), "sig": env["sig"]},
        format="json",
    )

    text = "\n".join(
        f"{r.getMessage()} {r.args!r} {getattr(r, 'request', '')!r}" for r in caplog.records
    )
    assert caplog.records, "the refusals above are logged by Django"
    secrets = [
        token,
        token[::-1],
        env["sealed"],
        env["sig"],
        LOG[1]["payload"],
        LOG[1]["sig"],
        LOG[4]["payload"],
        b64(ADMIN.sign.verify_key.encode()),
        b64(MEMBER.sign.verify_key.encode()),
        b64(ADMIN.sign.encode()),
    ]
    for value in secrets:
        assert value not in text
        assert value[:16] not in text


def test_no_purchase_jws_or_store_token_is_logged(
    space_admin: APIClient,
    apple_api: Any,
    play: Any,
    authority: Any,
    client: APIClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The subscription (protocol section 3.5): a signed transaction, a notification, a
    purchase token and an OIDC token of Pub/Sub never reach a log, refusals and store
    failures included."""
    caplog.set_level(logging.DEBUG)
    tx = transaction()
    apple_api.statuses[ORIGINAL] = (1, tx, renewal())
    jws = authority.sign(tx)
    entitlement = f"/v1/spaces/{b64(SPACE)}/entitlement"
    assert (
        space_admin.post(entitlement, {"store": "apple", "jws": jws}, format="json").status_code
        == 200
    )
    forged = Authority("Impostor").sign(tx)
    space_admin.post(entitlement, {"store": "apple", "jws": forged}, format="json")
    signed = notification(authority, "EXPIRED", tx, status=2, signed=now() + timedelta(seconds=5))
    client.post("/v1/stores/apple", {"signedPayload": signed}, format="json")
    client.post("/v1/stores/apple", {"signedPayload": signed[::-1]}, format="json")
    token = purchase_token()
    play.purchases[token] = (200, google_purchase())
    space_admin.post(
        entitlement, {"store": "google", "product": "familysync", "token": token}, format="json"
    )
    unknown = purchase_token()
    space_admin.post(
        entitlement, {"store": "google", "product": "familysync", "token": unknown}, format="json"
    )
    oidc = play.oidc_token()
    client.post(
        "/v1/stores/google", rtdn(token, 12), format="json", HTTP_AUTHORIZATION="Bearer " + oidc
    )
    bad = play.oidc_token(audience="https://other.example.com")
    client.post(
        "/v1/stores/google", rtdn(token, 12), format="json", HTTP_AUTHORIZATION="Bearer " + bad
    )

    text = "\n".join(
        f"{r.getMessage()} {r.args!r} {getattr(r, 'request', '')!r}" for r in caplog.records
    )
    assert caplog.records, "the refusals above are logged by Django"
    for value in (jws, forged, signed, token, unknown, oidc, bad, ORIGINAL):
        for part in {value, value[:16], value[-16:], *value.split(".")}:
            if len(part) >= 8:
                assert part not in text
