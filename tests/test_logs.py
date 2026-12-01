# SPDX-License-Identifier: AGPL-3.0-only
"""No token, request body or key reaches the logs, refusals included."""

from __future__ import annotations

import logging

import pytest
from rest_framework.test import APIClient

from conftest import ADMIN, LOG, MEMBER, SPACE, b64, create_space, envelope, token_for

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
