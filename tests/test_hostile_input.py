# SPDX-License-Identifier: AGPL-3.0-only
"""Hostile input gets a clean 4xx of section 3.6, never a server error: a body or a record
nested too deep, a non-ASCII token, an index that is not one, an epoch over what the
database stores, a record or a body over the limits. And a nonce is used once, even by two
requests at the same time."""

from __future__ import annotations

import json
import threading
from typing import Any

import pytest
from django.core.exceptions import RequestDataTooBig
from django.db import connection, connections
from django.test import RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from conftest import (
    ADMIN,
    MEMBER,
    SPACE,
    b64,
    create_space,
    envelope,
    login,
    unb64,
)
from housecairn_relay import errors, membership
from housecairn_relay.models import Challenge, Envelope, Space, Token
from housecairn_relay.wire import Rejected

pytestmark = pytest.mark.django_db
S = b64(SPACE)
NESTED = "[" * 20000 + "]" * 20000
NOT_JSON = {"error": "bad_request", "detail": "The body is not valid JSON."}


def _payload(data: bytes) -> dict[str, str]:
    return {"payload": b64(data), "sig": b64(b"s" * 64)}


@pytest.mark.parametrize(
    "path", ["/v1/spaces", "/v1/auth/challenge", "/v1/auth/token"], ids=lambda p: p
)
def test_a_body_nested_too_deep_is_not_json_on_public_routes(client: APIClient, path: str) -> None:
    answer = client.post(path, NESTED, content_type="application/json")
    assert answer.status_code == 400
    assert answer.json() == NOT_JSON


@pytest.mark.parametrize("route", ["log", "keys"])
def test_a_body_nested_too_deep_is_not_json_with_a_token(client: APIClient, route: str) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    answer = admin.post(f"/v1/spaces/{S}/{route}", NESTED, content_type="application/json")
    assert answer.status_code == 400
    assert answer.json() == NOT_JSON


def test_a_record_nested_too_deep_is_refused_not_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    """On Python 3.13 no payload within record_bytes is deep enough for json.loads to raise
    RecursionError (8192 bytes nest 4096 levels; it raises from about 10000): with the limit
    lifted, the error is still a refusal, for a later Python or a larger limit."""
    monkeypatch.setattr(membership, "RECORD_BYTES", 10**6)
    deep = b"[" * 20000 + b"]" * 20000
    with pytest.raises(Rejected, match="payload is not JSON"):
        membership.Record.parse(_payload(deep))


def test_a_record_over_record_bytes_is_too_large_before_it_is_read(client: APIClient) -> None:
    # Over 8192 bytes, and too deep for json.loads: refused before it is read.
    deep = b"[" * 20000 + b"]" * 20000
    answer = client.post("/v1/spaces", {"space": S, "genesis": _payload(deep)}, format="json")
    assert answer.status_code == 413
    assert answer.json() == {
        "error": "too_large",
        "detail": "record is over 8192 bytes",
        "limit": 8192,
    }
    create_space(client)
    admin = login(client, ADMIN)
    answer = admin.post(f"/v1/spaces/{S}/log", _payload(b"{" + b" " * 8192 + b"}"), format="json")
    assert answer.status_code == 413
    assert answer.json()["error"] == "too_large"


@override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=1000)
def test_a_body_over_the_upload_limit_is_too_large(client: APIClient) -> None:
    body = '{"space": "' + "A" * 2000 + '"}'
    answer = client.post("/v1/spaces", body, content_type="application/json")
    assert answer.status_code == 413
    assert answer.json() == {
        "error": "too_large",
        "detail": "The body is over the size this relay takes.",
        "limit": 1000,
    }


@pytest.mark.parametrize("value", ["é", "tok\u00e9n", "\u2603" * 43])
def test_a_token_that_is_not_ascii_is_unauthorized(client: APIClient, value: str) -> None:
    create_space(client)
    client.credentials(HTTP_AUTHORIZATION="Bearer " + value)
    answer = client.get(f"/v1/spaces/{S}/head")
    assert answer.status_code == 401
    assert answer.json()["error"] == "unauthorized"


@pytest.mark.parametrize("after", ["²", "٣", "0" * 5000, "1" * 19, "1.0", " 1", "1\n"])
def test_an_index_that_is_not_one_is_a_bad_request(client: APIClient, after: str) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    answer = admin.get(f"/v1/spaces/{S}/log", {"after": after})
    assert answer.status_code == 400
    assert answer.json() == {"error": "bad_request", "detail": "after is not an integer."}


def test_the_largest_index_is_read(client: APIClient) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    answer = admin.get(f"/v1/spaces/{S}/log", {"after": "9" * 18})
    assert answer.status_code == 200
    assert answer.json() == {"records": []}


@pytest.mark.parametrize("epoch", [2**31, 2**32 - 1, 0])
def test_an_epoch_over_what_is_stored_is_a_bad_request(client: APIClient, epoch: int) -> None:
    # Signed for that epoch: only the bound refuses it.
    answer = create_space(client, [envelope(SPACE, epoch, ADMIN, ADMIN)])
    assert answer.status_code == 400
    assert answer.json() == {"error": "bad_request", "detail": "envelope epoch"}
    assert not Space.objects.exists()
    create_space(client)
    admin = login(client, ADMIN)
    answer = admin.post(
        f"/v1/spaces/{S}/keys", {"envelopes": [envelope(SPACE, epoch, ADMIN, ADMIN)]}, format="json"
    )
    assert answer.status_code == 400
    assert not Envelope.objects.exists()


def test_the_largest_epoch_is_stored(client: APIClient) -> None:
    """2**31 - 1 fits the PositiveIntegerField on SQLite and on PostgreSQL."""
    env = envelope(SPACE, 2**31 - 1, ADMIN, ADMIN)
    assert create_space(client, [env]).status_code == 201
    assert Envelope.objects.get().epoch == 2**31 - 1
    admin = login(client, ADMIN)
    assert admin.get(f"/v1/spaces/{S}/keys").json() == {"envelopes": [env]}


def _signed_challenge(client: APIClient) -> dict[str, str]:
    answer = client.post("/v1/auth/challenge", {"space": S, "device": b64(ADMIN.id)}, format="json")
    nonce = unb64(answer.json()["nonce"])
    sig = ADMIN.sign.sign(b"hcauth1" + SPACE + ADMIN.id + nonce).signature
    return {"space": S, "device": b64(ADMIN.id), "nonce": b64(nonce), "sig": b64(sig)}


def test_the_nonce_is_taken_by_one_delete_before_any_read(client: APIClient) -> None:
    """No SELECT of the nonce before its DELETE: the count of rows the DELETE removed is
    what lets a request go on, so that two requests cannot both read it and both pass."""
    create_space(client)
    body = _signed_challenge(client)
    with CaptureQueriesContext(connection) as queries:
        assert client.post("/v1/auth/token", body, format="json").status_code == 200
    challenge_queries = [
        q["sql"] for q in queries.captured_queries if "housecairn_relay_challenge" in q["sql"]
    ]
    assert len(challenge_queries) == 1, challenge_queries
    assert challenge_queries[0].startswith("DELETE"), challenge_queries
    assert not Challenge.objects.exists()


@pytest.mark.django_db(transaction=True)
def test_two_requests_with_one_nonce_get_one_token() -> None:
    """Two requests at once with the same signed nonce, on PostgreSQL (SQLite serializes
    writers, so the race cannot happen there): one token, one 401, every time."""
    if connection.vendor != "postgresql":
        pytest.skip("concurrent writers need PostgreSQL")
    create_space(APIClient())
    for _ in range(20):
        body = _signed_challenge(APIClient())
        barrier = threading.Barrier(2)
        codes: list[int] = []

        def ask(
            body: dict[str, Any] = body,
            barrier: threading.Barrier = barrier,
            codes: list[int] = codes,
        ) -> None:
            try:
                barrier.wait(timeout=10)
                codes.append(APIClient().post("/v1/auth/token", body, format="json").status_code)
            finally:
                connections.close_all()

        threads = [threading.Thread(target=ask) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert sorted(codes) == [200, 401]
    assert Token.objects.filter(expires__gt=timezone.now()).count() == 20


def test_a_refused_token_tells_nothing_of_the_cause(client: APIClient) -> None:
    """Unknown device, bad signature, unknown nonce: one and the same 401."""
    create_space(client)
    answers = []
    # A device that is not in the space, with a nonce it was given and signed.
    challenge = client.post(
        "/v1/auth/challenge", {"space": S, "device": b64(MEMBER.id)}, format="json"
    )
    nonce = unb64(challenge.json()["nonce"])
    sig = MEMBER.sign.sign(b"hcauth1" + SPACE + MEMBER.id + nonce).signature
    answers.append(
        client.post(
            "/v1/auth/token",
            {"space": S, "device": b64(MEMBER.id), "nonce": b64(nonce), "sig": b64(sig)},
            format="json",
        )
    )
    # A device of the space, with a bad signature.
    body = _signed_challenge(client)
    answers.append(client.post("/v1/auth/token", {**body, "sig": b64(b"x" * 64)}, format="json"))
    # A nonce never given.
    answers.append(client.post("/v1/auth/token", {**body, "nonce": b64(b"n" * 32)}, format="json"))
    assert [a.status_code for a in answers] == [401, 401, 401]
    assert {a.content for a in answers} == {
        b'{"error":"unauthorized","detail":"Authentication failed."}'
    }


def test_a_body_too_large_read_outside_drf_is_too_large_too() -> None:
    answer = errors.bad_request(RequestFactory().post("/v1/spaces"), RequestDataTooBig())
    assert answer.status_code == 413
    assert json.loads(answer.content)["error"] == "too_large"
    other = errors.bad_request(RequestFactory().post("/v1/spaces"), ValueError())
    assert other.status_code == 400
