# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of sections 3.1 and 3.2, from the outside."""

from __future__ import annotations

import hashlib
from datetime import timedelta

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from conftest import (
    ADMIN,
    LOG,
    MEMBER,
    OTHER_SPACE,
    SPACE,
    VECTORS,
    b64,
    create_space,
    envelope,
    login,
    token_for,
    unb64,
)
from housecairn_relay.models import Challenge, Envelope, Record, Space, Token

pytestmark = pytest.mark.django_db
S = b64(SPACE)


def test_info_and_the_protocol_header(client: APIClient) -> None:
    answer = client.get("/v1/info")
    assert answer.status_code == 200
    assert answer["HC-Protocol"] == "1"
    body = answer.json()
    assert body["protocols"] == [1]
    assert body["entitlement_required"] is False
    assert body["push"] == {"apns": False, "fcm": False, "unifiedpush": False}
    assert body["limits"] == {
        "record_bytes": 8192,
        "envelopes_per_request": 64,
        "space_bytes": 2 * 1024**3,
        "batch_bytes": 256 * 1024,
        "snapshot_bytes": 50 * 1024**2,
        "file_bytes": 20 * 1024**2,
        "blob_bytes": 4 + 24 + 321 * (65536 + 17),
        "devices_per_space": 12,
        "requests_per_hour": 600,
        "anonymous_requests_per_hour": 120,
        "envelopes_per_device_epoch": 16,
        "header_bytes": 4096,
        "batches_per_page": 1000,
        "page_bytes": 4 * 1024 * 1024,
        "blobs_per_page": 1000,
        "invites_per_day": 10,
        "invite_box_bytes": 4096,
        "wake_interval": 1200,
    }


def test_errors_have_the_format_of_section_3_6_and_the_header(client: APIClient) -> None:
    answer = client.get("/v1/nowhere")
    assert answer.status_code == 404
    assert answer["HC-Protocol"] == "1"
    assert answer.json() == {"error": "not_found", "detail": "Not found."}
    answer = client.get(f"/v1/spaces/{S}/head")
    assert answer.status_code == 401
    assert answer["HC-Protocol"] == "1"
    assert answer.json()["error"] == "unauthorized"
    answer = client.post("/v1/spaces", "{oops", content_type="application/json")
    assert answer.status_code == 400
    assert answer.json() == {"error": "bad_request", "detail": "The body is not valid JSON."}


def test_a_space_is_created_once_with_its_envelopes(client: APIClient) -> None:
    env = envelope(SPACE, 1, ADMIN, ADMIN)
    answer = create_space(client, [env])
    assert answer.status_code == 201
    assert answer.json() == {"space": S}
    space = Space.objects.get(id=S)
    assert space.recovery_id == b64(bytes.fromhex(VECTORS["record"]["recovery"]["id"]))
    assert Record.objects.filter(space=space).count() == 1
    assert Envelope.objects.filter(space=space).count() == 1
    again = create_space(client, [env])
    assert again.status_code == 409
    assert again.json()["error"] == "conflict"


def test_a_space_with_a_bad_envelope_is_not_created(client: APIClient) -> None:
    env = envelope(SPACE, 1, ADMIN, ADMIN)
    env["sig"] = env["sig"][::-1]
    assert create_space(client, [env]).status_code in (400, 403)
    assert not Space.objects.exists()
    by_stranger = envelope(SPACE, 1, ADMIN, MEMBER)  # the member is not in the log yet
    assert create_space(client, [by_stranger]).status_code == 403
    assert create_space(client, [{"epoch": 1.0}]).status_code == 400
    assert not Space.objects.exists()


def test_a_genesis_with_a_bad_space_id_is_a_bad_request(client: APIClient) -> None:
    answer = client.post("/v1/spaces", {"space": "abc", "genesis": LOG[0]}, format="json")
    assert answer.status_code == 400
    answer = client.post("/v1/spaces", {"space": S, "genesis": LOG[1]}, format="json")
    assert answer.status_code == 403


def test_a_token_is_given_for_a_signed_nonce_and_stored_hashed(client: APIClient) -> None:
    create_space(client)
    answer = token_for(client, ADMIN)
    assert answer.status_code == 200
    token = answer.json()["token"]
    assert answer.json()["expires_in"] == 3600
    stored = Token.objects.get()
    assert stored.key_hash == hashlib.sha256(token.encode()).hexdigest()
    assert token not in stored.key_hash
    assert timedelta(minutes=59) < stored.expires - timezone.now() <= timedelta(hours=1)
    authed = APIClient()
    authed.credentials(HTTP_AUTHORIZATION="Bearer " + token)
    assert authed.get(f"/v1/spaces/{S}/head").status_code == 200


def _challenge(client: APIClient) -> bytes:
    answer = client.post("/v1/auth/challenge", {"space": S, "device": b64(ADMIN.id)}, format="json")
    assert answer.status_code == 200
    assert answer.json()["expires"] > timezone.now().timestamp()
    return unb64(answer.json()["nonce"])


def _token(client: APIClient, nonce: bytes, sig: bytes, device: bytes = ADMIN.id) -> int:
    return client.post(
        "/v1/auth/token",
        {"space": S, "device": b64(device), "nonce": b64(nonce), "sig": b64(sig)},
        format="json",
    ).status_code


def test_a_nonce_is_used_once(client: APIClient) -> None:
    create_space(client)
    nonce = _challenge(client)
    sig = ADMIN.sign.sign(b"hcauth1" + SPACE + ADMIN.id + nonce).signature
    assert _token(client, nonce, sig) == 200
    assert _token(client, nonce, sig) == 401


def test_a_bad_signature_burns_the_nonce(client: APIClient) -> None:
    create_space(client)
    nonce = _challenge(client)
    wrong = ADMIN.sign.sign(b"hcauth1" + OTHER_SPACE + ADMIN.id + nonce).signature
    assert _token(client, nonce, wrong) == 401
    right = ADMIN.sign.sign(b"hcauth1" + SPACE + ADMIN.id + nonce).signature
    assert _token(client, nonce, right) == 401


def test_an_expired_nonce_is_refused(client: APIClient) -> None:
    create_space(client)
    nonce = _challenge(client)
    Challenge.objects.update(expires=timezone.now() - timedelta(seconds=1))
    sig = ADMIN.sign.sign(b"hcauth1" + SPACE + ADMIN.id + nonce).signature
    assert _token(client, nonce, sig) == 401


def test_an_unknown_device_gets_no_token(client: APIClient) -> None:
    create_space(client)
    answer = token_for(client, MEMBER)  # not added yet
    assert answer.status_code == 401
    assert answer.json()["error"] == "unauthorized"


def test_a_challenge_for_an_unknown_space_is_not_found(client: APIClient) -> None:
    answer = client.post(
        "/v1/auth/challenge", {"space": b64(OTHER_SPACE), "device": b64(ADMIN.id)}, format="json"
    )
    assert answer.status_code == 404


def test_a_removed_device_loses_its_tokens_and_gets_no_other(client: APIClient) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    assert admin.post(f"/v1/spaces/{S}/log", LOG[1], format="json").status_code == 201
    member = login(client, MEMBER)
    assert member.get(f"/v1/spaces/{S}/head").status_code == 200
    assert admin.post(f"/v1/spaces/{S}/log", LOG[2], format="json").status_code == 201  # remove
    assert member.get(f"/v1/spaces/{S}/head").status_code == 401
    assert token_for(client, MEMBER).status_code == 401


def test_an_expired_token_is_refused(client: APIClient) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    Token.objects.update(expires=timezone.now() - timedelta(seconds=1))
    assert admin.get(f"/v1/spaces/{S}/head").status_code == 401


def test_a_token_of_one_space_opens_no_other(client: APIClient) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    assert admin.get(f"/v1/spaces/{b64(OTHER_SPACE)}/head").status_code == 403
    assert admin.get(f"/v1/spaces/{b64(OTHER_SPACE)}/log").status_code == 403


def test_head_of_a_new_space(client: APIClient) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    assert admin.get(f"/v1/spaces/{S}/head").json() == {
        "pos": 0,
        "log": 0,
        "epoch": 1,
        "snapshot_covers": 0,
        "oldest_pos": 0,
        "usage": {"bytes": 0, "limit": 2 * 1024**3},
        # A relay that does not require the subscription (the default): section 3.5.
        "entitlement": {"required": False, "state": "none", "expires": None, "delete_after": None},
    }


def test_the_log_is_read_after_an_index(client: APIClient) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    for record in LOG[1:3]:
        admin.post(f"/v1/spaces/{S}/log", record, format="json")
    assert admin.get(f"/v1/spaces/{S}/log?after=0").json()["records"] == LOG[1:3]
    assert admin.get(f"/v1/spaces/{S}/log?after=2").json()["records"] == []
    assert admin.get(f"/v1/spaces/{S}/log?after=-1").status_code == 400


def test_a_record_that_is_not_next_is_a_conflict(client: APIClient) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    assert admin.post(f"/v1/spaces/{S}/log", LOG[2], format="json").status_code == 409
    assert admin.post(f"/v1/spaces/{S}/log", LOG[0], format="json").status_code == 409
    assert admin.post(f"/v1/spaces/{S}/log", {"payload": "x"}, format="json").status_code == 400


def test_keys_give_the_envelopes_of_the_calling_device_only(client: APIClient) -> None:
    create_space(client, [envelope(SPACE, 1, ADMIN, ADMIN)])
    admin = login(client, ADMIN)
    admin.post(f"/v1/spaces/{S}/log", LOG[1], format="json")  # add the member
    for_member = [envelope(SPACE, 1, MEMBER, ADMIN), envelope(SPACE, 2, MEMBER, ADMIN)]
    answer = admin.post(f"/v1/spaces/{S}/keys", {"envelopes": for_member}, format="json")
    assert answer.status_code == 201
    member = login(client, MEMBER)
    assert member.get(f"/v1/spaces/{S}/keys").json() == {"envelopes": for_member}
    mine = admin.get(f"/v1/spaces/{S}/keys").json()["envelopes"]
    assert [e["device"] for e in mine] == [b64(ADMIN.id)]


def test_keys_refuse_a_bad_or_unsigned_envelope(client: APIClient) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    env = envelope(SPACE, 1, ADMIN, ADMIN)
    tampered = {**env, "epoch": 2}
    assert (
        admin.post(f"/v1/spaces/{S}/keys", {"envelopes": [tampered]}, format="json").status_code
        == 403
    )
    assert admin.post(f"/v1/spaces/{S}/keys", {"envelopes": "x"}, format="json").status_code == 400
    many = {"envelopes": [env] * 65}
    assert admin.post(f"/v1/spaces/{S}/keys", many, format="json").status_code == 400
    assert not Envelope.objects.exists()


def test_only_an_admin_deletes_the_space_and_everything_goes(client: APIClient) -> None:
    create_space(client, [envelope(SPACE, 1, ADMIN, ADMIN)])
    admin = login(client, ADMIN)
    admin.post(f"/v1/spaces/{S}/log", LOG[1], format="json")
    member = login(client, MEMBER)
    assert member.delete(f"/v1/spaces/{S}").status_code == 403
    assert admin.delete(f"/v1/spaces/{S}").status_code == 204
    for model in (Space, Record, Envelope, Token, Challenge):
        assert not model.objects.exists(), model
    assert admin.get(f"/v1/spaces/{S}/head").status_code == 401


def test_recovery_finds_the_space_of_the_current_recovery_key(client: APIClient) -> None:
    create_space(client)
    recovery = b64(bytes.fromhex(VECTORS["record"]["recovery"]["id"]))
    answer = client.get(f"/v1/recovery/{recovery}")
    assert answer.status_code == 200
    assert answer.json() == {"space": S}
    assert client.get(f"/v1/recovery/{b64(ADMIN.id)}").status_code == 404
    assert client.get("/v1/recovery/nope").status_code == 404
