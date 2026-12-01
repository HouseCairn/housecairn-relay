# SPDX-License-Identifier: AGPL-3.0-only
"""Rules of the relay beyond the shape of a request: a recovery key belongs to one space,
an envelope is signed by an admin or the recovery key and stored once, and a replaced
recovery key keeps no token."""

from __future__ import annotations

import pytest
from django.db import IntegrityError, transaction
from rest_framework.test import APIClient

from conftest import (
    ADMIN,
    LOG,
    MEMBER,
    OTHER_SPACE,
    SPACE,
    VECTOR_RECOVERY,
    Phone,
    b64,
    create_space,
    envelope,
    genesis,
    login,
    record,
    token_for,
)
from housecairn_relay.models import Envelope, Record, Space, Token

pytestmark = pytest.mark.django_db
S = b64(SPACE)
OS = b64(OTHER_SPACE)
IN_USE = {"error": "conflict", "detail": "This recovery key is the one of another space."}


def _create(client: APIClient, space: bytes, first: dict[str, str]) -> int:
    answer = client.post("/v1/spaces", {"space": b64(space), "genesis": first}, format="json")
    return answer.status_code


def test_a_recovery_key_of_another_space_is_a_conflict_at_creation(client: APIClient) -> None:
    assert create_space(client).status_code == 201
    other = genesis(OTHER_SPACE, Phone(), VECTOR_RECOVERY)
    answer = client.post("/v1/spaces", {"space": OS, "genesis": other}, format="json")
    assert answer.status_code == 409
    assert answer.json() == IN_USE
    assert list(Space.objects.values_list("id", flat=True)) == [S]
    assert client.get(f"/v1/recovery/{VECTOR_RECOVERY['id']}").json() == {"space": S}


def test_a_recovery_record_naming_the_key_of_another_space_is_a_conflict(
    client: APIClient,
) -> None:
    assert create_space(client).status_code == 201
    admin = Phone()
    first = genesis(OTHER_SPACE, admin, Phone())
    assert _create(client, OTHER_SPACE, first) == 201
    taken = record(OTHER_SPACE, 1, first, admin, "recovery", recovery=VECTOR_RECOVERY)
    answer = login(client, admin, OTHER_SPACE).post(f"/v1/spaces/{OS}/log", taken, format="json")
    assert answer.status_code == 409
    assert answer.json() == IN_USE
    assert Record.objects.filter(space_id=OS).count() == 1
    assert client.get(f"/v1/recovery/{VECTOR_RECOVERY['id']}").json() == {"space": S}


def test_the_database_holds_one_space_per_recovery_key() -> None:
    Space.objects.create(id=S, recovery_id="r" * 22)
    with pytest.raises(IntegrityError), transaction.atomic():
        Space.objects.create(id=OS, recovery_id="r" * 22)


def test_the_same_envelope_is_stored_once(client: APIClient) -> None:
    env = envelope(SPACE, 1, ADMIN, ADMIN)
    assert create_space(client, [env, env]).status_code == 201
    assert Envelope.objects.count() == 1
    admin = login(client, ADMIN)
    again = admin.post(f"/v1/spaces/{S}/keys", {"envelopes": [env]}, format="json")
    assert again.status_code == 200
    assert Envelope.objects.count() == 1
    # Sealed again, the same key for the same device is other bytes: a new envelope.
    other = envelope(SPACE, 1, ADMIN, ADMIN)
    both = admin.post(f"/v1/spaces/{S}/keys", {"envelopes": [env, other]}, format="json")
    assert both.status_code == 201
    assert Envelope.objects.count() == 2
    assert admin.get(f"/v1/spaces/{S}/keys").json() == {"envelopes": [env, other]}


def test_an_envelope_signed_by_a_member_that_is_not_an_admin_is_forbidden(
    client: APIClient,
) -> None:
    create_space(client)
    admin = login(client, ADMIN)
    assert admin.post(f"/v1/spaces/{S}/log", LOG[1], format="json").status_code == 201  # add
    member = login(client, MEMBER)
    for poster in (member, admin):
        answer = poster.post(
            f"/v1/spaces/{S}/keys",
            {"envelopes": [envelope(SPACE, 1, MEMBER, MEMBER)]},
            format="json",
        )
        assert answer.status_code == 403
        assert answer.json() == {"error": "forbidden", "detail": "envelope signer is not an admin"}
    assert not Envelope.objects.exists()


def test_an_admin_made_by_a_record_and_the_recovery_key_sign_envelopes(
    client: APIClient,
) -> None:
    admin, member, recovery = Phone(), Phone(), Phone()
    first = genesis(SPACE, admin, recovery)
    assert _create(client, SPACE, first) == 201
    authed = login(client, admin)
    added = record(SPACE, 1, first, admin, "add", device=member.json())
    promoted = record(SPACE, 2, added, admin, "admin", device=b64(member.id), admin=True)
    for r in (added, promoted):
        assert authed.post(f"/v1/spaces/{S}/log", r, format="json").status_code == 201
    as_recovery = login(client, recovery)
    for by, poster in ((member, authed), (recovery, as_recovery)):
        env = envelope(SPACE, 1, admin, by)
        answer = poster.post(f"/v1/spaces/{S}/keys", {"envelopes": [env]}, format="json")
        assert answer.status_code == 201, answer.content


def test_a_replaced_recovery_key_loses_its_tokens_and_gets_no_other(
    client: APIClient,
) -> None:
    admin, old, new = Phone(), Phone(), Phone()
    first = genesis(SPACE, admin, old)
    assert _create(client, SPACE, first) == 201
    as_admin = login(client, admin)
    as_old = login(client, old)
    assert as_old.get(f"/v1/spaces/{S}/head").status_code == 200
    replaced = record(SPACE, 1, first, admin, "recovery", recovery=new.json())
    assert as_admin.post(f"/v1/spaces/{S}/log", replaced, format="json").status_code == 201
    assert as_old.get(f"/v1/spaces/{S}/head").status_code == 401
    assert not Token.objects.filter(device=b64(old.id)).exists()
    assert as_admin.get(f"/v1/spaces/{S}/head").status_code == 200
    assert token_for(client, old).status_code == 401
    assert login(client, new).get(f"/v1/spaces/{S}/head").status_code == 200
    assert client.get(f"/v1/recovery/{b64(new.id)}").json() == {"space": S}
    assert client.get(f"/v1/recovery/{b64(old.id)}").status_code == 404
