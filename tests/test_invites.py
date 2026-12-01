# SPDX-License-Identifier: AGPL-3.0-only
"""Invitations (protocol sections 2.7 and 3.4): the proof the inviter registers, the one claim
of the joiner, the claim read back by the inviter only, the daily quota of a space."""

from __future__ import annotations

import hashlib
import secrets
import threading
from datetime import timedelta
from io import StringIO
from typing import Any

import pytest
from django.core.management import call_command
from django.db import connection, connections
from django.utils import timezone
from rest_framework.test import APIClient

from conftest import ADMIN, LOG, MEMBER, SPACE, b64, create_space, login, record
from housecairn_relay.models import Hits, Invite
from housecairn_relay.retention import prune

pytestmark = pytest.mark.django_db
S = b64(SPACE)


def proof_of(secret: bytes, invite: bytes) -> bytes:
    """``hash(32, key = secret, "hcclaim" || invite_id)`` of section 2.7 (BLAKE2b)."""
    return hashlib.blake2b(b"hcclaim" + invite, digest_size=32, key=secret).digest()


class Invitation:
    def __init__(self) -> None:
        self.id = secrets.token_bytes(16)
        self.secret = secrets.token_bytes(32)
        self.proof = proof_of(self.secret, self.id)

    def body(self, **extra: Any) -> dict[str, Any]:
        return {"invite": b64(self.id), "proof": b64(self.proof), **extra}

    def claim(self, **extra: Any) -> dict[str, Any]:
        return {
            "proof": b64(self.proof),
            "nonce": b64(secrets.token_bytes(24)),
            "box": b64(secrets.token_bytes(200)),
            **extra,
        }


@pytest.fixture
def admin(client: APIClient) -> APIClient:
    assert create_space(client).status_code == 201
    return login(client, ADMIN)


def _post(client: APIClient, path: str, body: Any) -> Any:
    return client.post(path, body, format="json")


def test_the_whole_exchange(client: APIClient, admin: APIClient) -> None:
    inv = Invitation()
    assert _post(admin, "/v1/invites", inv.body()).status_code == 201
    assert admin.get(f"/v1/invites/{b64(inv.id)}").json() == {"state": "waiting"}
    claim = inv.claim()
    answer = _post(client, f"/v1/invites/{b64(inv.id)}/claim", claim)
    assert answer.status_code == 202, answer.content
    got = admin.get(f"/v1/invites/{b64(inv.id)}").json()
    assert got == {"state": "claimed", "nonce": claim["nonce"], "box": claim["box"]}
    assert admin.delete(f"/v1/invites/{b64(inv.id)}").status_code == 204
    assert admin.get(f"/v1/invites/{b64(inv.id)}").status_code == 404
    assert not Invite.objects.exists()


def test_the_phone_of_lot_5b_sends_no_expires(admin: APIClient) -> None:
    inv = Invitation()
    before = timezone.now()
    assert _post(admin, "/v1/invites", inv.body()).status_code == 201
    expires = Invite.objects.get().expires
    assert before + timedelta(minutes=14) < expires <= timezone.now() + timedelta(minutes=15)


@pytest.mark.parametrize(
    "expires",
    ["soon", True, 1.5, -1, 0, "SHIFT+16min", "SHIFT-1"],
)
def test_expires_is_at_most_15_minutes_ahead(admin: APIClient, expires: Any) -> None:
    now = int(timezone.now().timestamp())
    if expires == "SHIFT+16min":
        expires = now + 16 * 60
    elif expires == "SHIFT-1":
        expires = now - 1
    answer = _post(admin, "/v1/invites", Invitation().body(expires=expires))
    assert answer.status_code == 400
    assert answer.json()["error"] == "bad_request"


def test_expires_within_15_minutes_is_kept(admin: APIClient) -> None:
    at = int(timezone.now().timestamp()) + 300
    assert _post(admin, "/v1/invites", Invitation().body(expires=at)).status_code == 201
    assert int(Invite.objects.get().expires.timestamp()) == at


@pytest.mark.parametrize(
    "body",
    [
        {"invite": "short", "proof": b64(b"p" * 32)},
        {"invite": b64(b"i" * 16), "proof": b64(b"p" * 31)},
        {"invite": b64(b"i" * 16)},
        [],
        "text",
    ],
)
def test_a_bad_invitation_is_400(admin: APIClient, body: Any) -> None:
    assert _post(admin, "/v1/invites", body).status_code == 400


def test_the_same_id_twice_is_409(admin: APIClient) -> None:
    inv = Invitation()
    assert _post(admin, "/v1/invites", inv.body()).status_code == 201
    assert _post(admin, "/v1/invites", inv.body()).status_code == 409


def test_only_an_admin_invites(client: APIClient, admin: APIClient) -> None:
    assert _post(admin, f"/v1/spaces/{S}/log", LOG[1]).status_code == 201
    member = login(client, MEMBER)
    answer = _post(member, "/v1/invites", Invitation().body())
    assert answer.status_code == 403
    assert _post(client, "/v1/invites", Invitation().body()).status_code == 401


def test_ten_invitations_a_day_per_space(admin: APIClient, settings: Any) -> None:
    for _ in range(10):
        assert _post(admin, "/v1/invites", Invitation().body()).status_code == 201
    answer = _post(admin, "/v1/invites", Invitation().body())
    assert answer.status_code == 429
    body = answer.json()
    assert body["error"] == "rate_limited"
    assert body["limit"] == 10
    assert 0 < body["retry_after"] <= 86400
    # The count of the day survives the hourly pruning of the rate limits.
    prune(timezone.now() + timedelta(minutes=1))
    assert _post(admin, "/v1/invites", Invitation().body()).status_code == 429
    settings.RELAY_INVITES_PER_DAY = 20
    assert _post(admin, "/v1/invites", Invitation().body()).status_code == 201


def test_the_day_count_goes_the_next_day() -> None:
    old = timezone.now() - timedelta(days=1, hours=1)
    Hits.objects.create(key="day:inv:x", window=old.replace(hour=0), count=10)
    Hits.objects.create(key="day:inv:y", window=timezone.now().replace(hour=0), count=3)
    prune()
    assert list(Hits.objects.values_list("key", flat=True)) == ["day:inv:y"]


def test_one_claim_only(client: APIClient, admin: APIClient) -> None:
    inv = Invitation()
    assert _post(admin, "/v1/invites", inv.body()).status_code == 201
    first = inv.claim()
    assert _post(client, f"/v1/invites/{b64(inv.id)}/claim", first).status_code == 202
    second = _post(client, f"/v1/invites/{b64(inv.id)}/claim", inv.claim())
    assert second.status_code == 404
    assert admin.get(f"/v1/invites/{b64(inv.id)}").json()["box"] == first["box"]


def _unknown(answer: Any) -> None:
    assert answer.status_code == 404
    assert answer.json() == {"error": "not_found", "detail": "Unknown, used or expired invitation."}


def test_a_wrong_proof_unknown_or_expired_answer_the_same(
    client: APIClient, admin: APIClient
) -> None:
    inv = Invitation()
    assert _post(admin, "/v1/invites", inv.body()).status_code == 201
    wrong = inv.claim(proof=b64(proof_of(secrets.token_bytes(32), inv.id)))
    _unknown(_post(client, f"/v1/invites/{b64(inv.id)}/claim", wrong))
    _unknown(_post(client, f"/v1/invites/{b64(secrets.token_bytes(16))}/claim", inv.claim()))
    Invite.objects.update(expires=timezone.now() - timedelta(seconds=1))
    _unknown(_post(client, f"/v1/invites/{b64(inv.id)}/claim", inv.claim()))
    _unknown(admin.get(f"/v1/invites/{b64(inv.id)}"))


@pytest.mark.parametrize(
    "invite_id",
    ["x" * 2000, "..%2F..", "AAAAAAAAAAAAAAAAAAAAAA==", "AAAAAAAAAAAAAAAAAAAAAB", "é" * 22, "%00"],
)
def test_a_hostile_invitation_id_is_404(
    client: APIClient, admin: APIClient, invite_id: str
) -> None:
    # 404 from the view, or from the router for an id that is no path segment.
    for answer in (
        _post(client, f"/v1/invites/{invite_id}/claim", Invitation().claim()),
        admin.get(f"/v1/invites/{invite_id}"),
        admin.delete(f"/v1/invites/{invite_id}"),
    ):
        assert answer.status_code == 404
        assert answer.json()["error"] == "not_found"


def test_a_box_over_the_limit_is_413(client: APIClient, admin: APIClient) -> None:
    inv = Invitation()
    assert _post(admin, "/v1/invites", inv.body()).status_code == 201
    answer = _post(client, f"/v1/invites/{b64(inv.id)}/claim", inv.claim(box=b64(b"b" * 4097)))
    assert answer.status_code == 413
    assert answer.json()["limit"] == 4096
    # Over the body limit of the relay: refused before it is parsed.
    huge = _post(
        client, f"/v1/invites/{b64(inv.id)}/claim", inv.claim(box=b64(b"b" * 10 * 1024**2))
    )
    assert huge.status_code == 413
    ok = _post(client, f"/v1/invites/{b64(inv.id)}/claim", inv.claim(box=b64(b"b" * 4096)))
    assert ok.status_code == 202


@pytest.mark.parametrize(
    "change",
    [
        {"nonce": b64(b"n" * 23)},
        {"box": b64(b"b" * 16)},
        {"box": ""},
        {"box": 12},
        {"proof": None},
        {"box": "a+b/"},
    ],
)
def test_a_bad_claim_is_400(client: APIClient, admin: APIClient, change: dict[str, Any]) -> None:
    inv = Invitation()
    assert _post(admin, "/v1/invites", inv.body()).status_code == 201
    answer = _post(client, f"/v1/invites/{b64(inv.id)}/claim", inv.claim(**change))
    assert answer.status_code == 400
    assert Invite.objects.get().claimed_at is None


def test_only_the_inviter_reads_or_deletes(client: APIClient, admin: APIClient) -> None:
    inv = Invitation()
    assert _post(admin, "/v1/invites", inv.body()).status_code == 201
    assert _post(admin, f"/v1/spaces/{S}/log", LOG[1]).status_code == 201
    member = login(client, MEMBER)
    _unknown(member.get(f"/v1/invites/{b64(inv.id)}"))
    _unknown(member.delete(f"/v1/invites/{b64(inv.id)}"))
    assert client.get(f"/v1/invites/{b64(inv.id)}").status_code == 401
    assert Invite.objects.count() == 1


def test_a_claimed_invitation_stays_readable_15_minutes(
    client: APIClient, admin: APIClient
) -> None:
    inv = Invitation()
    assert _post(admin, "/v1/invites", inv.body()).status_code == 201
    Invite.objects.update(expires=timezone.now() + timedelta(seconds=5))
    assert _post(client, f"/v1/invites/{b64(inv.id)}/claim", inv.claim()).status_code == 202
    assert Invite.objects.get().expires > timezone.now() + timedelta(minutes=14)


def test_the_command_drops_expired_invitations(admin: APIClient) -> None:
    for _ in range(3):
        assert _post(admin, "/v1/invites", Invitation().body()).status_code == 201
    Invite.objects.filter(id__in=list(Invite.objects.values_list("id", flat=True)[:2])).update(
        expires=timezone.now() - timedelta(seconds=1)
    )
    out = StringIO()
    call_command("prune_relay", stdout=out)
    assert "2 expired invitations" in out.getvalue()
    assert Invite.objects.count() == 1


def test_a_removed_inviter_keeps_no_invitation(client: APIClient, admin: APIClient) -> None:
    assert _post(admin, f"/v1/spaces/{S}/log", LOG[1]).status_code == 201
    mine = Invitation()
    assert _post(admin, "/v1/invites", mine.body()).status_code == 201
    # An invitation of the member, as if it had been an admin when it registered it.
    Invite.objects.create(
        id=b64(secrets.token_bytes(16)),
        space_id=S,
        inviter=b64(MEMBER.id),
        proof=b"p" * 32,
        expires=timezone.now() + timedelta(minutes=10),
    )
    removal = record(SPACE, 2, LOG[1], ADMIN, "remove", device=b64(MEMBER.id), last_seq=0)
    assert _post(admin, f"/v1/spaces/{S}/log", removal).status_code == 201
    assert list(Invite.objects.values_list("id", flat=True)) == [b64(mine.id)]


def test_deleting_the_space_deletes_its_invitations(admin: APIClient) -> None:
    assert _post(admin, "/v1/invites", Invitation().body()).status_code == 201
    assert admin.delete(f"/v1/spaces/{S}").status_code == 204
    assert not Invite.objects.exists()


@pytest.mark.django_db(transaction=True)
def test_two_claims_at_the_same_time_one_wins(settings: Any) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("concurrent writers need PostgreSQL")
    settings.RELAY_INVITES_PER_DAY = 100
    client = APIClient()
    assert create_space(client).status_code == 201
    admin = login(client, ADMIN)
    for _ in range(15):
        inv = Invitation()
        assert _post(admin, "/v1/invites", inv.body()).status_code == 201
        barrier = threading.Barrier(2)
        codes: list[int] = []
        boxes = [inv.claim(), inv.claim()]

        def claim(
            body: dict[str, Any],
            barrier: threading.Barrier = barrier,
            inv: Invitation = inv,
            codes: list[int] = codes,
        ) -> None:
            try:
                barrier.wait(timeout=10)
                answer = APIClient().post(f"/v1/invites/{b64(inv.id)}/claim", body, format="json")
                codes.append(answer.status_code)
            finally:
                connections.close_all()

        threads = [threading.Thread(target=claim, args=(b,)) for b in boxes]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sorted(codes) == [202, 404]
        got = admin.get(f"/v1/invites/{b64(inv.id)}").json()["box"]
        assert got in (boxes[0]["box"], boxes[1]["box"])
