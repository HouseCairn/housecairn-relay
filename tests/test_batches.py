# SPDX-License-Identifier: AGPL-3.0-only
"""Batches (sections 2.3 and 3.3): the checks of the relay, idempotence by ``(device, seq)``,
positions that grow by one without a gap, even under two requests at once, and the pull."""

from __future__ import annotations

import threading
from typing import Any

import pytest
from django.db import connection, connections
from rest_framework.test import APIClient

from conftest import (
    ADMIN,
    DATA_VECTORS,
    LOG,
    MEMBER,
    OTHER_SPACE,
    SPACE,
    Phone,
    b64,
    create_space,
    login,
    make_batch,
    record,
    with_member,
)
from housecairn_relay.models import Batch, Space

pytestmark = pytest.mark.django_db
S = b64(SPACE)
URL = f"/v1/spaces/{S}/batches"
OCTETS = "application/octet-stream"


def post(client: APIClient, data: bytes) -> Any:
    return client.post(URL, data, content_type=OCTETS)


def test_the_batch_vector_is_stored_as_it_came(client: APIClient) -> None:
    member = with_member(client)
    vector = bytes.fromhex(DATA_VECTORS["batch"]["valid"][0]["bytes"])
    answer = post(member, vector)
    assert answer.status_code == 201, answer.content
    assert answer.json() == {"pos": 1}
    assert bytes(Batch.objects.get().data) == vector
    pulled = member.get(URL).json()
    assert pulled == {"batches": [{"pos": 1, "data": b64(vector)}], "more": False}


@pytest.mark.parametrize(
    "case", DATA_VECTORS["batch"]["reject"], ids=lambda c: c["why"].replace(" ", "-")
)
def test_altered_batch_vectors_are_refused(client: APIClient, case: dict[str, Any]) -> None:
    """A changed magic, header or signature is refused. A changed nonce or ciphertext byte is
    caught by the signature too: the relay never decrypts, it verifies."""
    member = with_member(client)
    data = bytearray.fromhex(DATA_VECTORS["batch"]["valid"][0]["bytes"])
    if "flip" in case:
        data[case["flip"]] ^= 1
    else:
        data = data[: case["cut"]]
    answer = post(member, bytes(data))
    assert answer.status_code in (400, 403), answer.content
    assert not Batch.objects.exists()


def test_a_batch_signed_by_another_device_is_forbidden(client: APIClient) -> None:
    """The ``reject_context`` vector ``signed by another device``: the header names the
    member, the admin's token posts it."""
    with_member(client)
    admin = login(client, ADMIN)
    vector = bytes.fromhex(DATA_VECTORS["batch"]["valid"][0]["bytes"])
    assert post(admin, vector).status_code == 403
    assert post(admin, make_batch(1, by=MEMBER)).status_code == 403
    assert not Batch.objects.exists()


def test_positions_grow_by_one_and_a_repeat_gives_the_same(client: APIClient) -> None:
    member = with_member(client)
    first, second = make_batch(1), make_batch(2)
    assert post(member, first).json() == {"pos": 1}
    assert post(member, second).json() == {"pos": 2}
    again = post(member, first)
    assert again.status_code == 200
    assert again.json() == {"pos": 1}
    other = post(member, make_batch(1))
    assert other.status_code == 409
    assert other.json()["error"] == "conflict"
    assert list(Batch.objects.values_list("pos", flat=True)) == [1, 2]
    assert Space.objects.get().pos == 2


def test_the_pull_is_paged_after_a_position(client: APIClient) -> None:
    member = with_member(client)
    for seq in range(1, 6):
        assert post(member, make_batch(seq)).status_code == 201
    page = member.get(URL, {"after": 1, "limit": 2}).json()
    assert [b["pos"] for b in page["batches"]] == [2, 3]
    assert page["more"] is True
    rest = member.get(URL, {"after": 3, "limit": 1000000}).json()
    assert [b["pos"] for b in rest["batches"]] == [4, 5]
    assert rest["more"] is False
    assert member.get(URL, {"after": 99}).json() == {"batches": [], "more": False}


def test_a_pull_from_before_the_oldest_position_is_gone(client: APIClient) -> None:
    member = with_member(client)
    Space.objects.filter(id=S).update(oldest_pos=3)
    answer = member.get(URL, {"after": 2})
    assert answer.status_code == 410
    assert answer.json() == {
        "error": "gone",
        "detail": "Batches up to this position are gone: load the snapshot.",
    }
    assert member.get(URL, {"after": 3}).status_code == 200


@pytest.mark.parametrize(
    ("name", "change"),
    [
        ("space of another route", {"space": b64(OTHER_SPACE)}),
        ("version", {"v": 2}),
        ("version as a float", {"v": 1.0}),
        ("seq zero", {"seq": 0}),
        ("seq negative", {"seq": -1}),
        ("seq too large", {"seq": 2**63}),
        ("seq huge", {"seq": 10**400}),
        ("seq text", {"seq": "1"}),
        ("epoch text", {"epoch": "1"}),
        ("epoch zero", {"epoch": 0}),
        ("sv negative", {"sv": -1}),
    ],
)
def test_a_bad_header_is_a_bad_request(
    client: APIClient, name: str, change: dict[str, Any]
) -> None:
    member = with_member(client)
    data = make_batch(1, header=change)
    answer = post(member, data)
    assert answer.status_code == 400, (name, answer.content)
    assert not Batch.objects.exists()


def test_an_epoch_other_than_the_current_or_the_previous_is_forbidden(
    client: APIClient,
) -> None:
    member = with_member(client)
    assert post(member, make_batch(1, epoch=2)).status_code == 403
    Space.objects.filter(id=S).update(epoch=3)
    assert post(member, make_batch(1, epoch=1)).status_code == 403
    assert post(member, make_batch(1, epoch=2)).status_code == 201
    assert post(member, make_batch(2, epoch=3)).status_code == 201


def test_a_removed_device_posts_nothing(client: APIClient) -> None:
    member = with_member(client)
    admin = login(client, ADMIN)
    removal = record(SPACE, 2, LOG[1], ADMIN, "remove", device=b64(MEMBER.id), last_seq=0)
    assert admin.post(f"/v1/spaces/{S}/log", removal, format="json").status_code == 201
    # Its token went with the remove record.
    assert post(member, make_batch(1)).status_code == 401
    assert not Batch.objects.exists()


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("empty", b""),
        ("magic only", b"HCB1"),
        ("wrong magic", b"HCX1" + make_batch(1)[4:]),
        ("header length zero", b"HCB1\x00\x00" + b"x" * 2000),
        ("header length past the end", b"HCB1\xff\xff" + b"x" * 100),
        ("header not json", b"HCB1\x00\x02{[" + b"x" * 2000),
        ("header not utf-8", b"HCB1\x00\x02\xff\xfe" + b"x" * 2000),
        ("header a list", b"HCB1\x00\x02[]" + b"x" * 2000),
        ("truncated", make_batch(1)[:-1]),
        ("one byte more", make_batch(1) + b"x"),
    ],
)
def test_a_body_that_is_not_a_batch_is_a_bad_request(
    client: APIClient, name: str, data: bytes
) -> None:
    member = with_member(client)
    answer = post(member, data)
    assert answer.status_code in (400, 403), (name, answer.content)
    assert answer.json()["error"] in ("bad_request", "forbidden")
    assert not Batch.objects.exists()


def test_padding_that_is_not_whole_kibibytes_is_a_bad_request(client: APIClient) -> None:
    member = with_member(client)
    assert post(member, make_batch(1, padded=1000)).status_code == 400
    assert post(member, make_batch(1, padded=0)).status_code == 400


def test_a_batch_over_the_limit_is_too_large(client: APIClient, settings: Any) -> None:
    settings.RELAY_BATCH_BYTES = 4096
    member = with_member(client)
    answer = post(member, make_batch(1, padded=5120))
    assert answer.status_code == 413
    assert answer.json()["limit"] == 4096
    assert post(member, make_batch(1, padded=4096)).status_code == 201


def test_a_body_far_over_the_limit_is_refused_from_its_length(client: APIClient) -> None:
    member = with_member(client)
    answer = post(member, b"HCB1" + b"x" * (400 * 1024))
    assert answer.status_code == 413
    assert answer.json()["error"] == "too_large"


@pytest.mark.parametrize(
    ("after", "limit"),
    [("-1", "1"), ("1.5", "1"), ("x", "1"), ("²", "1"), ("1" * 19, "1"), ("0", "0"), ("0", "-2")],
)
def test_a_bad_cursor_is_a_bad_request(client: APIClient, after: str, limit: str) -> None:
    member = with_member(client)
    answer = member.get(URL, {"after": after, "limit": limit})
    assert answer.status_code == 400
    assert answer.json()["error"] == "bad_request"


def test_another_space_is_forbidden(client: APIClient) -> None:
    member = with_member(client)
    other = f"/v1/spaces/{b64(OTHER_SPACE)}/batches"
    assert member.post(other, make_batch(1), content_type=OCTETS).status_code == 403
    assert member.get(other).status_code == 403


@pytest.mark.django_db(transaction=True)
def test_two_batches_at_once_get_two_positions() -> None:
    """Two devices post at the same time, on PostgreSQL (SQLite takes its write lock at the
    start of the transaction): positions 1 to 2n, none twice, none missing."""
    if connection.vendor != "postgresql":
        pytest.skip("concurrent writers need PostgreSQL")
    client = APIClient()
    assert create_space(client).status_code == 201
    other = Phone()
    admin = login(client, ADMIN)
    assert admin.post(f"/v1/spaces/{S}/log", LOG[1], format="json").status_code == 201
    add = record(SPACE, 2, LOG[1], ADMIN, "add", device=other.json(), member="m")
    assert admin.post(f"/v1/spaces/{S}/log", add, format="json").status_code == 201
    phones = [(login(client, MEMBER), MEMBER), (login(client, other), other)]
    codes: list[int] = []
    rounds = 15
    for seq in range(1, rounds + 1):
        barrier = threading.Barrier(2)

        def send(
            phone: tuple[APIClient, Phone],
            seq: int = seq,
            barrier: threading.Barrier = barrier,
        ) -> None:
            try:
                barrier.wait(timeout=10)
                codes.append(post(phone[0], make_batch(seq, by=phone[1])).status_code)
            finally:
                connections.close_all()

        threads = [threading.Thread(target=send, args=(p,)) for p in phones]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
    assert codes == [201] * (2 * rounds)
    positions = sorted(Batch.objects.values_list("pos", flat=True))
    assert positions == list(range(1, 2 * rounds + 1))
    assert Space.objects.get().pos == 2 * rounds
