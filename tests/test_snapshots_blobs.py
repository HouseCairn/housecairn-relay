# SPDX-License-Identifier: AGPL-3.0-only
"""Snapshots (sections 2.4 and 3.3) and blobs (section 2.9): stored as files named by the
relay, written whole or not at all; the relay checks the header and the signature of a
snapshot, the magic and the size of a blob, never their content."""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

import pytest
from django.db import connection, connections
from rest_framework.test import APIClient

from conftest import (
    ADMIN,
    DATA_VECTORS,
    MEMBER,
    OTHER_SPACE,
    SPACE,
    b64,
    login,
    make_batch,
    make_blob,
    make_snapshot,
    with_member,
)
from housecairn_relay.models import Batch, Blob, Snapshot

pytestmark = pytest.mark.django_db
S = b64(SPACE)
OCTETS = "application/octet-stream"
SNAP = f"/v1/spaces/{S}/snapshot"
BLOBS = f"/v1/spaces/{S}/blobs"


def _batches(member: APIClient, count: int) -> None:
    for seq in range(1, count + 1):
        answer = member.post(f"/v1/spaces/{S}/batches", make_batch(seq), content_type=OCTETS)
        assert answer.status_code == 201


def _files(folder: Path) -> list[str]:
    return sorted(os.listdir(folder)) if folder.exists() else []


def _body(answer: Any) -> bytes:
    return b"".join(answer.streaming_content)


@pytest.mark.parametrize(
    "case", DATA_VECTORS["snapshot"]["valid"], ids=lambda c: c["name"].replace(" ", "-")
)
def test_the_snapshot_vectors_are_stored_and_given_back(
    client: APIClient, case: dict[str, Any], files_dir: Path
) -> None:
    member = with_member(client)
    _batches(member, 42)  # the vectors cover position 42
    vector = bytes.fromhex(case["bytes"])
    answer = member.put(SNAP, vector, content_type=OCTETS)
    assert answer.status_code == 201, answer.content
    stored = Snapshot.objects.get()
    assert stored.covers == 42
    assert _files(files_dir) == [stored.file]
    back = member.get(SNAP)
    assert back.status_code == 200
    assert back["Content-Type"] == OCTETS
    assert _body(back) == vector
    head = member.get(f"/v1/spaces/{S}/head").json()
    assert head["snapshot_covers"] == 42
    batches = sum(len(bytes(data)) for data in Batch.objects.values_list("data", flat=True))
    assert head["usage"]["bytes"] == batches + len(vector)


@pytest.mark.parametrize(
    "case", DATA_VECTORS["snapshot"]["reject"], ids=lambda c: c["why"].replace(" ", "-")
)
def test_altered_snapshot_vectors_are_refused_or_kept_as_bytes(
    client: APIClient, case: dict[str, Any], files_dir: Path
) -> None:
    """A changed header or signature byte is refused. A changed stream byte, or a cut stream
    signed again, is the phone's to find: the relay stores bytes it does not open."""
    member = with_member(client)
    _batches(member, 42)
    data = bytearray.fromhex(DATA_VECTORS["snapshot"]["valid"][case["case"]]["bytes"])
    if "flip" in case:
        data[case["flip"]] ^= 1
    else:
        # The bytes kept, then a signature of them by the member (``resign``).
        data = data[: case["cut"]]
        data += MEMBER.sign.sign(bytes(data)).signature
    answer = member.put(SNAP, bytes(data), content_type=OCTETS)
    if case["why"] in ("header byte", "stream header byte", "ciphertext byte", "signature byte"):
        assert answer.status_code in (400, 403), answer.content
        assert not Snapshot.objects.exists()
        assert _files(files_dir) == []
    else:  # cut and signed again by the member: a valid signature over other bytes
        assert answer.status_code == 201


def test_the_latest_snapshot_is_given(client: APIClient) -> None:
    member = with_member(client)
    assert member.get(SNAP).status_code == 404
    _batches(member, 3)
    first, second = make_snapshot(1), make_snapshot(3)
    assert member.put(SNAP, first, content_type=OCTETS).status_code == 201
    assert member.put(SNAP, second, content_type=OCTETS).status_code == 201
    assert _body(member.get(SNAP)) == second
    assert member.get(f"/v1/spaces/{S}/head").json()["snapshot_covers"] == 3


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("empty", b""),
        ("wrong magic", b"HCB1" + make_snapshot(0)[4:]),
        ("magic only", b"HCS1"),
        ("cut", make_snapshot(0)[:60]),
        ("covers past the last position", make_snapshot(5)),
        ("other device", make_snapshot(0, by=ADMIN)),
    ],
)
def test_a_body_that_is_not_a_snapshot_is_refused(
    client: APIClient, name: str, data: bytes, files_dir: Path
) -> None:
    member = with_member(client)
    answer = member.put(SNAP, data, content_type=OCTETS)
    assert answer.status_code in (400, 403), (name, answer.content)
    assert not Snapshot.objects.exists()
    assert _files(files_dir) == []


def test_a_snapshot_over_its_limit_is_too_large(
    client: APIClient, settings: Any, files_dir: Path
) -> None:
    settings.RELAY_SNAPSHOT_BYTES = 1000
    member = with_member(client)
    answer = member.put(SNAP, make_snapshot(0, size=2000), content_type=OCTETS)
    assert answer.status_code == 413
    assert answer.json()["limit"] == 1000
    assert _files(files_dir) == []


@pytest.mark.parametrize(
    "case", DATA_VECTORS["blob"]["valid"], ids=lambda c: c["name"].replace(" ", "-")
)
def test_the_blob_vectors_are_stored_once(
    client: APIClient,
    case: dict[str, Any],
    files_dir: Path,
    django_capture_on_commit_callbacks: Any,
) -> None:
    member = with_member(client)
    blob_id = b64(bytes.fromhex(case["id"]))
    vector = bytes.fromhex(case["bytes"])
    url = f"{BLOBS}/{blob_id}"
    assert member.put(url, vector, content_type=OCTETS).status_code == 201
    assert member.put(url, vector, content_type=OCTETS).status_code == 200
    other = make_blob(len(vector) // 65553)
    assert len(other) == len(vector)
    conflict = member.put(url, other, content_type=OCTETS)
    assert conflict.status_code == 409
    assert _body(member.get(url)) == vector
    assert len(_files(files_dir)) == 1
    listed = member.get(BLOBS).json()
    assert listed["more"] is False
    assert [(b["id"], b["size"]) for b in listed["blobs"]] == [(blob_id, len(vector))]
    with django_capture_on_commit_callbacks(execute=True):
        assert member.delete(url).status_code == 204
    assert member.delete(url).status_code == 404
    assert member.get(url).status_code == 404
    assert _files(files_dir) == []


@pytest.mark.parametrize(
    "case", DATA_VECTORS["blob"]["reject"], ids=lambda c: c["why"].replace(" ", "-")
)
def test_altered_blob_vectors(client: APIClient, case: dict[str, Any], files_dir: Path) -> None:
    """The relay checks the magic and the size: a changed magic, or a blob cut inside a
    chunk, is refused. A changed stream byte, or a blob cut at a chunk boundary, has the
    size of a blob: the phone refuses it, the relay cannot tell."""
    member = with_member(client)
    source = DATA_VECTORS["blob"]["valid"][case["case"]]
    data = bytearray.fromhex(source["bytes"])
    if "flip" in case:
        data[case["flip"]] ^= 1
    else:
        data = data[: case["cut"]]
    url = f"{BLOBS}/{b64(bytes.fromhex(source['id']))}"
    answer = member.put(url, bytes(data), content_type=OCTETS)
    if case["why"] in ("magic", "last chunk cut"):
        assert answer.status_code == 400, answer.content
        assert _files(files_dir) == []
    else:
        assert answer.status_code == 201


def test_the_list_is_in_the_order_of_the_ids_and_paged(client: APIClient) -> None:
    member = with_member(client)
    ids = [bytes([n]) * 16 for n in (0xFF, 0x00, 0x80, 0x3E, 0xF8)]
    for raw in ids:
        put = member.put(f"{BLOBS}/{b64(raw)}", make_blob(), content_type=OCTETS)
        assert put.status_code == 201
    expected = [b64(raw) for raw in sorted(ids)]
    first = member.get(BLOBS, {"limit": "2"}).json()
    assert [b["id"] for b in first["blobs"]] == expected[:2]
    assert first["more"] is True
    rest = member.get(BLOBS, {"after": expected[1], "limit": "10"}).json()
    assert [b["id"] for b in rest["blobs"]] == expected[2:]
    assert rest["more"] is False


@pytest.mark.parametrize(
    "bad",
    ["..", "%2e%2e", "a%00b", "AAAAAAAAAAAAAAAAAAAAAA%00", "A" * 23, "A" * 300, "é", "A=="],
)
def test_a_bad_blob_id_is_refused_and_writes_nothing(
    client: APIClient, bad: str, files_dir: Path, tmp_path: Path
) -> None:
    member = with_member(client)
    for answer in (
        member.put(f"{BLOBS}/{bad}", make_blob(), content_type=OCTETS),
        member.get(f"{BLOBS}/{bad}"),
        member.delete(f"{BLOBS}/{bad}"),
    ):
        assert answer.status_code in (400, 404), (bad, answer.status_code)
    assert not Blob.objects.exists()
    assert _files(files_dir) == []
    assert sorted(p.name for p in tmp_path.iterdir()) == ["files"] or not files_dir.exists()


def test_a_blob_id_with_a_slash_never_reaches_a_file(client: APIClient, files_dir: Path) -> None:
    member = with_member(client)
    answer = member.put(f"{BLOBS}/../../x", make_blob(), content_type=OCTETS)
    assert answer.status_code == 404
    assert _files(files_dir) == []
    assert member.get(BLOBS, {"after": "../x"}).status_code == 400


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("empty", b""),
        ("magic only", b"HCF1"),
        ("wrong magic", b"HCX1" + make_blob()[4:]),
        ("one byte short", make_blob()[:-1]),
        ("one byte more", make_blob() + b"x"),
        ("header without chunk", b"HCF1" + b"x" * 24),
    ],
)
def test_a_body_that_is_not_a_blob_is_a_bad_request(
    client: APIClient, name: str, data: bytes, files_dir: Path
) -> None:
    member = with_member(client)
    answer = member.put(f"{BLOBS}/{b64(b'b' * 16)}", data, content_type=OCTETS)
    assert answer.status_code == 400, (name, answer.content)
    assert _files(files_dir) == []


def test_a_blob_over_the_file_limit_is_too_large(
    client: APIClient, settings: Any, files_dir: Path
) -> None:
    settings.RELAY_FILE_BYTES = 65536  # two chunks at most once padded
    member = with_member(client)
    url = f"{BLOBS}/{b64(b'b' * 16)}"
    answer = member.put(url, make_blob(3), content_type=OCTETS)
    assert answer.status_code == 413
    assert answer.json()["limit"] == 4 + 24 + 2 * 65553
    assert member.put(url, make_blob(2), content_type=OCTETS).status_code == 201


def test_a_bad_list_cursor_is_a_bad_request(client: APIClient) -> None:
    member = with_member(client)
    for params in ({"limit": "0"}, {"limit": "x"}, {"after": "x"}, {"after": "A" * 40}):
        assert member.get(BLOBS, params).status_code == 400


def test_blobs_of_another_space_are_forbidden(client: APIClient) -> None:
    member = with_member(client)
    other = f"/v1/spaces/{b64(OTHER_SPACE)}/blobs/{b64(b'b' * 16)}"
    assert member.put(other, make_blob(), content_type=OCTETS).status_code == 403
    assert member.get(other).status_code == 403
    assert member.delete(other).status_code == 403
    assert member.get(f"/v1/spaces/{b64(OTHER_SPACE)}/snapshot").status_code == 403


@pytest.mark.django_db(transaction=True)
def test_two_puts_of_one_blob_at_once_store_one_file(files_dir: Path) -> None:
    """Same id, other bytes, at the same time on PostgreSQL: one 201, one 409, one file."""
    if connection.vendor != "postgresql":
        pytest.skip("concurrent writers need PostgreSQL")
    member = with_member(APIClient())
    second = login(APIClient(), ADMIN)
    for n in range(10):
        url = f"{BLOBS}/{b64(bytes([n]) * 16)}"
        barrier = threading.Barrier(2)
        codes: list[int] = []

        def put(
            who: APIClient,
            url: str = url,
            barrier: threading.Barrier = barrier,
            codes: list[int] = codes,
        ) -> None:
            try:
                barrier.wait(timeout=10)
                codes.append(who.put(url, make_blob(), content_type=OCTETS).status_code)
            finally:
                connections.close_all()

        threads = [threading.Thread(target=put, args=(who,)) for who in (member, second)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert sorted(codes) == [201, 409]
    assert Blob.objects.count() == 10
    assert sorted(_files(files_dir)) == sorted(Blob.objects.values_list("file", flat=True))
