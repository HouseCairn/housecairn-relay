# SPDX-License-Identifier: AGPL-3.0-only
"""Quotas, the head of a space, deleting a space with its files, the retention of section
3.3 and the rate limits of section 3.6."""

from __future__ import annotations

import os
from datetime import timedelta
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from django.core.management import call_command
from django.utils import timezone
from rest_framework.test import APIClient

from conftest import (
    ADMIN,
    LOG,
    SPACE,
    Phone,
    b64,
    create_space,
    envelope,
    login,
    make_batch,
    make_blob,
    make_snapshot,
    record,
    with_member,
)
from housecairn_relay.models import Batch, Blob, Challenge, Hits, Snapshot, Space
from housecairn_relay.retention import prune

pytestmark = pytest.mark.django_db
S = b64(SPACE)
OCTETS = "application/octet-stream"
BATCHES = f"/v1/spaces/{S}/batches"
SNAP = f"/v1/spaces/{S}/snapshot"


def _files(folder: Path) -> list[str]:
    return sorted(os.listdir(folder)) if folder.exists() else []


def test_head_gives_positions_and_usage(client: APIClient) -> None:
    member = with_member(client)
    sizes = []
    for seq in (1, 2, 3):
        data = make_batch(seq)
        sizes.append(len(data))
        assert member.post(BATCHES, data, content_type=OCTETS).status_code == 201
    snap, blob = make_snapshot(2), make_blob()
    assert member.put(SNAP, snap, content_type=OCTETS).status_code == 201
    put = member.put(f"/v1/spaces/{S}/blobs/{b64(b'b' * 16)}", blob, content_type=OCTETS)
    assert put.status_code == 201
    head = member.get(f"/v1/spaces/{S}/head").json()
    assert head["pos"] == 3
    assert head["snapshot_covers"] == 2
    assert head["oldest_pos"] == 0
    assert head["usage"] == {"bytes": sum(sizes) + len(snap) + len(blob), "limit": 2 * 1024**3}


def test_over_the_quota_is_too_large_and_stores_nothing(
    client: APIClient, settings: Any, files_dir: Path
) -> None:
    member = with_member(client)
    first = make_batch(1)
    assert member.post(BATCHES, first, content_type=OCTETS).status_code == 201
    settings.RELAY_SPACE_BYTES = len(first) + 100
    for answer in (
        member.post(BATCHES, make_batch(2), content_type=OCTETS),
        member.put(SNAP, make_snapshot(1), content_type=OCTETS),
        member.put(f"/v1/spaces/{S}/blobs/{b64(b'b' * 16)}", make_blob(), content_type=OCTETS),
    ):
        assert answer.status_code == 413, answer.content
        assert answer.json() == {
            "error": "too_large",
            "detail": f"the storage of the space is over {len(first) + 100} bytes",
            "limit": len(first) + 100,
        }
    assert Batch.objects.count() == 1
    assert not Snapshot.objects.exists()
    assert not Blob.objects.exists()
    assert _files(files_dir) == []
    assert Space.objects.get().pos == 1


def test_deleting_a_space_removes_its_files(
    client: APIClient, files_dir: Path, django_capture_on_commit_callbacks: Any
) -> None:
    member = with_member(client)
    assert member.post(BATCHES, make_batch(1), content_type=OCTETS).status_code == 201
    assert member.put(SNAP, make_snapshot(1), content_type=OCTETS).status_code == 201
    put = member.put(f"/v1/spaces/{S}/blobs/{b64(b'b' * 16)}", make_blob(), content_type=OCTETS)
    assert put.status_code == 201
    assert len(_files(files_dir)) == 2
    admin = login(client, ADMIN)
    with django_capture_on_commit_callbacks(execute=True):
        assert admin.delete(f"/v1/spaces/{S}").status_code == 204
    assert _files(files_dir) == []
    assert not Batch.objects.exists()
    assert not Snapshot.objects.exists()
    assert not Blob.objects.exists()


def _snapshot_at(member: APIClient, covers: int, when: Any) -> None:
    assert member.put(SNAP, make_snapshot(covers), content_type=OCTETS).status_code == 201
    Snapshot.objects.filter(id=Snapshot.objects.latest("id").id).update(created_at=when)


def test_retention_keeps_two_snapshots_and_waits_thirty_days(
    client: APIClient, files_dir: Path, django_capture_on_commit_callbacks: Any
) -> None:
    member = with_member(client)
    for seq in range(1, 11):
        assert member.post(BATCHES, make_batch(seq), content_type=OCTETS).status_code == 201
    now = timezone.now()
    with django_capture_on_commit_callbacks(execute=True):
        _snapshot_at(member, 3, now - timedelta(days=90))
        _snapshot_at(member, 5, now - timedelta(days=60))
        # The third one sends the first away at once, row and file.
        _snapshot_at(member, 8, now - timedelta(days=10))
    assert list(Snapshot.objects.values_list("covers", flat=True)) == [5, 8]
    assert len(_files(files_dir)) == 2
    # The newer kept snapshot is 10 days old: nothing goes yet.
    with django_capture_on_commit_callbacks(execute=True):
        done = prune(now)
    assert (done.snapshots, done.batches) == (0, 0)
    assert list(Snapshot.objects.values_list("covers", flat=True)) == [5, 8]
    assert Batch.objects.count() == 10
    assert len(_files(files_dir)) == 2
    # Thirty days after the newest one, the batches up to the older kept snapshot go.
    with django_capture_on_commit_callbacks(execute=True):
        done = prune(now + timedelta(days=21))
    assert (done.snapshots, done.batches) == (0, 5)
    assert sorted(Batch.objects.values_list("pos", flat=True)) == [6, 7, 8, 9, 10]
    head = member.get(f"/v1/spaces/{S}/head").json()
    assert (head["oldest_pos"], head["pos"], head["snapshot_covers"]) == (5, 10, 8)
    assert member.get(BATCHES, {"after": 4}).status_code == 410
    assert [b["pos"] for b in member.get(BATCHES, {"after": 5}).json()["batches"]][:1] == [6]
    # Run again: nothing more.
    assert prune(now + timedelta(days=22)).batches == 0


def test_one_snapshot_keeps_every_batch(client: APIClient) -> None:
    member = with_member(client)
    for seq in range(1, 4):
        assert member.post(BATCHES, make_batch(seq), content_type=OCTETS).status_code == 201
    _snapshot_at(member, 3, timezone.now() - timedelta(days=400))
    assert prune().batches == 0
    assert Batch.objects.count() == 3


def test_the_command_prunes(client: APIClient) -> None:
    out = StringIO()
    Hits.objects.create(key="x", window=timezone.now() - timedelta(hours=5), count=3)
    call_command("prune_relay", stdout=out)
    assert out.getvalue().strip() == (
        "Dropped 0 snapshots, 0 batches, 0 interrupted uploads, 0 expired invitations and "
        "0 spaces without a subscription."
    )
    assert not Hits.objects.exists()


def test_a_device_is_limited_per_hour(client: APIClient, settings: Any) -> None:
    member = with_member(client)
    settings.RELAY_REQUESTS_PER_HOUR = 3
    for _ in range(3):
        assert member.get(f"/v1/spaces/{S}/head").status_code == 200
    answer = member.get(f"/v1/spaces/{S}/head")
    assert answer.status_code == 429
    body = answer.json()
    assert body["error"] == "rate_limited"
    assert body["limit"] == 3
    assert 1 <= body["retry_after"] <= 3600
    assert int(answer["Retry-After"]) == body["retry_after"]
    # Another device of the space has its own count.
    assert login(client, ADMIN).get(f"/v1/spaces/{S}/head").status_code == 200


def test_the_count_starts_again_the_next_hour(client: APIClient, settings: Any) -> None:
    member = with_member(client)
    settings.RELAY_REQUESTS_PER_HOUR = 1
    assert member.get(f"/v1/spaces/{S}/head").status_code == 200
    assert member.get(f"/v1/spaces/{S}/head").status_code == 429
    Hits.objects.update(window=timezone.now() - timedelta(hours=1, minutes=1))
    assert member.get(f"/v1/spaces/{S}/head").status_code == 200
    assert Hits.objects.filter(count=1).count() >= 1


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("post", "/v1/spaces", {}),
        ("post", "/v1/auth/challenge", {}),
        ("post", "/v1/auth/token", {}),
        ("get", "/v1/recovery/AAAAAAAAAAAAAAAAAAAAAA", None),
    ],
)
def test_an_address_is_limited_on_the_routes_without_a_token(
    client: APIClient, settings: Any, method: str, path: str, body: Any
) -> None:
    settings.RELAY_ANONYMOUS_REQUESTS_PER_HOUR = 2
    for _ in range(2):
        assert getattr(client, method)(path, body, format="json").status_code != 429
    answer = getattr(client, method)(path, body, format="json")
    assert answer.status_code == 429
    assert answer.json()["error"] == "rate_limited"
    # Another address is counted apart; GET /v1/info is not limited.
    other = getattr(client, method)(path, body, format="json", REMOTE_ADDR="192.0.2.7")
    assert other.status_code != 429
    assert client.get("/v1/info").status_code == 200


def test_a_device_holds_a_few_nonces_at_most(client: APIClient) -> None:
    create_space(client)
    for _ in range(10):
        answer = client.post(
            "/v1/auth/challenge", {"space": S, "device": b64(ADMIN.id)}, format="json"
        )
        assert answer.status_code == 200
    assert Challenge.objects.count() == 4
    # The latest nonce still opens a token.
    assert login(client, ADMIN).get(f"/v1/spaces/{S}/head").status_code == 200


def test_envelopes_per_device_and_epoch_are_capped(client: APIClient, settings: Any) -> None:
    settings.RELAY_ENVELOPES_PER_DEVICE_EPOCH = 2
    create_space(client)
    admin = login(client, ADMIN)
    url = f"/v1/spaces/{S}/keys"
    first = [envelope(SPACE, 1, ADMIN, ADMIN, key=bytes([n]) * 32) for n in range(2)]
    assert admin.post(url, {"envelopes": first}, format="json").status_code == 201
    # The same envelopes again are not new.
    assert admin.post(url, {"envelopes": first}, format="json").status_code == 200
    third = envelope(SPACE, 1, ADMIN, ADMIN, key=b"z" * 32)
    answer = admin.post(url, {"envelopes": [third]}, format="json")
    assert answer.status_code == 413
    assert answer.json()["limit"] == 2
    # Another epoch has its own cap.
    later = {"envelopes": [envelope(SPACE, 2, ADMIN, ADMIN)]}
    assert admin.post(url, later, format="json").status_code == 201
    assert len(admin.get(url).json()["envelopes"]) == 3


def test_devices_per_space_are_capped(client: APIClient, settings: Any) -> None:
    settings.RELAY_DEVICES_PER_SPACE = 2
    create_space(client)
    admin = login(client, ADMIN)
    url = f"/v1/spaces/{S}/log"
    assert admin.post(url, LOG[1], format="json").status_code == 201
    extra = record(SPACE, 2, LOG[1], ADMIN, "add", device=Phone().json(), member="m")
    answer = admin.post(url, extra, format="json")
    assert answer.status_code == 413
    assert answer.json()["limit"] == 2
    assert Space.objects.get().log_last == 1
