# SPDX-License-Identifier: AGPL-3.0-only
"""The retention of section 3.3 with snapshots that arrive out of order, snapshots beyond the
two kept, the same snapshot sent again, a space deleted during an upload, the temporary files
of interrupted uploads and the limits that are settings."""

from __future__ import annotations

import os
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from conftest import ADMIN, SPACE, b64, make_batch, make_blob, make_snapshot, with_member
from housecairn_relay.models import Batch, Challenge, Snapshot, Space
from housecairn_relay.retention import prune
from housecairn_relay.views import SpaceScopedView

pytestmark = pytest.mark.django_db
S = b64(SPACE)
OCTETS = "application/octet-stream"
BATCHES = f"/v1/spaces/{S}/batches"
SNAP = f"/v1/spaces/{S}/snapshot"
HEAD = f"/v1/spaces/{S}/head"


def _files(folder: Path) -> list[str]:
    return sorted(os.listdir(folder)) if folder.exists() else []


def _batches(member: APIClient, count: int) -> None:
    for seq in range(1, count + 1):
        assert member.post(BATCHES, make_batch(seq), content_type=OCTETS).status_code == 201


def _put(member: APIClient, data: bytes, days_ago: int | None = None) -> int:
    answer = member.put(SNAP, data, content_type=OCTETS)
    if days_ago is not None and answer.status_code == 201:
        Snapshot.objects.filter(id=Snapshot.objects.latest("id").id).update(
            created_at=timezone.now() - timedelta(days=days_ago)
        )
    return int(answer.status_code)


def _served(member: APIClient) -> bytes:
    answer: Any = member.get(SNAP)
    return b"".join(answer.streaming_content)


def _covers(member: APIClient) -> int:
    return int(member.get(HEAD).json()["snapshot_covers"])


def test_snapshots_out_of_order_never_lose_a_batch(
    client: APIClient, files_dir: Path, django_capture_on_commit_callbacks: Any
) -> None:
    """A phone behind the others sends a snapshot that covers less (5, then 4, then 6): the
    served snapshot is the one of the greatest ``covers``, and every batch after it stays."""
    member = with_member(client)
    _batches(member, 10)
    a, b, c = make_snapshot(5), make_snapshot(4), make_snapshot(6)
    with django_capture_on_commit_callbacks(execute=True):
        assert _put(member, a, days_ago=90) == 201
        assert _put(member, b, days_ago=60) == 201
    assert _served(member) == a
    assert _covers(member) == 5
    with django_capture_on_commit_callbacks(execute=True):
        done = prune()
    # The bound is the smaller covers of the two kept: 4.
    assert done.batches == 4
    assert member.get(HEAD).json()["oldest_pos"] == 4
    # A new phone loads the served snapshot and pulls after its covers.
    pulled = member.get(BATCHES, {"after": _covers(member)})
    assert pulled.status_code == 200
    assert [x["pos"] for x in pulled.json()["batches"]] == [6, 7, 8, 9, 10]
    assert member.get(BATCHES, {"after": 4}).status_code == 200
    # The snapshot covering 6 arrives: the one covering 4 goes at once, row and file.
    with django_capture_on_commit_callbacks(execute=True):
        assert _put(member, c, days_ago=40) == 201
    assert sorted(Snapshot.objects.values_list("covers", flat=True)) == [5, 6]
    assert len(_files(files_dir)) == 2
    assert _served(member) == c
    with django_capture_on_commit_callbacks(execute=True):
        assert prune().batches == 1
    head = member.get(HEAD).json()
    assert (head["oldest_pos"], head["snapshot_covers"]) == (5, 6)
    assert member.get(BATCHES, {"after": 5}).status_code == 200
    assert member.get(BATCHES, {"after": 6}).status_code == 200


def test_two_snapshots_of_one_position_serve_the_more_recent(client: APIClient) -> None:
    member = with_member(client)
    _batches(member, 3)
    first, second = make_snapshot(3), make_snapshot(3)
    assert _put(member, first) == 201
    assert _put(member, second) == 201
    assert _served(member) == second


def test_the_bound_never_passes_the_last_position(client: APIClient) -> None:
    member = with_member(client)
    _batches(member, 3)
    assert _put(member, make_snapshot(3), days_ago=60) == 201
    assert _put(member, make_snapshot(3), days_ago=40) == 201
    Space.objects.filter(id=S).update(pos=2)  # never so in use; the bound is min(covers, pos)
    assert prune().batches == 2
    assert Space.objects.get().oldest_pos == 2


def test_snapshots_beyond_the_two_kept_go_on_arrival_and_free_the_quota(
    client: APIClient,
    settings: Any,
    files_dir: Path,
    django_capture_on_commit_callbacks: Any,
) -> None:
    member = with_member(client)
    _batches(member, 3)
    snaps = [make_snapshot(n, size=4000) for n in (1, 2, 3)]
    used = sum(len(bytes(d)) for d in Batch.objects.values_list("data", flat=True))
    # Room for two snapshots, not three.
    settings.RELAY_SPACE_BYTES = used + 2 * len(snaps[0]) + 10
    with django_capture_on_commit_callbacks(execute=True):
        for data in snaps:
            assert _put(member, data) == 201
    assert sorted(Snapshot.objects.values_list("covers", flat=True)) == [2, 3]
    assert len(_files(files_dir)) == 2
    assert _served(member) == snaps[2]


def test_a_snapshot_below_the_two_kept_is_not_kept(
    client: APIClient, files_dir: Path, django_capture_on_commit_callbacks: Any
) -> None:
    member = with_member(client)
    _batches(member, 6)
    with django_capture_on_commit_callbacks(execute=True):
        for covers in (5, 6, 4):
            assert _put(member, make_snapshot(covers)) == 201
    assert sorted(Snapshot.objects.values_list("covers", flat=True)) == [5, 6]
    assert len(_files(files_dir)) == 2
    assert _covers(member) == 6


def test_the_same_snapshot_again_answers_200_and_stores_nothing(
    client: APIClient, files_dir: Path
) -> None:
    member = with_member(client)
    _batches(member, 2)
    data = make_snapshot(2)
    assert _put(member, data) == 201
    assert _put(member, data) == 200
    assert Snapshot.objects.count() == 1
    assert len(_files(files_dir)) == 1


def _delete_space_after_token_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """The space is deleted (by its admin, from another phone) between the check of the token
    and the lock of the space row."""
    original = SpaceScopedView.space

    def space(self: SpaceScopedView, request: Any, s: str) -> Space | None:
        found = original(self, request, s)
        Space.objects.filter(id=s).delete()
        return found

    monkeypatch.setattr(SpaceScopedView, "space", space)


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("post", BATCHES, make_batch(1)),
        ("put", SNAP, make_snapshot(0)),
        ("put", f"/v1/spaces/{S}/blobs/{b64(b'b' * 16)}", make_blob()),
    ],
    ids=["batch", "snapshot", "blob"],
)
def test_a_space_deleted_during_an_upload_is_forbidden_and_leaves_no_file(
    client: APIClient,
    files_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    path: str,
    body: bytes,
) -> None:
    member = with_member(client)
    _delete_space_after_token_check(monkeypatch)
    answer = getattr(member, method)(path, body, content_type=OCTETS)
    assert answer.status_code == 403
    assert answer.json() == {"error": "forbidden", "detail": "The token is not one of this space."}
    assert _files(files_dir) == []
    assert not Space.objects.exists()


def test_interrupted_uploads_go_after_an_hour(client: APIClient, files_dir: Path) -> None:
    files_dir.mkdir(parents=True)
    old, fresh = files_dir / ".upload-old", files_dir / ".upload-fresh"
    stored = files_dir / ("a" * 32)
    for path in (old, fresh, stored):
        path.write_bytes(b"x")
    hours_ago = time.time() - 2 * 3600
    os.utime(old, (hours_ago, hours_ago))
    os.utime(stored, (hours_ago, hours_ago))
    assert prune().uploads == 1
    assert _files(files_dir) == sorted([fresh.name, stored.name])


def test_page_and_header_limits_are_settings(client: APIClient, settings: Any) -> None:
    settings.RELAY_PAGE_BATCHES = 2
    settings.RELAY_PAGE_BLOBS = 1
    settings.RELAY_PAGE_BYTES = 1
    settings.RELAY_HEADER_BYTES = 50
    settings.RELAY_CHALLENGES_PER_DEVICE = 2
    limits = client.get("/v1/info").json()["limits"]
    assert (limits["batches_per_page"], limits["blobs_per_page"]) == (2, 1)
    assert (limits["page_bytes"], limits["header_bytes"]) == (1, 50)
    assert "challenges_per_device" not in limits
    member = with_member(client)
    # A header of more than 50 bytes is refused.
    assert member.post(BATCHES, make_batch(1), content_type=OCTETS).status_code == 400
    settings.RELAY_HEADER_BYTES = 4096
    _batches(member, 3)
    # One byte a page: one batch a page, whatever the limit asked.
    page = member.get(BATCHES, {"limit": 3}).json()
    assert (len(page["batches"]), page["more"]) == (1, True)
    settings.RELAY_PAGE_BYTES = 4 * 1024 * 1024
    page = member.get(BATCHES, {"limit": 3}).json()
    assert (len(page["batches"]), page["more"]) == (2, True)
    for n in (1, 2):
        url = f"/v1/spaces/{S}/blobs/{b64(bytes([n]) * 16)}"
        assert member.put(url, make_blob(), content_type=OCTETS).status_code == 201
    listed = member.get(f"/v1/spaces/{S}/blobs").json()
    assert (len(listed["blobs"]), listed["more"]) == (1, True)
    Challenge.objects.all().delete()
    for _ in range(5):
        answer = client.post(
            "/v1/auth/challenge", {"space": S, "device": b64(ADMIN.id)}, format="json"
        )
        assert answer.status_code == 200
    assert Challenge.objects.count() == 2
