# SPDX-License-Identifier: AGPL-3.0-only
"""Retention of section 3.3. The relay keeps two snapshots of a space, the two with the
greatest ``covers`` (the most recent first when two cover the same position), and serves the
first of them. Another snapshot goes as soon as a new one arrives (``PUT …/snapshot``). The
batches up to the smaller ``covers`` of the two kept, never past ``space.pos``, go 30 days
after the more recent of the two arrived, never sooner. Run by ``manage.py prune_relay``,
which also removes the temporary files an interrupted upload left behind and the expired
invitations of section 3.4, and, on a relay that requires a subscription, the spaces whose
read-only period is over (section 3.5, ``entitlement/access.py``)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db import transaction
from django.db.models import QuerySet
from django.utils import timezone

from . import limits, storage
from .entitlement import access
from .models import Hits, Invite, Snapshot, Space, WakeSent
from .throttling import DAILY, day_of

DELAY = timedelta(days=30)
KEPT_SNAPSHOTS = 2
# An upload that has not become a file within an hour was cut off by a stop of the relay.
STALE_UPLOAD = timedelta(hours=1)


@dataclass
class Pruned:
    snapshots: int = 0
    batches: int = 0
    uploads: int = 0
    invites: int = 0
    spaces: int = 0


def ranked(space: Space) -> QuerySet[Snapshot]:
    """The snapshots of ``space``, the one served first: greatest ``covers``, then the most
    recent."""
    return space.snapshots.order_by("-covers", "-created_at", "-id")


def served(space: Space) -> Snapshot | None:
    """The snapshot of ``GET …/snapshot`` and of ``snapshot_covers`` in the head."""
    return ranked(space).first()


def drop_beyond_kept(space: Space) -> tuple[int, int]:
    """Deletes the snapshots of ``space`` after the two kept, rows now and files once the
    transaction commits; returns how many and their bytes. ``space`` is locked by the
    caller."""
    extra = list(ranked(space)[KEPT_SNAPSHOTS:])
    if not extra:
        return 0, 0
    files = [snapshot.file for snapshot in extra]
    Snapshot.objects.filter(id__in=[snapshot.id for snapshot in extra]).delete()
    transaction.on_commit(lambda: storage.remove(files))
    return len(extra), sum(snapshot.size for snapshot in extra)


def prune_space(space_id: str, now: datetime) -> Pruned:
    done = Pruned()
    with transaction.atomic():
        space = Space.objects.select_for_update().filter(id=space_id).first()
        if space is None:
            return done
        # Snapshots stored before the rule above, if any.
        done.snapshots, _ = drop_beyond_kept(space)
        kept = list(ranked(space)[:KEPT_SNAPSHOTS])
        if len(kept) == KEPT_SNAPSHOTS:
            # Every batch up to the bound is in both kept snapshots: whichever one a phone
            # loads, it pulls the batches after its covers.
            bound = min(min(snapshot.covers for snapshot in kept), space.pos)
            newer = max(snapshot.created_at for snapshot in kept)
            if newer <= now - DELAY and bound > space.oldest_pos:
                done.batches, _ = space.batches.filter(pos__lte=bound).delete()
                space.oldest_pos = bound
                space.save(update_fields=["oldest_pos"])
    return done


def prune(now: datetime | None = None) -> Pruned:
    now = now or timezone.now()
    total = Pruned()
    for space_id in Space.objects.values_list("id", flat=True).iterator():
        done = prune_space(space_id, now)
        total.snapshots += done.snapshots
        total.batches += done.batches
    # Spaces past the read-only period of an ended subscription (entitlement/access.py),
    # on a relay that requires one.
    total.spaces = access.purge(now)
    total.uploads = storage.remove_stale_uploads(now - STALE_UPLOAD)
    total.invites, _ = Invite.objects.filter(expires__lte=now).delete()
    # Counts of the rate limits from hours before this one, and daily counts of days before
    # this one.
    Hits.objects.filter(window__lt=now - timedelta(hours=1)).exclude(key__startswith=DAILY).delete()
    Hits.objects.filter(key__startswith=DAILY, window__lt=day_of(now)).delete()
    # UnifiedPush wake-ups older than both of their sliding windows (push.py).
    kept = max(limits.unifiedpush_host_window(), limits.wake_interval())
    WakeSent.objects.filter(at__lte=now - timedelta(seconds=kept)).delete()
    return total
