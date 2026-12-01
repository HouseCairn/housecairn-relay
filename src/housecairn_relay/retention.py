# SPDX-License-Identifier: AGPL-3.0-only
"""Retention of section 3.3: the relay keeps the two latest snapshots of a space and every
batch after the ``covers`` of the older of the two; it drops older snapshots and batches 30
days after a newer snapshot arrived, never sooner. Run by ``manage.py prune_relay``."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db import transaction
from django.utils import timezone

from . import storage
from .models import Hits, Space

DELAY = timedelta(days=30)
KEPT_SNAPSHOTS = 2


@dataclass
class Pruned:
    snapshots: int = 0
    batches: int = 0


def prune_space(space_id: str, now: datetime) -> Pruned:
    done = Pruned()
    with transaction.atomic():
        space = Space.objects.select_for_update().filter(id=space_id).first()
        if space is None:
            return done
        snapshots = list(space.snapshots.order_by("created_at", "id"))
        files: list[str] = []
        # A snapshot that is not one of the two latest goes once the next one is 30 days old.
        for index, older in enumerate(snapshots[:-KEPT_SNAPSHOTS]):
            if snapshots[index + 1].created_at <= now - DELAY:
                files.append(older.file)
                older.delete()
                done.snapshots += 1
        if len(snapshots) >= KEPT_SNAPSHOTS:
            older, latest = snapshots[-2], snapshots[-1]
            # Batches up to the covers of the older kept snapshot, 30 days after the latest.
            bound = min(older.covers, space.pos)
            if latest.created_at <= now - DELAY and bound > space.oldest_pos:
                done.batches, _ = space.batches.filter(pos__lte=bound).delete()
                space.oldest_pos = bound
                space.save(update_fields=["oldest_pos"])
        transaction.on_commit(lambda: storage.remove(files))
    return done


def prune(now: datetime | None = None) -> Pruned:
    now = now or timezone.now()
    total = Pruned()
    for space_id in Space.objects.values_list("id", flat=True).iterator():
        done = prune_space(space_id, now)
        total.snapshots += done.snapshots
        total.batches += done.batches
    # Counts of the rate limits from hours before this one.
    Hits.objects.filter(window__lt=now - timedelta(hours=1)).delete()
    return total
