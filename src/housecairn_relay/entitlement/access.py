# SPDX-License-Identifier: AGPL-3.0-only
"""What the subscription opens (protocol section 3.5).

On a relay that requires it (``RELAY_REQUIRE_ENTITLEMENT=true``), a space whose state is
``active`` or ``grace`` uploads as any other. Otherwise (``expired``, ``refunded``, or
``none``: no purchase attached), uploads (batches, snapshots, blobs) answer 402, downloads
stay open until ``delete_after``, and ``manage.py prune_relay`` deletes the space after it,
files included. ``delete_after`` is 30 days after the end of the subscription (its expiry,
or the refund), and never before 30 days after the space was created: a new space has
30 days to subscribe. A relay that does not require the subscription never refuses, never
deletes, and answers ``state: none``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any

from django.conf import settings
from django.db import transaction

from housecairn_relay import storage
from housecairn_relay.models import Blob, Snapshot, Space

from .models import Entitlement

READ_ONLY = timedelta(days=30)
OPEN_STATES = ("active", "grace")
PAYMENT_REQUIRED = "This space has no active subscription: uploads are refused."


def required() -> bool:
    return bool(getattr(settings, "RELAY_REQUIRE_ENTITLEMENT", False))


def _row(space: Space) -> Entitlement | None:
    return Entitlement.objects.filter(space_id=space.id).first()


def iso(moment: datetime | None) -> str | None:
    """ISO 8601 in UTC, to the second (protocol section 3.5)."""
    if moment is None:
        return None
    return moment.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def delete_after(space: Space, row: Entitlement | None) -> datetime | None:
    """When the space goes, on a relay that requires the subscription; ``None`` while the
    subscription is active or in its grace period."""
    if row is not None and row.state in OPEN_STATES:
        return None
    start = space.created_at
    if row is not None and row.expires is not None and row.expires > start:
        start = row.expires
    return start + READ_ONLY


def head(space: Space) -> dict[str, Any]:
    """``entitlement`` of ``GET …/head``."""
    if not required():
        return {"required": False, "state": "none", "expires": None, "delete_after": None}
    row = _row(space)
    return {
        "required": True,
        "state": row.state if row else "none",
        "expires": iso(row.expires) if row else None,
        "delete_after": iso(delete_after(space, row)),
    }


def uploads_open(space: Space) -> bool:
    """Whether ``space`` may upload: always on a relay that does not require the
    subscription."""
    if not required():
        return True
    row = _row(space)
    return row is not None and row.state in OPEN_STATES


def purge(now: datetime) -> int:
    """Deletes the spaces whose ``delete_after`` has passed, with their files; returns how
    many. Nothing on a relay that does not require the subscription."""
    if not required():
        return 0
    deleted = 0
    candidates = Space.objects.filter(created_at__lte=now - READ_ONLY).exclude(
        entitlement__state__in=OPEN_STATES
    )
    for space_id in candidates.values_list("id", flat=True).iterator():
        with transaction.atomic():
            space = Space.objects.select_for_update().filter(id=space_id).first()
            if space is None:
                continue
            limit = delete_after(space, _row(space))
            if limit is None or limit > now:
                continue
            files = [
                *Snapshot.objects.filter(space=space).values_list("file", flat=True),
                *Blob.objects.filter(space=space).values_list("file", flat=True),
            ]
            space.delete()  # the rows of the space go with it (on_delete=CASCADE)
            transaction.on_commit(partial(storage.remove, files))
            deleted += 1
    return deleted
