# SPDX-License-Identifier: AGPL-3.0-only
"""The entitlement rows: a verified purchase attached to a space, a notification applied."""

from __future__ import annotations

import logging
from datetime import datetime

from django.db import IntegrityError, transaction

from housecairn_relay.models import Space

from .common import Refused, Verified
from .models import Entitlement

logger = logging.getLogger(__name__)


class Conflict(Exception):  # noqa: N818 -- the purchase pays for another space: 409
    pass


class SpaceGone(Exception):  # noqa: N818 -- deleted since the token was checked: 403
    pass


def attach(space_id: str, verified: Verified, now: datetime) -> Entitlement:
    """Attaches ``verified`` to the space: the same purchase sent again by the same space
    (a restore) changes only its state; a purchase that pays for another space is a
    :class:`Conflict`, whatever its state."""
    hashes = [verified.purchase]
    if verified.previous:
        hashes.append(verified.previous)
    try:
        with transaction.atomic():
            space = Space.objects.select_for_update().filter(id=space_id).first()
            if space is None:
                raise SpaceGone
            taken = (
                Entitlement.objects.filter(store=verified.store, purchase__in=hashes)
                .exclude(space_id=space_id)
                .exists()
            )
            if taken:
                raise Conflict
            moved = Entitlement.objects.filter(
                space_id=space_id, store=verified.store, purchase__in=hashes
            ).exclude(sandbox=verified.sandbox)
            if moved.exists():  # a purchase never changes environment
                raise Refused(
                    "the purchase is not of the environment it was attached in",
                    "environment_changed",
                )
            row, _ = Entitlement.objects.update_or_create(
                space=space,
                defaults={
                    "store": verified.store,
                    "purchase": verified.purchase,
                    "product": verified.product,
                    "state": verified.state,
                    "expires": verified.expires,
                    "checked_at": now,
                    "sandbox": verified.sandbox,
                },
            )
    except IntegrityError:  # the same purchase attached to another space at the same time
        raise Conflict from None
    return row


def known(store: str, purchase: str) -> Entitlement | None:
    return Entitlement.objects.filter(store=store, purchase=purchase).first()


def apply(verified: Verified, at: datetime) -> bool:
    """Applies the state a notification gives, if the notification is newer than what the
    relay knows: a notification seen before, or older than a check made since, changes
    nothing. Returns whether the row changed."""
    with transaction.atomic():
        row = (
            Entitlement.objects.select_for_update()
            .filter(store=verified.store, purchase=verified.purchase)
            .first()
        )
        if row is None or at <= row.checked_at:
            return False
        if row.sandbox != verified.sandbox:
            # A Sandbox notification about a Production purchase, or the other way round.
            logger.info("A store notification of the other environment was ignored.")
            return False
        row.product = verified.product
        row.state = verified.state
        row.expires = verified.expires
        row.checked_at = at
        row.save(update_fields=["product", "state", "expires", "checked_at"])
    return True
