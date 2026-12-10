# SPDX-License-Identifier: AGPL-3.0-only
"""``manage.py prune_relay``: the retention of section 3.3 and the deletion of spaces of
section 3.5, to be run once a day."""

from typing import Any

from django.core.management.base import BaseCommand

from housecairn_relay.retention import prune


class Command(BaseCommand):
    help = (
        "Drops snapshots and batches past the retention of protocol section 3.3, and the "
        "temporary files of uploads cut off more than an hour ago, expired invitations, and the "
        "spaces past the read-only period of an ended subscription."
    )

    def handle(self, *args: Any, **options: Any) -> None:
        done = prune()
        self.stdout.write(
            f"Dropped {done.snapshots} snapshots, {done.batches} batches, "
            f"{done.uploads} interrupted uploads, {done.invites} expired invitations and "
            f"{done.spaces} spaces without a subscription."
        )
