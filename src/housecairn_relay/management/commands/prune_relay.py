# SPDX-License-Identifier: AGPL-3.0-only
"""``manage.py prune_relay``: the retention of section 3.3, to be run once a day."""

from typing import Any

from django.core.management.base import BaseCommand

from housecairn_relay.retention import prune


class Command(BaseCommand):
    help = (
        "Drops snapshots and batches past the retention of protocol section 3.3, and the "
        "temporary files of uploads cut off more than an hour ago, and expired invitations."
    )

    def handle(self, *args: Any, **options: Any) -> None:
        done = prune()
        self.stdout.write(
            f"Dropped {done.snapshots} snapshots, {done.batches} batches, "
            f"{done.uploads} interrupted uploads and {done.invites} expired invitations."
        )
