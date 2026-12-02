# SPDX-License-Identifier: AGPL-3.0-only
"""``manage.py vapid_key``: a new VAPID key for UnifiedPush wake-ups (RFC 8292).

Writes a new P-256 private key, PEM PKCS #8, to standard output, and its public key
(base64url, what ``GET /v1/info`` announces as ``vapid``) to standard error. Save the first
to the file named by ``RELAY_VAPID_KEY_FILE``. With ``--public <file>``, prints the public
key of an existing key file instead, and creates nothing.
"""

from argparse import ArgumentParser
from pathlib import Path
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from housecairn_relay import webpush


class Command(BaseCommand):
    help = (
        "Writes a new VAPID private key (PEM) to standard output and its public key to "
        "standard error; with --public FILE, prints the public key of an existing key."
    )

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument("--public", metavar="FILE", help="an existing PEM key file")

    def handle(self, *args: Any, **options: Any) -> None:
        if options["public"]:
            try:
                vapid = webpush.load_vapid(Path(options["public"]).read_text("ascii"))
            except (OSError, ValueError) as exc:  # never the content of the file
                raise CommandError("The file is not a readable P-256 key in PEM.") from exc
            self.stdout.write(vapid.public_b64)
            return
        pem = webpush.new_vapid_pem()
        self.stdout.write(pem, ending="")
        self.stderr.write(f"VAPID public key: {webpush.load_vapid(pem).public_b64}")
