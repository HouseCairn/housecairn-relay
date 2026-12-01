# SPDX-License-Identifier: AGPL-3.0-only
"""Limits of this relay (protocol section 3.6), from the settings, with the defaults of ADR
0005 of the mobile repository. They are announced by ``GET /v1/info``."""

from __future__ import annotations

from pathlib import Path

from django.conf import settings

# A blob is "HCF1", a stream header of 24 bytes, then chunks of 64 KiB of padded file and a
# 17-byte tag each (section 2.9): its size tells how many chunks it holds.
BLOB_MAGIC = b"HCF1"
BLOB_HEAD = 4 + 24
BLOB_CHUNK = 65536 + 17
# A batch's plaintext is padded to a multiple of 1 KiB (section 2.3).
BATCH_PAD = 1024
# The JSON header of a batch or a snapshot; the protocol's headers hold a few ids and
# integers, and a snapshot's ``vv`` one entry per device.
HEADER_BYTES = 4096
# The most a pull gives in one answer, whatever its ``limit``.
PAGE_BATCHES = 1000
PAGE_BYTES = 4 * 1024 * 1024
PAGE_BLOBS = 1000


def _int(name: str, default: int) -> int:
    value = getattr(settings, name, default)
    return value if isinstance(value, int) else default


def space_bytes() -> int:
    return _int("RELAY_SPACE_BYTES", 2 * 1024**3)


def batch_bytes() -> int:
    """The largest padded plaintext of a batch (section 2.3: 256 KiB)."""
    return _int("RELAY_BATCH_BYTES", 256 * 1024)


def batch_wire_bytes() -> int:
    """The largest batch as sent: magic, length, header, nonce, ciphertext, signature."""
    return 4 + 2 + HEADER_BYTES + 24 + batch_bytes() + 16 + 64


def snapshot_bytes() -> int:
    return _int("RELAY_SNAPSHOT_BYTES", 50 * 1024**2)


def file_bytes() -> int:
    """The largest file a phone sends (section 2.9: 20 MiB of plaintext)."""
    return _int("RELAY_FILE_BYTES", 20 * 1024**2)


def blob_bytes() -> int:
    """The largest blob as sent: a file of ``file_bytes()`` padded to whole chunks (padding
    always adds at least one byte)."""
    chunks = file_bytes() // 65536 + 1
    return BLOB_HEAD + chunks * BLOB_CHUNK


def devices_per_space() -> int:
    return _int("RELAY_DEVICES_PER_SPACE", 12)


def requests_per_hour() -> int:
    return _int("RELAY_REQUESTS_PER_HOUR", 600)


def anonymous_requests_per_hour() -> int:
    return _int("RELAY_ANONYMOUS_REQUESTS_PER_HOUR", 120)


def envelopes_per_device_epoch() -> int:
    return _int("RELAY_ENVELOPES_PER_DEVICE_EPOCH", 16)


def files_dir() -> Path:
    value = getattr(settings, "RELAY_FILES_DIR", None)
    if value is None:
        return Path(settings.BASE_DIR) / "data" / "files"
    return Path(value)


def announced() -> dict[str, int]:
    return {
        "space_bytes": space_bytes(),
        "batch_bytes": batch_bytes(),
        "snapshot_bytes": snapshot_bytes(),
        "file_bytes": file_bytes(),
        "blob_bytes": blob_bytes(),
        "devices_per_space": devices_per_space(),
        "requests_per_hour": requests_per_hour(),
        "anonymous_requests_per_hour": anonymous_requests_per_hour(),
        "envelopes_per_device_epoch": envelopes_per_device_epoch(),
        "batches_per_page": PAGE_BATCHES,
        "blobs_per_page": PAGE_BLOBS,
    }
