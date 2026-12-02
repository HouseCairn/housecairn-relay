# SPDX-License-Identifier: AGPL-3.0-only
"""Limits of this relay (protocol section 3.6), from the settings, with the defaults of ADR
0005 of the mobile repository. Those a phone needs are announced by ``GET /v1/info``; the
nonces a device may hold (``RELAY_CHALLENGES_PER_DEVICE``) are not, as a phone asks for one
at a time."""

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


def _int(name: str, default: int) -> int:
    value = getattr(settings, name, default)
    return value if isinstance(value, int) else default


def header_bytes() -> int:
    """The JSON header of a batch or a snapshot; the protocol's headers hold a few ids and
    integers, and a snapshot's ``vv`` one entry per device."""
    return _int("RELAY_HEADER_BYTES", 4096)


def page_batches() -> int:
    """The most batches a pull gives in one answer, whatever its ``limit``."""
    return _int("RELAY_PAGE_BATCHES", 1000)


def page_bytes() -> int:
    """The bytes of batches past which a pull stops its page (one batch at least)."""
    return _int("RELAY_PAGE_BYTES", 4 * 1024 * 1024)


def page_blobs() -> int:
    """The most blobs a list gives in one answer, whatever its ``limit``."""
    return _int("RELAY_PAGE_BLOBS", 1000)


def challenges_per_device() -> int:
    """Nonces a device may hold at once: a new challenge removes the oldest beyond it."""
    return _int("RELAY_CHALLENGES_PER_DEVICE", 4)


def space_bytes() -> int:
    return _int("RELAY_SPACE_BYTES", 2 * 1024**3)


def batch_bytes() -> int:
    """The largest padded plaintext of a batch (section 2.3: 256 KiB)."""
    return _int("RELAY_BATCH_BYTES", 256 * 1024)


def batch_wire_bytes() -> int:
    """The largest batch as sent: magic, length, header, nonce, ciphertext, signature."""
    return 4 + 2 + header_bytes() + 24 + batch_bytes() + 16 + 64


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


def invites_per_day() -> int:
    """Invitations a space may register in one day (UTC)."""
    return _int("RELAY_INVITES_PER_DAY", 10)


def invite_box_bytes() -> int:
    """The largest ``box`` of a claim: the joiner's keys, device id and name, sealed. The
    phone sends about 170 bytes and a name (``lib/sync/family/invitation.dart``)."""
    return _int("RELAY_INVITE_BOX_BYTES", 4096)


def wake_interval() -> int:
    """Seconds between two wake-ups of one device (ADR 0005: 20 minutes)."""
    return _int("RELAY_WAKE_INTERVAL", 20 * 60)


def unifiedpush_wakes_per_host() -> int:
    """UnifiedPush wake-ups this relay sends to one host of an endpoint within
    ``unifiedpush_host_window()``, from every space. The endpoint is chosen by a phone: this
    bounds what the relay sends to any one public host (1200 an hour, one every 3 seconds on
    average). A relay serving many families on one public distributor may raise it."""
    return _int("RELAY_UNIFIEDPUSH_WAKES_PER_HOST", 1200)


def unifiedpush_wakes_per_address() -> int:
    """UnifiedPush wake-ups this relay sends to one address within
    ``unifiedpush_host_window()``, whatever the names that lead to it (a wildcard record
    gives as many names as a phone wishes). Counted on the address the connection goes to.
    Same default as the limit per host: one distributor is one address."""
    return _int("RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS", 1200)


def unifiedpush_host_window() -> int:
    """Seconds of the sliding window of ``unifiedpush_wakes_per_host()`` and
    ``unifiedpush_wakes_per_address()``."""
    return max(_int("RELAY_UNIFIEDPUSH_HOST_WINDOW", 3600), 1)


def unifiedpush_threads() -> int:
    """Threads of a process that send UnifiedPush wake-ups, apart from APNs and FCM."""
    return max(_int("RELAY_UNIFIEDPUSH_THREADS", 8), 1)


def unifiedpush_per_host() -> int:
    """UnifiedPush wake-ups of a process waiting or in flight for one host, and in flight
    to one address: beyond it, a wake-up to that host is dropped rather than queued."""
    return max(_int("RELAY_UNIFIEDPUSH_PER_HOST", 2), 1)


def gateway_wakes_per_relay() -> int:
    """Wake-ups a push gateway takes in an hour from one address of a relay."""
    return _int("RELAY_GATEWAY_WAKES_PER_RELAY", 3600)


def gateway_wakes_per_token() -> int:
    """Wake-ups a push gateway takes in an hour for one push token, from every relay."""
    return _int("RELAY_GATEWAY_WAKES_PER_TOKEN", 12)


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
        "header_bytes": header_bytes(),
        "batches_per_page": page_batches(),
        "page_bytes": page_bytes(),
        "blobs_per_page": page_blobs(),
        "invites_per_day": invites_per_day(),
        "invite_box_bytes": invite_box_bytes(),
        "wake_interval": wake_interval(),
    }


def gateway_announced() -> dict[str, int]:
    """The limits a push gateway announces (ADR 0005: per relay and per push token)."""
    return {
        "wakes_per_hour_per_relay": gateway_wakes_per_relay(),
        "wakes_per_hour_per_token": gateway_wakes_per_token(),
    }
