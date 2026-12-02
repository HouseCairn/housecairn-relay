# SPDX-License-Identifier: AGPL-3.0-only
"""What the relay stores: ids, public keys, signed records, sealed key envelopes, auth
nonces and hashed tokens. Never a clear text of a family, never a secret key."""

from django.db import models
from django.utils import timezone


class Space(models.Model):
    """The encrypted copy of one family's data (protocol section 1)."""

    id = models.CharField(primary_key=True, max_length=22)  # b64 of 16 bytes
    created_at = models.DateTimeField(auto_now_add=True)
    # Kept from the verified log after each record, for GET /v1/recovery/{id} and the head.
    # One space per recovery key: the lookup by recovery id has one answer at most.
    recovery_id = models.CharField(max_length=22, unique=True)
    epoch = models.PositiveIntegerField(default=1)
    log_last = models.PositiveIntegerField(default=0)  # n of the last record
    # Position of the last accepted batch (section 3.3): grows by one per batch, never reused.
    pos = models.BigIntegerField(default=0)
    # Position of the last batch dropped by the retention (0: none): a pull from an ``after``
    # below it misses batches and answers 410.
    oldest_pos = models.BigIntegerField(default=0)

    def __str__(self) -> str:
        return self.id


class Batch(models.Model):
    """A batch (section 2.3), stored as the bytes it was signed as. Never decrypted."""

    space = models.ForeignKey(Space, on_delete=models.CASCADE, related_name="batches")
    pos = models.BigIntegerField()
    device = models.CharField(max_length=22)
    seq = models.BigIntegerField()
    data = models.BinaryField()
    size = models.BigIntegerField()
    digest = models.CharField(max_length=64)  # SHA-256 of ``data``: the same upload twice
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["space", "pos"], name="relay_batch_space_pos"),
            models.UniqueConstraint(
                fields=["space", "device", "seq"], name="relay_batch_device_seq"
            ),
        ]
        ordering = ["pos"]

    def __str__(self) -> str:
        return f"{self.space_id}@{self.pos}"


class Snapshot(models.Model):
    """A snapshot (section 2.4), in a file named by the relay. Never decrypted."""

    space = models.ForeignKey(Space, on_delete=models.CASCADE, related_name="snapshots")
    covers = models.BigIntegerField()
    device = models.CharField(max_length=22)
    file = models.CharField(max_length=32, unique=True)  # random hexadecimal name
    size = models.BigIntegerField()
    digest = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["created_at", "id"]

    def __str__(self) -> str:
        return f"{self.space_id}:{self.covers}"


class Blob(models.Model):
    """A file of section 2.9, encrypted by the phone, in a file named by the relay."""

    space = models.ForeignKey(Space, on_delete=models.CASCADE, related_name="blobs")
    # The 16 bytes of the id, so that the list is in the order of the bytes on every database.
    blob_id = models.BinaryField(max_length=16)
    file = models.CharField(max_length=32, unique=True)
    size = models.BigIntegerField()
    digest = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["space", "blob_id"], name="relay_blob_space_id"),
        ]

    def __str__(self) -> str:
        return f"{self.space_id}:{bytes(self.blob_id).hex()}"


class Hits(models.Model):
    """Requests counted in one window of an hour, for one device or one address."""

    key = models.CharField(max_length=80)
    window = models.DateTimeField()
    count = models.PositiveIntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["key", "window"], name="relay_hits_key_window"),
        ]

    def __str__(self) -> str:
        return f"{self.key}@{self.window:%Y-%m-%dT%H}"


class Record(models.Model):
    """One record of the membership log (section 2.5), as the bytes it was signed as."""

    space = models.ForeignKey(Space, on_delete=models.CASCADE, related_name="records")
    n = models.PositiveIntegerField()
    payload = models.BinaryField()
    sig = models.BinaryField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["space", "n"], name="relay_record_space_n"),
        ]
        ordering = ["n"]

    def __str__(self) -> str:
        return f"{self.space_id}#{self.n}"


class Envelope(models.Model):
    """A key envelope (section 2.6): the key of an epoch sealed to one device. The relay
    cannot open it."""

    space = models.ForeignKey(Space, on_delete=models.CASCADE, related_name="envelopes")
    epoch = models.PositiveIntegerField()
    device = models.CharField(max_length=22)
    sealed = models.BinaryField()
    by = models.CharField(max_length=22)
    sig = models.BinaryField()
    # SHA-256 of the envelope as sent (epoch, device, sealed, by, sig): the same envelope
    # posted twice is stored once.
    digest = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["space", "digest"], name="relay_envelope_once"),
        ]
        indexes = [models.Index(fields=["space", "device"], name="relay_envelope_device")]
        ordering = ["id"]

    def __str__(self) -> str:
        return f"{self.space_id}:{self.epoch}:{self.device}"


class Challenge(models.Model):
    """A nonce given by POST /v1/auth/challenge, used once, until ``expires``."""

    space = models.ForeignKey(Space, on_delete=models.CASCADE, related_name="+")
    device = models.CharField(max_length=22)
    nonce = models.BinaryField()
    expires = models.DateTimeField()

    def __str__(self) -> str:
        return f"{self.space_id}:{self.device}"


class Invite(models.Model):
    """An invitation of section 3.4: the inviter's proof, and the joiner's claim once made.
    The relay never sees the secret of the QR code and cannot open ``box``."""

    id = models.CharField(primary_key=True, max_length=22)  # b64 of 16 bytes
    space = models.ForeignKey(Space, on_delete=models.CASCADE, related_name="+")
    inviter = models.CharField(max_length=22)  # the device that registered it
    proof = models.BinaryField(max_length=32)
    # Until when a claim is taken; once claimed, until when the inviter may read it.
    expires = models.DateTimeField()
    claimed_at = models.DateTimeField(null=True, blank=True)
    nonce = models.BinaryField(null=True, blank=True)
    box = models.BinaryField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["expires"], name="relay_invite_expires")]

    def __str__(self) -> str:
        return self.id


class PushToken(models.Model):
    """The push token of one device of a space (section 3.5). Never written to a log nor
    given back in an answer."""

    space = models.ForeignKey(Space, on_delete=models.CASCADE, related_name="+")
    device = models.CharField(max_length=22)
    platform = models.CharField(max_length=16)  # "apns", "fcm" or "unifiedpush"
    token = models.TextField()  # for UnifiedPush, the endpoint: a capability URL
    sandbox = models.BooleanField(default=False)
    # UnifiedPush only: the phone's P-256 public key and authentication secret (RFC 8291),
    # b64. Public values: they let the relay encrypt for the phone, never decrypt.
    p256dh = models.CharField(max_length=87, blank=True, default="")
    auth = models.CharField(max_length=22, blank=True, default="")
    # The last wake-up sent to this device: at most one per ``RELAY_WAKE_INTERVAL``.
    last_wake = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["space", "device"], name="relay_push_device"),
        ]

    def __str__(self) -> str:
        return f"{self.space_id}:{self.device}:{self.platform}"


class WakeSent(models.Model):
    """One UnifiedPush wake-up taken, for the sliding windows of ``push.py``: per host of
    an endpoint (``RELAY_UNIFIEDPUSH_WAKES_PER_HOST``) and per device (one per
    ``RELAY_WAKE_INTERVAL``, whatever target the device registers or removes in between).
    ``key`` is a SHA-256 of what is counted: neither a host nor a device is kept in clear."""

    key = models.CharField(max_length=64)
    at = models.DateTimeField()

    class Meta:
        indexes = [models.Index(fields=["key", "at"], name="relay_wake_sent_key_at")]

    def __str__(self) -> str:
        return f"{self.key[:8]}@{self.at:%Y-%m-%dT%H:%M:%S}"


class Token(models.Model):
    """A bearer token of one device of one space, stored as its SHA-256 only."""

    key_hash = models.CharField(max_length=64, unique=True)
    space = models.ForeignKey(Space, on_delete=models.CASCADE, related_name="+")
    device = models.CharField(max_length=22)
    expires = models.DateTimeField()

    class Meta:
        indexes = [models.Index(fields=["space", "device"], name="relay_token_device")]

    def __str__(self) -> str:
        return f"{self.space_id}:{self.device}"
