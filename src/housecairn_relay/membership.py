# SPDX-License-Identifier: AGPL-3.0-only
"""The membership log of the protocol (section 2.5 of docs/protocol.md in
HouseCairn/housecairn-mobile), verified from ``n = 0`` as the phones verify it.

A record is ``{"payload": b64(record JSON bytes), "sig": b64(signature)}``, signed as the
bytes it is. The rules are those of the app's reader (``lib/sync/family/membership.dart``):

- ``n`` follows, ``prev`` is the BLAKE2b-256 of the previous payload (none at ``n = 0``), the
  record names the space of the log, and the only record at ``n = 0`` is ``genesis``;
- the signer is a device of the log not removed, or the **current** recovery key, and its
  Ed25519 signature verifies;
- ``add``, ``epoch``, ``recovery``, ``admin`` and ``purge`` are signed by an admin (the
  genesis device, the recovery key, and the devices made admins); ``remove`` by an admin or
  by the removed device itself;
- a device id appears once in the log; ``epoch`` is the current epoch plus one, a JSON integer,
  with a 32-byte ``kc``; ``n`` and ``last_seq`` are JSON integers too.

The relay only verifies signatures: it holds no secret key and decrypts nothing.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, TypeGuard

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from .wire import Rejected, TooLarge, b64, unb64

TYPES = frozenset({"genesis", "add", "remove", "epoch", "recovery", "admin", "purge"})
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
# The largest record payload this relay takes, announced by GET /v1/info (section 3.6).
RECORD_BYTES = 8192
# Epochs are stored in a PositiveIntegerField: 2**31 - 1 at most on every database.
EPOCH_MAX = 2**31 - 1


def is_epoch(value: object) -> TypeGuard[int]:
    """A JSON integer from 1 to ``EPOCH_MAX``."""
    return _is_int(value) and 1 <= value <= EPOCH_MAX


class Forbidden(Rejected):
    """The record is well formed but may not follow the log: its signer is not allowed,
    its signature fails, or its place in the chain is wrong."""


def blake2b_32(data: bytes) -> bytes:
    """``crypto_generichash`` with a 32-byte output and no key."""
    return hashlib.blake2b(data, digest_size=32).digest()


def _is_int(value: object) -> TypeGuard[int]:
    # JSON integers only: 2.0 is refused, and so are true and false.
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass
class Record:
    payload: bytes
    sig: bytes
    fields: dict[str, Any]

    @property
    def n(self) -> int:
        n: int = self.fields["n"]
        return n

    @property
    def type(self) -> str:
        t: str = self.fields["type"]
        return t

    @classmethod
    def parse(cls, data: object) -> Record:
        """Reads ``{"payload", "sig"}``; raises :class:`Rejected` when it is not a record,
        :class:`TooLarge` when its payload is over ``RECORD_BYTES`` (checked before the
        payload is read as JSON)."""
        if not isinstance(data, dict):
            raise Rejected("record is not an object")
        payload = unb64(data.get("payload"), what="payload")
        if len(payload) > RECORD_BYTES:
            raise TooLarge("record", RECORD_BYTES)
        sig = unb64(data.get("sig"), length=64, what="sig")
        try:
            fields = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as error:
            raise Rejected("payload is not JSON") from error
        if not isinstance(fields, dict):
            raise Rejected("payload is not an object")
        if fields.get("v") != 1 or not _is_int(fields.get("v")):
            raise Rejected("record version")
        if (
            fields.get("type") not in TYPES
            or not _is_int(fields.get("n"))
            or not isinstance(fields.get("c"), str)
        ):
            raise Rejected("record shape")
        return cls(payload, sig, fields)

    def to_json(self) -> dict[str, str]:
        return {"payload": b64(self.payload), "sig": b64(self.sig)}


@dataclass
class Device:
    id: bytes
    sign_pk: bytes
    box_pk: bytes
    admin: bool = False
    last_seq: int | None = None

    @property
    def removed(self) -> bool:
        return self.last_seq is not None


def _device(value: object) -> Device:
    if not isinstance(value, dict):
        raise Rejected("record device")
    return Device(
        id=unb64(value.get("id"), length=16, what="device id"),
        sign_pk=unb64(value.get("sign_pk"), length=32, what="sign_pk"),
        box_pk=unb64(value.get("box_pk"), length=32, what="box_pk"),
    )


@dataclass
class State:
    """What a verified log says."""

    space: bytes
    devices: dict[bytes, Device] = field(default_factory=dict)
    recovery: Device | None = None
    epoch: int = 1
    length: int = 0
    last_hash: bytes | None = None
    purged: list[str] = field(default_factory=list)

    def device(self, device_id: bytes) -> Device | None:
        """A device of the log (removed or not), or the current recovery key."""
        if self.recovery is not None and self.recovery.id == device_id:
            return self.recovery
        return self.devices.get(device_id)

    def is_admin(self, device_id: bytes) -> bool:
        if self.recovery is not None and self.recovery.id == device_id:
            return True
        d = self.devices.get(device_id)
        return d is not None and not d.removed and d.admin

    def is_active(self, device_id: bytes) -> bool:
        """A device that may hold a token: in the log and not removed, or the current
        recovery key."""
        d = self.device(device_id)
        return d is not None and not d.removed


def _verify(record: Record, key: bytes) -> None:
    try:
        VerifyKey(key).verify(record.payload, record.sig)
    except BadSignatureError as error:
        raise Forbidden("record signature") from error


def apply(state: State, record: Record) -> None:
    """Checks ``record`` as the next one of ``state`` and applies it. Raises
    :class:`Rejected` (bad shape) or :class:`Forbidden`; ``state`` may then be partly
    changed, so the caller drops it."""
    f = record.fields
    if f.get("space") != b64(state.space):
        raise Forbidden("record of another space")
    if record.n != state.length:
        raise Forbidden("record n")
    if record.n == 0:
        if "prev" in f:
            raise Forbidden("record prev")
    else:
        prev = unb64(f.get("prev"), length=32, what="prev")
        if prev != state.last_hash:
            raise Forbidden("record prev")
    by = unb64(f.get("by"), length=16, what="by")
    rtype = record.type
    if (rtype == "genesis") != (record.n == 0):
        raise Forbidden("record type")
    if rtype == "genesis":
        device = _device(f.get("device"))
        recovery = _device(f.get("recovery"))
        if device.id != by or device.id == recovery.id:
            raise Forbidden("genesis signer")
        _verify(record, device.sign_pk)
        device.admin = True
        state.devices[device.id] = device
        state.recovery = recovery
    else:
        signer = state.device(by)
        if signer is None or signer.removed:
            raise Forbidden("record signer unknown")
        _verify(record, signer.sign_pk)
        admin = state.is_admin(by)
        if rtype != "remove" and not admin:
            raise Forbidden("signer is not an admin")
        if rtype == "add":
            device = _device(f.get("device"))
            member = f.get("member")
            if member is not None and not isinstance(member, str):
                raise Rejected("record member")
            if state.device(device.id) is not None:
                raise Forbidden("device already in the log")
            state.devices[device.id] = device
        elif rtype == "remove":
            target_id = unb64(f.get("device"), length=16, what="device")
            target = state.devices.get(target_id)
            if target is None or target.removed:
                raise Forbidden("remove of an unknown device")
            if not admin and target_id != by:
                raise Forbidden("signer is not an admin")
            last_seq = f.get("last_seq")
            if not _is_int(last_seq) or last_seq < 0:
                raise Rejected("record last_seq")
            target.last_seq = last_seq
        elif rtype == "epoch":
            epoch = f.get("epoch")
            if not is_epoch(epoch) or epoch != state.epoch + 1:
                raise Rejected("record epoch")
            unb64(f.get("kc"), length=32, what="kc")
            state.epoch = epoch
        elif rtype == "recovery":
            recovery = _device(f.get("recovery"))
            if state.device(recovery.id) is not None:
                raise Forbidden("device already in the log")
            state.recovery = recovery
        elif rtype == "admin":
            target_id = unb64(f.get("device"), length=16, what="device")
            target = state.devices.get(target_id)
            value = f.get("admin")
            if target is None or target.removed or not isinstance(value, bool):
                raise Rejected("record admin")
            target.admin = value
        elif rtype == "purge":
            home = f.get("home")
            if not isinstance(home, str) or not _UUID.match(home):
                raise Rejected("record home")
            if home not in state.purged:
                state.purged.append(home)
    state.length += 1
    state.last_hash = blake2b_32(record.payload)


def verify(space: bytes, records: list[Record]) -> State:
    """The state of the log ``records`` of ``space``, every record checked in order from
    ``n = 0``. Raises at the first record that is not valid."""
    state = State(space=space)
    for record in records:
        apply(state, record)
    if state.length == 0:
        raise Rejected("log is empty")
    return state
