# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of sections 3.1 and 3.2 of the protocol. The relay stores and gives back signed
records and sealed envelopes; it verifies signatures and never decrypts anything."""

from __future__ import annotations

import hashlib
import re
import secrets
import struct
from typing import Any

from django.db import IntegrityError, transaction
from django.db.models import Sum
from django.utils import timezone
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from . import limits, membership, push, retention, storage
from .auth import (
    CHALLENGE_LIFETIME,
    TOKEN_LIFETIME,
    DeviceUser,
    auth_message,
    hash_token,
    new_token,
)
from .entitlement import access
from .errors import error
from .membership import RECORD_BYTES, Forbidden, is_epoch
from .models import (
    Blob,
    Challenge,
    Envelope,
    Invite,
    PushToken,
    Record,
    Snapshot,
    Space,
    Token,
)
from .throttling import AddressThrottle, DeviceThrottle
from .wire import Rejected, TooLarge, b64, unb64

# Limits this relay applies, announced by GET /v1/info (section 3.6).
LIMITS = {
    "record_bytes": RECORD_BYTES,
    "envelopes_per_request": 64,
}
ENVELOPE_CONTEXT = b"hckey1"
SEALED_KEY_BYTES = 32 + 48  # crypto_box_seal of a 32-byte epoch key
# The index of ?after=: digits only, at most 18 (below 2**63 on every database).
_INDEX = re.compile(r"[0-9]{1,18}")
# One answer for every refused authentication, whatever the cause (unknown or expired
# nonce, device not in the space, bad signature): the answer tells nothing of the space.
AUTH_FAILED = "Authentication failed."
RECOVERY_IN_USE = "This recovery key is the one of another space."


class PublicView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [AddressThrottle]


def _body(request: Request) -> dict[str, Any]:
    data = request.data
    if not isinstance(data, dict):
        raise Rejected("the body is not a JSON object")
    return data


def stored_state(space: Space) -> membership.State:
    """The state of the log stored for ``space``, verified again from ``n = 0``."""
    records = [
        membership.Record.parse({"payload": b64(bytes(r.payload)), "sig": b64(bytes(r.sig))})
        for r in space.records.order_by("n")
    ]
    return membership.verify(unb64(space.id, length=16, what="space"), records)


def _parse_envelope(data: object) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise Rejected("envelope is not an object")
    epoch = data.get("epoch")
    if not is_epoch(epoch):
        raise Rejected("envelope epoch")
    return {
        "epoch": epoch,
        "device": unb64(data.get("device"), length=16, what="envelope device"),
        "sealed": unb64(data.get("sealed"), length=SEALED_KEY_BYTES, what="envelope sealed"),
        "by": unb64(data.get("by"), length=16, what="envelope by"),
        "sig": unb64(data.get("sig"), length=64, what="envelope sig"),
    }


def _check_envelope(space: bytes, state: membership.State, env: dict[str, Any]) -> None:
    """Section 2.6: the signer is an admin of the log not removed, or the current recovery
    key, and the signature verifies against its key. The phones post envelopes as these two
    only (``lib/sync/family/family_space.dart`` of the mobile repository); which envelopes
    a phone trusts stays the phone's decision."""
    signer = state.device(env["by"])
    if signer is None or not state.is_admin(env["by"]):
        raise Forbidden("envelope signer is not an admin")
    message = (
        ENVELOPE_CONTEXT + space + struct.pack(">I", env["epoch"]) + env["device"] + env["sealed"]
    )
    try:
        VerifyKey(signer.sign_pk).verify(message, env["sig"])
    except BadSignatureError as exc:
        raise Forbidden("envelope signature") from exc


def _digest(env: dict[str, Any]) -> str:
    return hashlib.sha256(
        struct.pack(">I", env["epoch"]) + env["device"] + env["sealed"] + env["by"] + env["sig"]
    ).hexdigest()


def _store_envelopes(space: Space, state: membership.State, items: object) -> int:
    """Stores the envelopes ``items``, all checked first; one already stored, or twice in
    ``items``, is stored once. Returns the number of envelopes new to the relay."""
    if not isinstance(items, list):
        raise Rejected("envelopes is not a list")
    if len(items) > LIMITS["envelopes_per_request"]:
        raise Rejected("too many envelopes")
    space_bytes = unb64(space.id, length=16)
    parsed = [_parse_envelope(item) for item in items]
    for env in parsed:
        _check_envelope(space_bytes, state, env)
    unique = {_digest(env): env for env in parsed}
    known = set(
        Envelope.objects.filter(space=space, digest__in=list(unique)).values_list(
            "digest", flat=True
        )
    )
    _check_envelope_cap(space, [env for d, env in unique.items() if d not in known])
    new = [
        Envelope(
            space=space,
            epoch=env["epoch"],
            device=b64(env["device"]),
            sealed=env["sealed"],
            by=b64(env["by"]),
            sig=env["sig"],
            digest=digest,
        )
        for digest, env in unique.items()
        if digest not in known
    ]
    # A request posting the same envelope at the same time is not an error either.
    Envelope.objects.bulk_create(new, ignore_conflicts=True)
    return len(new)


def _check_envelope_cap(space: Space, new: list[dict[str, Any]]) -> None:
    """At most ``RELAY_ENVELOPES_PER_DEVICE_EPOCH`` envelopes per device and per epoch (a
    rotation stopped and run again seals new bytes each time)."""
    cap = limits.envelopes_per_device_epoch()
    adding: dict[tuple[str, int], int] = {}
    for env in new:
        slot = (b64(env["device"]), env["epoch"])
        adding[slot] = adding.get(slot, 0) + 1
    for (device, epoch), count in adding.items():
        stored = Envelope.objects.filter(space=space, device=device, epoch=epoch).count()
        if stored + count > cap:
            raise TooLarge("envelopes of a device for an epoch", cap, unit="envelopes")


def _refusal(exc: Rejected) -> Response:
    if isinstance(exc, TooLarge):
        return error(413, str(exc), limit=exc.limit)
    if isinstance(exc, Forbidden):
        return error(403, str(exc))
    return error(400, str(exc))


def _genesis_device(genesis: membership.Record) -> bytes:
    """The device that signed the genesis: the one creating the space."""
    device = genesis.fields.get("device")
    if not isinstance(device, dict):  # pragma: no cover -- verified with the genesis
        raise Rejected("genesis device")
    return unb64(device.get("id"), length=16, what="genesis device")


class InfoView(PublicView):
    throttle_classes = []

    def get(self, request: Request) -> Response:
        if push.gateway_mode():
            return Response(
                {
                    "protocols": [1],
                    "features": ["wake"],
                    "push": push.announced(),
                    "limits": limits.gateway_announced(),
                }
            )
        info: dict[str, Any] = {
            "protocols": [1],
            "features": [],
            "entitlement_required": access.required(),
            "push": push.announced(),
            "limits": {**LIMITS, **limits.announced()},
        }
        vapid = push.vapid_public_key()
        if vapid is not None:  # given by the app to its UnifiedPush distributor
            info["vapid"] = vapid
        return Response(info)


class SpacesView(PublicView):
    def post(self, request: Request) -> Response:
        try:
            body = _body(request)
            space_bytes = unb64(body.get("space"), length=16, what="space")
            genesis = membership.Record.parse(body.get("genesis"))
            state = membership.verify(space_bytes, [genesis])
            if state.recovery is None:  # pragma: no cover -- set by every valid genesis
                raise Rejected("genesis without a recovery key")
            space_id, recovery_id = b64(space_bytes), b64(state.recovery.id)
            target = None
            if body.get("push") is not None:  # section 3.1: optional
                target = push.parse_target(body["push"])
                push.vet(target)  # a DNS lookup: never inside the transaction
            with transaction.atomic():
                if Space.objects.filter(id=space_id).exists():
                    return error(409, "A space with this id exists.")
                if Space.objects.filter(recovery_id=recovery_id).exists():
                    return error(409, RECOVERY_IN_USE)
                space = Space.objects.create(
                    id=space_id, recovery_id=recovery_id, epoch=1, log_last=0
                )
                Record.objects.create(space=space, n=0, payload=genesis.payload, sig=genesis.sig)
                _store_envelopes(space, state, body.get("envelopes", []))
                if target is not None:
                    PushToken.objects.create(
                        space=space,
                        device=b64(_genesis_device(genesis)),
                        platform=target.platform,
                        token=target.token,
                        sandbox=target.sandbox,
                        p256dh=target.p256dh,
                        auth=target.auth,
                    )
        except IntegrityError:  # the same space or recovery key, created at the same time
            return error(409, "A space with this id or this recovery key exists.")
        except Rejected as exc:
            return _refusal(exc)
        return Response({"space": space_id}, status=201)


class ChallengeView(PublicView):
    def post(self, request: Request) -> Response:
        try:
            body = _body(request)
            space_bytes = unb64(body.get("space"), length=16, what="space")
            device = unb64(body.get("device"), length=16, what="device")
        except Rejected as exc:
            return _refusal(exc)
        space = Space.objects.filter(id=b64(space_bytes)).first()
        if space is None:
            return error(404, "Unknown space.")
        now = timezone.now()
        Challenge.objects.filter(expires__lte=now).delete()
        nonce = secrets.token_bytes(32)
        expires = now + CHALLENGE_LIFETIME
        with transaction.atomic():
            Challenge.objects.create(space=space, device=b64(device), nonce=nonce, expires=expires)
            # A device holds a few nonces at most: the oldest beyond them go.
            stale = Challenge.objects.filter(space=space, device=b64(device)).order_by("-id")[
                limits.challenges_per_device() :
            ]
            Challenge.objects.filter(id__in=list(stale.values_list("id", flat=True))).delete()
        return Response({"nonce": b64(nonce), "expires": int(expires.timestamp())})


class TokenView(PublicView):
    def post(self, request: Request) -> Response:
        try:
            body = _body(request)
            space_bytes = unb64(body.get("space"), length=16, what="space")
            device = unb64(body.get("device"), length=16, what="device")
            nonce = unb64(body.get("nonce"), length=32, what="nonce")
            sig = unb64(body.get("sig"), length=64, what="sig")
        except Rejected as exc:
            return _refusal(exc)
        space_id, device_id = b64(space_bytes), b64(device)
        # Used once, whatever the outcome, and taken in one DELETE: of two requests with
        # the same nonce, only the one whose DELETE removed the row goes on.
        used, _ = Challenge.objects.filter(
            space_id=space_id, device=device_id, nonce=nonce, expires__gt=timezone.now()
        ).delete()
        if used != 1:
            return error(401, AUTH_FAILED)
        space = Space.objects.filter(id=space_id).first()
        if space is None:  # pragma: no cover -- deleted between the DELETE and this read
            return error(401, AUTH_FAILED)
        state = stored_state(space)
        member = state.device(device)
        if member is None or member.removed:
            return error(401, AUTH_FAILED)
        try:
            VerifyKey(member.sign_pk).verify(auth_message(space_bytes, device, nonce), sig)
        except BadSignatureError:
            return error(401, AUTH_FAILED)
        token = new_token()
        Token.objects.filter(expires__lte=timezone.now()).delete()
        Token.objects.create(
            key_hash=hash_token(token),
            space=space,
            device=device_id,
            expires=timezone.now() + TOKEN_LIFETIME,
        )
        return Response({"token": token, "expires_in": int(TOKEN_LIFETIME.total_seconds())})


def usage(space: Space) -> int:
    """Bytes stored for ``space``: its batches, snapshots and blobs (section 3.3)."""
    total = 0
    for model in (space.batches, space.snapshots, space.blobs):
        total += model.aggregate(total=Sum("size"))["total"] or 0
    return total


def caller(request: Request) -> DeviceUser | None:
    """The device of the token, if any."""
    user: object = request.user
    return user if isinstance(user, DeviceUser) else None


class SpaceScopedView(APIView):
    """A route of one space: the token must be one of that space."""

    throttle_classes = [DeviceThrottle]

    def space(self, request: Request, s: str) -> Space | None:
        user = caller(request)
        if user is None or user.space_id != s:
            return None
        return Space.objects.filter(id=s).first()


class HeadView(SpaceScopedView):
    def get(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, "The token is not one of this space.")
        latest = retention.served(space)
        return Response(
            {
                "pos": space.pos,
                "log": space.log_last,
                "epoch": space.epoch,
                "snapshot_covers": latest.covers if latest else 0,
                "oldest_pos": space.oldest_pos,
                "usage": {"bytes": usage(space), "limit": limits.space_bytes()},
                "entitlement": access.head(space),
            }
        )


class LogView(SpaceScopedView):
    def get(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, "The token is not one of this space.")
        records = space.records.order_by("n")
        after = request.query_params.get("after")
        if after is not None:
            # isdigit() takes "²" and int() refuses more than 4300 digits: a pattern only.
            if not _INDEX.fullmatch(after):
                return error(400, "after is not an integer.")
            records = records.filter(n__gt=int(after))
        return Response(
            {
                "records": [
                    {"payload": b64(bytes(r.payload)), "sig": b64(bytes(r.sig))} for r in records
                ]
            }
        )

    def post(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, "The token is not one of this space.")
        try:
            record = membership.Record.parse(request.data)
            with transaction.atomic():
                locked = Space.objects.select_for_update().get(id=space.id)
                if record.n != locked.log_last + 1:
                    return error(409, "n is not the next index of the log.")
                state = stored_state(locked)
                previous_recovery = state.recovery
                membership.apply(state, record)
                if record.type == "add":
                    active = sum(1 for d in state.devices.values() if not d.removed)
                    if active > limits.devices_per_space():
                        raise TooLarge(
                            "devices of the space", limits.devices_per_space(), unit="devices"
                        )
                if state.recovery is None:  # pragma: no cover -- set by the genesis
                    raise Rejected("log without a recovery key")
                recovery_id = b64(state.recovery.id)
                if (
                    record.type == "recovery"
                    and Space.objects.filter(recovery_id=recovery_id).exclude(id=locked.id).exists()
                ):
                    return error(409, RECOVERY_IN_USE)
                Record.objects.create(
                    space=locked, n=record.n, payload=record.payload, sig=record.sig
                )
                locked.log_last = record.n
                locked.epoch = state.epoch
                locked.recovery_id = recovery_id
                locked.save(update_fields=["log_last", "epoch", "recovery_id"])
                # A removed device, or a replaced recovery key, keeps no token; a removed
                # device keeps no invitation and no push token either.
                if record.type == "remove":
                    Token.objects.filter(space=locked, device=record.fields["device"]).delete()
                    Invite.objects.filter(space=locked, inviter=record.fields["device"]).delete()
                    PushToken.objects.filter(space=locked, device=record.fields["device"]).delete()
                if record.type == "recovery" and previous_recovery is not None:
                    Token.objects.filter(space=locked, device=b64(previous_recovery.id)).delete()
        except IntegrityError:  # a record or a recovery key stored at the same time
            return error(409, "n is not the next index of the log, or the recovery key is used.")
        except Rejected as exc:
            return _refusal(exc)
        return Response(status=201)


class KeysView(SpaceScopedView):
    def get(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, "The token is not one of this space.")
        device = caller(request)
        envelopes = space.envelopes.filter(device=device.device if device else "").order_by("id")
        return Response(
            {
                "envelopes": [
                    {
                        "epoch": e.epoch,
                        "device": e.device,
                        "sealed": b64(bytes(e.sealed)),
                        "by": e.by,
                        "sig": b64(bytes(e.sig)),
                    }
                    for e in envelopes
                ]
            }
        )

    def post(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, "The token is not one of this space.")
        try:
            body = _body(request)
            with transaction.atomic():
                new = _store_envelopes(space, stored_state(space), body.get("envelopes"))
        except Rejected as exc:
            return _refusal(exc)
        # 200 when every envelope was already there: nothing was created.
        return Response(status=201 if new else 200)


class SpaceView(SpaceScopedView):
    def delete(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, "The token is not one of this space.")
        device = caller(request)
        state = stored_state(space)
        if device is None or not state.is_admin(unb64(device.device, length=16)):
            return error(403, "Only an admin may delete the space.")
        with transaction.atomic():
            files = [
                *Snapshot.objects.filter(space=space).values_list("file", flat=True),
                *Blob.objects.filter(space=space).values_list("file", flat=True),
            ]
            # Records, envelopes, batches, snapshots, blobs, nonces and tokens go with it
            # (on_delete=CASCADE); the files once the deletion is committed.
            space.delete()
            transaction.on_commit(lambda: storage.remove(files))
        return Response(status=204)


class RecoveryView(PublicView):
    def get(self, request: Request, device_id: str) -> Response:
        try:
            unb64(device_id, length=16, what="id")
        except Rejected:
            return error(404, "Unknown recovery key.")
        space = Space.objects.filter(recovery_id=device_id).only("id").first()
        if space is None:
            return error(404, "Unknown recovery key.")
        return Response({"space": space.id})
