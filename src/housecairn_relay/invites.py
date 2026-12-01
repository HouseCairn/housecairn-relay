# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of section 3.4 of the protocol: invitations. The inviter registers
``proof = hash(32, key = secret, "hcclaim" || invite_id)`` (section 2.7); the joiner sends the
same proof with its sealed request; the inviter reads the request back. The relay compares
the two proofs, never sees the secret and never opens ``box``."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime, timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework.request import Request
from rest_framework.response import Response

from . import limits
from .errors import error
from .models import Invite, Space
from .throttling import DAILY, day_of, hit
from .views import PublicView, SpaceScopedView, _body, _refusal, caller, stored_state
from .wire import Rejected, TooLarge, b64, unb64

# Section 3.4: an invitation is valid 15 minutes at most. A claimed one stays readable by
# the inviter for the same time after the claim.
LIFETIME = timedelta(minutes=15)
PROOF = 32
NONCE = 24  # the XChaCha20-Poly1305 nonce of the joiner's request (section 2.7)
TAG = 16
# One answer for an invitation that is unknown, used, expired, or whose proof is wrong
# (section 3.4): the answer tells nothing of the invitation.
UNKNOWN = "Unknown, used or expired invitation."


def _invite_id(text: str) -> str | None:
    """The id of the route, canonical, or ``None`` when it is not 16 bytes of b64."""
    try:
        return b64(unb64(text, length=16, what="invite"))
    except Rejected:
        return None


def _expires(value: object, now: datetime) -> datetime:
    """``expires`` of the body, in Unix seconds, at most 15 minutes ahead; absent, 15
    minutes. The phone of lot 5b sends none (``lib/sync/family/family_space.dart``)."""
    latest = now + LIFETIME
    if value is None:
        return latest
    if not isinstance(value, int) or isinstance(value, bool):
        raise Rejected("expires is not an integer")
    if value <= int(now.timestamp()):
        raise Rejected("expires is in the past")
    if value > int(latest.timestamp()):
        raise Rejected("expires is more than 15 minutes ahead")
    return datetime.fromtimestamp(value, tz=UTC)


class InvitesView(SpaceScopedView):
    """``POST /v1/invites``, with the inviter's token: an admin of the space (section 2.7,
    the admin phone shows the QR code; only an admin may sign the ``add`` record)."""

    def post(self, request: Request) -> Response:
        user = caller(request)
        if user is None:  # pragma: no cover -- IsDevice refuses it first
            return error(401, "A token is needed.")
        now = timezone.now()
        try:
            body = _body(request)
            invite_id = b64(unb64(body.get("invite"), length=16, what="invite"))
            proof = unb64(body.get("proof"), length=PROOF, what="proof")
            expires = _expires(body.get("expires"), now)
        except Rejected as exc:
            return _refusal(exc)
        space = Space.objects.filter(id=user.space_id).first()
        if space is None:  # pragma: no cover -- deleted since the token was checked
            return error(403, "The token is not one of this space.")
        if not stored_state(space).is_admin(unb64(user.device, length=16)):
            return error(403, "Only an admin may invite.")
        try:
            with transaction.atomic():
                if Invite.objects.filter(id=invite_id).exists():
                    return error(409, "An invitation with this id exists.")
                count = hit(f"{DAILY}inv:{space.id}", now, day_of(now))
                if count > limits.invites_per_day():
                    wait = int((day_of(now) + timedelta(days=1) - now).total_seconds()) or 1
                    return error(
                        429,
                        "Too many invitations today for this space.",
                        limit=limits.invites_per_day(),
                        retry_after=wait,
                    )
                Invite.objects.create(
                    id=invite_id, space=space, inviter=user.device, proof=proof, expires=expires
                )
        except IntegrityError:  # the same id registered at the same time
            return error(409, "An invitation with this id exists.")
        return Response(status=201)


class InviteView(SpaceScopedView):
    """``GET`` and ``DELETE /v1/invites/{i}``: the inviter's device only. Another device, of
    this space or not, gets the same 404 as for an unknown invitation."""

    def _mine(self, request: Request, i: str) -> Invite | None:
        user = caller(request)
        invite_id = _invite_id(i)
        if user is None or invite_id is None:
            return None
        return Invite.objects.filter(
            id=invite_id,
            space_id=user.space_id,
            inviter=user.device,
            expires__gt=timezone.now(),
        ).first()

    def get(self, request: Request, i: str) -> Response:
        invite = self._mine(request, i)
        if invite is None:
            return error(404, UNKNOWN)
        if invite.claimed_at is None or invite.nonce is None or invite.box is None:
            return Response({"state": "waiting"})
        return Response(
            {
                "state": "claimed",
                "nonce": b64(bytes(invite.nonce)),
                "box": b64(bytes(invite.box)),
            }
        )

    def delete(self, request: Request, i: str) -> Response:
        invite = self._mine(request, i)
        if invite is None:
            return error(404, UNKNOWN)
        Invite.objects.filter(id=invite.id).delete()
        return Response(status=204)


class ClaimView(PublicView):
    """``POST /v1/invites/{i}/claim``, without a token, limited per address
    (``AddressThrottle``). One claim only: the claim is taken by one UPDATE whose condition
    is that no claim was made, so that of two claims at the same time one alone succeeds."""

    def post(self, request: Request, i: str) -> Response:
        invite_id = _invite_id(i)
        if invite_id is None:
            return error(404, UNKNOWN)
        try:
            body = _body(request)
            proof = unb64(body.get("proof"), length=PROOF, what="proof")
            nonce = unb64(body.get("nonce"), length=NONCE, what="nonce")
            box_text = body.get("box")
            # The b64 text of a box over the limit is refused before it is decoded.
            if isinstance(box_text, str) and len(box_text) > limits.invite_box_bytes() * 4 // 3 + 4:
                raise TooLarge("box", limits.invite_box_bytes())
            box = unb64(box_text, what="box")
            if len(box) > limits.invite_box_bytes():
                raise TooLarge("box", limits.invite_box_bytes())
            if len(box) <= TAG:
                raise Rejected("box is shorter than its tag")
        except Rejected as exc:
            return _refusal(exc)
        now = timezone.now()
        waiting = Invite.objects.filter(id=invite_id, claimed_at__isnull=True, expires__gt=now)
        invite = waiting.only("proof").first()
        if invite is None or not hmac.compare_digest(bytes(invite.proof), proof):
            return error(404, UNKNOWN)
        taken = waiting.update(claimed_at=now, nonce=nonce, box=box, expires=now + LIFETIME)
        if taken != 1:
            return error(404, UNKNOWN)
        return Response(status=202)
