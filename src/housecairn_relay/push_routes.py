# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of push (protocol section 3.5, push part): a device registers or removes its push
token; a push gateway takes wake-ups from relays without push credentials."""

from __future__ import annotations

import hashlib
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from . import limits, push
from .errors import error
from .models import PushToken
from .throttling import GatewayRelayThrottle, _window, hit
from .views import SpaceScopedView, _refusal, caller
from .wire import Rejected

NOT_OF_SPACE = "The token is not one of this space."


class PushView(SpaceScopedView):
    """``PUT`` and ``DELETE /v1/spaces/{s}/push``: the push token of the calling device."""

    def put(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        user = caller(request)
        if space is None or user is None:
            return error(403, NOT_OF_SPACE)
        try:
            target = push.parse_target(request.data)
            push.vet(target)  # a DNS lookup for an endpoint: before the transaction
        except Rejected as exc:
            return _refusal(exc)
        values: dict[str, object] = {
            "platform": target.platform,
            "token": target.token,
            "sandbox": target.sandbox,
            "p256dh": target.p256dh,
            "auth": target.auth,
        }
        # One target per device: a new one replaces the old wholly (keys included). When it
        # changes to another APNs or FCM token, the interval between two wake-ups starts
        # again for it. Never for a UnifiedPush endpoint: its host is chosen by the phone,
        # and a new endpoint at each request would let one device have the relay POST to a
        # host of its choosing at its request rate (push.py also keeps the interval of a
        # device across targets, and a limit per host).
        try:
            with transaction.atomic():
                old = (
                    PushToken.objects.select_for_update()
                    .filter(space=space, device=user.device)
                    .values_list("platform", "token")
                    .first()
                )
                if target.platform != "unifiedpush" and old != (target.platform, target.token):
                    values["last_wake"] = None
                PushToken.objects.update_or_create(space=space, device=user.device, defaults=values)
        except IntegrityError:  # pragma: no cover -- the same device, at the same time
            PushToken.objects.filter(space=space, device=user.device).update(**values)
        return Response(status=204)

    def delete(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        user = caller(request)
        if space is None or user is None:
            return error(403, NOT_OF_SPACE)
        PushToken.objects.filter(space=space, device=user.device).delete()
        return Response(status=204)


class WakeView(APIView):
    """``POST /v1/wake`` of a push gateway (``RELAY_MODE=gateway``): wakes one push token
    with the gateway's own credentials, keeps only the hourly rate-limit counts, answers 204
    without content (410 when the push service says the token is gone). Limited per address
    of a relay and per push token (ADR 0005); only a hash of the token is counted, for the
    hour."""

    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [GatewayRelayThrottle]

    def post(self, request: Request) -> Response:
        if not push.gateway_mode():  # pragma: no cover -- the route is not served then
            return error(404, "Not found.")
        try:  # APNs and FCM only: a UnifiedPush endpoint is woken by the relay itself
            target = push.parse_target(request.data, push.GATEWAY_PLATFORMS)
        except Rejected as exc:
            return _refusal(exc)
        now = timezone.now()
        key = "t:" + hashlib.sha256(f"{target.platform}:{target.token}".encode()).hexdigest()
        if hit(key, now) > limits.gateway_wakes_per_token():
            wait = int((_window(now) + timedelta(hours=1) - now).total_seconds()) or 1
            return error(
                429,
                "Too many wake-ups for this push token.",
                limit=limits.gateway_wakes_per_token(),
                retry_after=wait,
            )
        sender = push.direct_senders().get(target.platform)
        if sender is None:
            return error(404, "This gateway does not wake this platform.")
        try:
            sender.wake(target)
        except push.Gone:
            return error(410, "The push service refused this token.")
        except Exception:
            return error(503, "The push service did not take the wake-up.")
        return Response(status=204)
