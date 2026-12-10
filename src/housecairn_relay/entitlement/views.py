# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of the subscription (protocol section 3.5):

- ``POST /v1/spaces/{s}/entitlement``: a phone of the space sends its purchase; 200
  ``{"state", "expires"}``, 400 when the purchase does not verify, 409 when it pays for
  another space. On a relay that does not require the subscription, 200 ``state: none``
  without reading the body: no store is called.
- ``POST /v1/stores/apple``: App Store Server Notifications V2.
- ``POST /v1/stores/google``: Real-time developer notifications, pushed by Cloud Pub/Sub.

The two store routes take no token of a space: Apple's signature, or Google's OIDC token,
is checked before anything is read or written. They answer 404 when the relay does not take
that store. A refusal never quotes the body.
"""

from __future__ import annotations

from django.utils import timezone
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from housecairn_relay.errors import error
from housecairn_relay.views import SpaceScopedView
from housecairn_relay.wire import Rejected

from . import access, apple, google, service
from .common import Unavailable, Verified, digest, read_json

ENTITLEMENT_BODY_MAX = 32 * 1024
NOT_OF_SPACE = "The token is not one of this space."
UNAVAILABLE = "The store could not be reached: try again later."
NOT_TAKEN = "This relay does not take this store."


class EntitlementView(SpaceScopedView):
    def post(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, NOT_OF_SPACE)
        if not access.required():
            return Response({"state": "none", "expires": None})
        now = timezone.now()
        acknowledge: object = None
        try:
            body = read_json(request._request, ENTITLEMENT_BODY_MAX)
            store = body.get("store")
            verified: Verified
            if store == apple.STORE and apple.ready():
                verified = apple.check_purchase(body.get("jws"), now)
            elif store == google.STORE and google.ready():
                verified, pending = google.check_purchase(
                    body.get("product"), body.get("token"), now
                )
                if pending and verified.state in access.OPEN_STATES:
                    acknowledge = body.get("token")
            else:
                raise Rejected("store is not one this relay takes")
            row = service.attach(space.id, verified, now)
        except Rejected as exc:
            return error(400, str(exc))
        except Unavailable:
            return error(503, UNAVAILABLE)
        except service.Conflict:
            return error(409, "This purchase pays for another space.")
        except service.SpaceGone:
            return error(403, NOT_OF_SPACE)
        if acknowledge is not None:
            google.acknowledge(acknowledge)
        return Response({"state": row.state, "expires": access.iso(row.expires)})


class StoreView(APIView):
    """A route the store calls: no token of a space, no rate limit per address (the stores
    call from a few addresses, and retry what is refused)."""

    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = []


class AppleNotificationView(StoreView):
    def post(self, request: Request) -> Response:
        if not access.required() or not apple.ready():
            return error(404, NOT_TAKEN)
        now = timezone.now()
        try:
            body = read_json(request._request, apple.NOTIFICATION_MAX)
            found = apple.notification(body.get("signedPayload"), now)
        except Rejected as exc:
            return error(400, str(exc))
        except Unavailable:
            return error(503, UNAVAILABLE)
        if found is not None:
            verified, signed_at = found
            service.apply(verified, signed_at)
        return Response(status=200)


class GoogleNotificationView(StoreView):
    def post(self, request: Request) -> Response:
        if not access.required() or not google.ready():
            return error(404, NOT_TAKEN)
        try:
            google.verify_push(request.META.get("HTTP_AUTHORIZATION"))
        except google.NoToken:
            return error(401, "The push has no OIDC token.")
        except google.BadToken:
            return error(403, "The OIDC token of the push does not verify.")
        except Unavailable:
            return error(503, UNAVAILABLE)
        now = timezone.now()
        try:
            body = read_json(request._request, google.NOTIFICATION_MAX)
            notification = google.parse_push(body)
            if notification is None:  # another package
                return Response(status=200)
            at = google.event_time(notification)
            about = google.notified_token(notification)
            if about is None:  # a test notification, or not a subscription
                return Response(status=200)
            token, refunded = about
        except Rejected as exc:
            return error(400, str(exc))
        row = service.known(google.STORE, digest(token))
        if row is None or at <= row.checked_at:  # unknown, or seen before
            return Response(status=200)
        if refunded:
            verified = Verified(google.STORE, row.purchase, row.product, "refunded", at)
        else:
            try:
                verified, _ = google.check_purchase(google.PRODUCT, token, now)
            except Rejected:  # no longer a purchase of the subscription: nothing to apply
                return Response(status=200)
            except Unavailable:
                return error(503, UNAVAILABLE)
        service.apply(verified, max(at, now))
        return Response(status=200)
