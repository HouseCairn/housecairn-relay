# SPDX-License-Identifier: AGPL-3.0-only
"""Rate limits (protocol section 3.6, ADR 0005 of the mobile repository): requests an hour per
device, and per address on the routes without a token. DRF's throttling calls them and
answers 429; the counts are kept in the database, so that every process of the relay shares
them, one row per key and per hour."""

from __future__ import annotations

import math
from datetime import datetime, timedelta
from typing import Any

from django.db import IntegrityError, transaction
from django.db.models import F
from django.utils import timezone
from rest_framework.exceptions import Throttled
from rest_framework.request import Request
from rest_framework.throttling import BaseThrottle

from . import limits
from .auth import DeviceUser
from .models import Hits

WINDOW = timedelta(hours=1)
# Keys of the counts kept for a whole UTC day (invitations of a space), not an hour.
DAILY = "day:"


def _window(now: datetime) -> datetime:
    return now.replace(minute=0, second=0, microsecond=0)


def day_of(now: datetime) -> datetime:
    """The start of the UTC day of ``now``: the window of the daily counts."""
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def hit(key: str, now: datetime, window: datetime | None = None) -> int:
    """Counts one request of ``key`` in the hour of ``now`` (or in ``window``, the start of
    a longer period); returns the count of that window."""
    window = _window(now) if window is None else window
    with transaction.atomic():
        rows = Hits.objects.filter(key=key, window=window)
        if not rows.update(count=F("count") + 1):
            # The first request of the hour: the rows of the hours before go.
            Hits.objects.filter(key=key, window__lt=window).delete()
            try:
                with transaction.atomic():
                    Hits.objects.create(key=key, window=window, count=1)
            except IntegrityError:  # created by another request at the same time
                rows.update(count=F("count") + 1)
        return rows.values_list("count", flat=True).first() or 1


class RateLimited(Throttled):
    """429 ``rate_limited``, with the limit and the seconds until the next hour."""

    def __init__(self, wait: float, limit: int) -> None:
        super().__init__(wait=wait, detail="Too many requests; try again later.")
        self.limit = limit


class _HourlyThrottle(BaseThrottle):
    retry_after = 0.0

    def rate(self) -> int:  # pragma: no cover -- every subclass sets it
        raise NotImplementedError

    def key(self, request: Request, view: Any) -> str | None:  # pragma: no cover
        raise NotImplementedError

    def allow_request(self, request: Request, view: Any) -> bool:
        key = self.key(request, view)
        if key is None:
            return True
        now = timezone.now()
        count = hit(key, now)
        self.retry_after = (_window(now) + WINDOW - now).total_seconds()
        if count > self.rate():
            raise RateLimited(self.wait(), self.rate())
        return True

    def wait(self) -> float:
        return float(max(1, math.ceil(self.retry_after)))


class DeviceThrottle(_HourlyThrottle):
    """``RELAY_REQUESTS_PER_HOUR`` per device of a space."""

    def rate(self) -> int:
        return limits.requests_per_hour()

    def key(self, request: Request, view: Any) -> str | None:
        user: object = request.user
        if not isinstance(user, DeviceUser):
            return None
        return f"d:{user.space_id}:{user.device}"


class GatewayRelayThrottle(_HourlyThrottle):
    """``RELAY_GATEWAY_WAKES_PER_RELAY`` per address of a relay, on ``POST /v1/wake`` of a
    push gateway (ADR 0005). The limit per push token is counted by the view, once the body
    is read."""

    def rate(self) -> int:
        return limits.gateway_wakes_per_relay()

    def key(self, request: Request, view: Any) -> str | None:
        ident: object = self.get_ident(request)
        return "g:" + (ident if isinstance(ident, str) and ident else "-")[:60]


class AddressThrottle(_HourlyThrottle):
    """``RELAY_ANONYMOUS_REQUESTS_PER_HOUR`` per address, on the routes without a token. The
    address is DRF's ``get_ident`` (``REMOTE_ADDR``, or ``X-Forwarded-For`` behind
    ``RELAY_PROXIES`` proxies)."""

    def rate(self) -> int:
        return limits.anonymous_requests_per_hour()

    def key(self, request: Request, view: Any) -> str | None:
        ident: object = self.get_ident(request)
        return "a:" + (ident if isinstance(ident, str) and ident else "-")[:60]
