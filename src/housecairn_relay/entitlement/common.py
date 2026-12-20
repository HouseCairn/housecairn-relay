# SPDX-License-Identifier: AGPL-3.0-only
"""What the two stores give the relay once a purchase or a notification is verified."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from django.http import HttpRequest

from housecairn_relay.wire import Rejected

# The short reasons the relay logs with a refusal (docs/subscription.md): stable words, so
# that an operator can grep them, and never a value of the request.
MALFORMED = "malformed"
STORE_API_UNAVAILABLE = "store_api_unavailable"


class Unavailable(Exception):  # noqa: N818 -- the store did not answer: 503, to retry
    """The store could not be reached or answered an error of its own."""

    def __init__(self, detail: str, reason: str = STORE_API_UNAVAILABLE) -> None:
        super().__init__(detail)
        self.reason = reason


class Refused(Rejected):
    """A purchase or a notification the store's answer refuses (400), with its reason."""

    def __init__(self, detail: str, reason: str) -> None:
        super().__init__(detail)
        self.reason = reason


def reason(exc: Exception) -> str:
    """The reason logged for ``exc``: a :class:`Rejected` without one is a request that is
    not of the protocol's form."""
    value = getattr(exc, "reason", MALFORMED)
    return value if isinstance(value, str) else MALFORMED


@dataclass(frozen=True)
class Verified:
    """A purchase or a notification verified with its store."""

    store: str
    purchase: str  # SHA-256 of the original transaction id or of the purchase token
    product: str
    state: str
    expires: datetime | None
    # Google Play only: the SHA-256 of the token this purchase replaces (an upgrade, a
    # resubscription), so that the chain stays attached to its space.
    previous: str | None = None
    # App Store only: a purchase or a notification of Apple's Sandbox (App Review,
    # TestFlight), never of Production.
    sandbox: bool = False


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def read_json(request: HttpRequest, limit: int) -> dict[str, object]:
    """The JSON object of ``request``, ``limit`` bytes at most. Anything else, too large
    included, is a :class:`Rejected` (400): a purchase or a notification is small, and none
    of its bytes is ever given back or logged."""
    try:
        declared = int(request.META.get("CONTENT_LENGTH") or 0)
    except ValueError:
        declared = 0
    if declared > limit:
        raise Rejected(f"the body is over {limit} bytes")
    data = request.read(limit + 1)
    if len(data) > limit:
        raise Rejected(f"the body is over {limit} bytes")
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise Rejected("the body is not a JSON object") from exc
    if not isinstance(value, dict):
        raise Rejected("the body is not a JSON object")
    return value


def text(value: object, what: str, limit: int) -> str:
    """A string of printable ASCII, ``limit`` characters at most."""
    if (
        not isinstance(value, str)
        or not value
        or len(value) > limit
        or not value.isascii()
        or not value.isprintable()
    ):
        raise Rejected(f"{what} is not valid")
    return value
