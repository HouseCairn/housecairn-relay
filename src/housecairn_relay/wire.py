# SPDX-License-Identifier: AGPL-3.0-only
"""Conventions of section 1 of the protocol: binary values in JSON are base64url without
padding (``b64``); ids are 16 bytes."""

import base64
import binascii
import re

_B64 = re.compile(r"^[A-Za-z0-9_-]*$")


class Rejected(Exception):  # noqa: N818 -- a refusal, read as such by the views
    """A value of a request is not of the form the protocol gives."""


class TooLarge(Rejected):
    """A value of a request is over a limit of ``GET /v1/info`` (section 3.6: 413)."""

    def __init__(self, what: str, limit: int, unit: str = "bytes") -> None:
        super().__init__(f"{what} is over {limit} {unit}")
        self.limit = limit


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(text: object, *, length: int | None = None, what: str = "value") -> bytes:
    """Decodes ``b64`` strictly: no padding, no other alphabet, and the canonical form only
    (re-encoding gives the same text)."""
    if not isinstance(text, str) or not _B64.match(text):
        raise Rejected(f"{what} is not b64")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as error:
        raise Rejected(f"{what} is not b64") from error
    if b64(data) != text:
        raise Rejected(f"{what} is not b64")
    if length is not None and len(data) != length:
        raise Rejected(f"{what} is not {length} bytes")
    return data
