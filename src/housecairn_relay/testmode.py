# SPDX-License-Identifier: AGPL-3.0-only
"""The test mode of the relay: UnifiedPush wake-ups to a push server of a test network.

A continuous integration that proves a real wake-up (relay, then a ntfy server in a
container, then the distributor of an emulator) needs the relay to reach that ntfy server
over plain HTTP, at a private address of the Docker network, on a port other than 443:
everything ``webpush.py`` refuses, rightly, on a relay others use (request forgery, SSRF).

Two settings open exactly that, and nothing more:

- ``RELAY_TEST_MODE``: ``true`` to allow the setting below. Never true by default.
- ``RELAY_TEST_PUSH_ORIGINS``: comma-separated origins, each written exactly
  ``scheme://host:port`` (``http`` or ``https``, a DNS name of one or more labels or an IP
  address, an explicit port, nothing after it). An endpoint whose origin is one of them may
  be HTTP, on that port, at any address its name gives. Every other endpoint is vetted as
  without the setting. Redirections, sizes, delays, the limits per host and per address
  and the content of a wake-up are the same for both.

The relay refuses to start (:func:`refusal`) when the origins are set without the test
mode, or when the test mode is set with a setting of a relay in production: push
credentials (APNs, FCM), a push gateway, the gateway mode, or a reverse proxy in front of
it (``RELAY_PROXIES``). ``manage.py check --deploy`` fails while either is set
(``checks.py``), and each process logs a warning at start (``apps.py``).

This module imports nothing of Django: the settings read it.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from urllib.parse import urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_ORIGIN = re.compile(r"[a-z]+://[^/?#@\s]+")

WITHOUT_MODE = (
    "RELAY_TEST_PUSH_ORIGINS is set without RELAY_TEST_MODE=true: it is a setting of tests, "
    "never of a relay others use."
)
WITH_PRODUCTION = (
    "RELAY_TEST_MODE=true with settings of a relay in production ({names}): the test mode "
    "is for a test network only."
)
WARNING = (
    "TEST MODE: UnifiedPush endpoints of %s are reached over HTTP, on the port of their origin, "
    "at private addresses. Never use it on a relay others use."
)


def key(scheme: str, host: str, port: int) -> str:
    """The origin ``scheme://host:port``, written as the settings keep it: lower case, an
    IPv6 address compressed and between brackets."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        name = host.lower()
    else:
        name = f"[{address.compressed}]" if address.version == 6 else address.compressed
    return f"{scheme.lower()}://{name}:{port}"


def _origin(text: str) -> str:
    if not _ORIGIN.fullmatch(text.lower()):
        raise ValueError
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    port = parts.port  # ValueError when out of range or not a number
    if scheme not in DEFAULT_PORTS or not host or "%" in host or port is None or port == 0:
        raise ValueError
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(_LABEL.fullmatch(label) for label in host.split(".")):
            raise ValueError from None
    return key(scheme, host, port)


def read_origins(text: str) -> tuple[str, ...]:
    """``RELAY_TEST_PUSH_ORIGINS``, each origin checked and written as :func:`key` does.
    ``ValueError`` naming the first entry that is not an exact origin."""
    origins: list[str] = []
    for entry in (part.strip() for part in text.split(",")):
        if not entry:
            continue
        try:
            origins.append(_origin(entry))
        except ValueError:
            raise ValueError(
                f"RELAY_TEST_PUSH_ORIGINS: {entry!r} is not an origin written "
                "scheme://host:port (http or https, an explicit port, nothing after it)."
            ) from None
    return tuple(dict.fromkeys(origins))


def production(settings: Mapping[str, object]) -> list[str]:
    """The settings of a relay in production that are set: push credentials, a push
    gateway, the gateway mode, a reverse proxy in front of the relay."""
    names = [
        "RELAY_APNS_KEY_FILE",
        "RELAY_APNS_KEY_ID",
        "RELAY_APNS_TEAM_ID",
        "RELAY_APNS_TOPIC",
        "RELAY_FCM_SERVICE_ACCOUNT_FILE",
        "RELAY_PUSH_GATEWAY",
    ]
    found = [name for name in names if settings.get(name)]
    if settings.get("RELAY_MODE") == "gateway":
        found.append("RELAY_MODE=gateway")
    proxies = settings.get("RELAY_PROXIES")
    if isinstance(proxies, int) and proxies > 0:
        found.append("RELAY_PROXIES")
    return found


def refusal(test_mode: bool, origins: Iterable[str], settings: Mapping[str, object]) -> str:
    """Why the relay must not start with these settings, or ``""``."""
    if not test_mode:
        return WITHOUT_MODE if tuple(origins) else ""
    found = production(settings)
    return WITH_PRODUCTION.format(names=", ".join(found)) if found else ""
