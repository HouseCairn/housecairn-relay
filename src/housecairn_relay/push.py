# SPDX-License-Identifier: AGPL-3.0-only
"""Push wake-ups (protocol section 3.5, ADR 0005 of the mobile repository).

When a batch is accepted, the other devices of the space that registered a push token are
woken, at most once every ``RELAY_WAKE_INTERVAL`` seconds (20 minutes) per device. The
wake-up carries nothing: APNs ``{"aps": {"content-available": 1}}`` as a background
notification of priority 5, FCM a data message with no key. It never holds a space id, a
count or a title.

Each platform is woken directly when its credentials are set (an APNs token key, an FCM
service account), otherwise through ``RELAY_PUSH_GATEWAY`` when it is set, otherwise not at
all. Wake-ups are sent by a thread of the process after the batch is committed: the answer
to the batch never waits for them and never depends on them. A token that APNs or FCM
refuses as gone is deleted.

A push token is never written to a log nor given back in an answer; failures are logged
with the platform and the kind of error only.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any, Protocol

import httpx
import jwt
from django.conf import settings
from django.db import connection, transaction
from django.db.models import Q
from django.utils import timezone

from . import limits
from .models import PushToken
from .wire import Rejected

logger = logging.getLogger(__name__)

PLATFORMS = ("apns", "fcm")
TOKEN_MAX = 1024
# An APNs device token is hexadecimal (Apple advises not to rely on its length); an FCM
# registration token is URL-safe text. Either goes into a URL or a JSON body: nothing else
# is taken.
_TOKEN = {
    "apns": re.compile(r"[0-9A-Fa-f]{16,1024}"),
    "fcm": re.compile(r"[A-Za-z0-9_:.\-]{16,1024}"),
}
APNS_PAYLOAD: dict[str, Any] = {"aps": {"content-available": 1}}
APNS_HOST = "https://api.push.apple.com"
APNS_SANDBOX_HOST = "https://api.sandbox.push.apple.com"
# Apple refuses a provider token older than one hour and more than one new one every
# 20 minutes.
APNS_JWT_LIFETIME = 40 * 60
FCM_HOST = "https://fcm.googleapis.com"
FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
TIMEOUT = 10.0

# Set by the tests to a fake server (httpx.MockTransport): no request leaves the process.
transport: httpx.BaseTransport | None = None


@dataclass(frozen=True)
class Target:
    """A device to wake: its platform, its push token and the APNs environment."""

    platform: str
    token: str = ""
    sandbox: bool = False

    def __repr__(self) -> str:  # never the token, in a log or a traceback
        return f"Target({self.platform}, sandbox={self.sandbox})"


def parse_target(data: object) -> Target:
    """``{"platform", "token", "sandbox"}`` of ``PUT …/push`` and ``POST /v1/wake``. The
    refusal never repeats the token."""
    if not isinstance(data, dict):
        raise Rejected("the body is not a JSON object")
    platform = data.get("platform")
    if not isinstance(platform, str) or platform not in PLATFORMS:
        raise Rejected("platform is not apns or fcm")
    token = data.get("token")
    if (
        not isinstance(token, str)
        or len(token) > TOKEN_MAX
        or not _TOKEN[platform].fullmatch(token)
    ):
        raise Rejected("token is not a push token of this platform")
    sandbox = data.get("sandbox", False)
    if not isinstance(sandbox, bool):
        raise Rejected("sandbox is not a boolean")
    return Target(platform, token, sandbox)


class Gone(Exception):  # noqa: N818 -- an answer of the push service, not a failure
    """The push service says the token is no longer valid: it is deleted."""


class SendFailed(Exception):  # noqa: N818 -- read as a refusal, as Gone
    """The wake-up was not accepted; the token is kept."""


class Sender(Protocol):
    def wake(self, target: Target) -> None: ...


def _client(*, http2: bool = False) -> httpx.Client:
    return httpx.Client(http2=http2, timeout=TIMEOUT, transport=transport, follow_redirects=False)


def _reason(answer: httpx.Response) -> str:
    try:
        body = answer.json()
    except ValueError:
        return ""
    return str(body.get("reason", "")) if isinstance(body, dict) else ""


class Apns:
    """APNs over HTTP/2, with a provider token signed ES256 by the publisher's key."""

    def __init__(self, key: str, key_id: str, team_id: str, topic: str) -> None:
        self.key, self.key_id, self.team_id, self.topic = key, key_id, team_id, topic
        self._jwt = ""
        self._jwt_at = 0.0
        self._lock = threading.Lock()
        self._client = _client(http2=True)

    def provider_token(self) -> str:
        with self._lock:
            now = time.time()
            if not self._jwt or now - self._jwt_at > APNS_JWT_LIFETIME:
                self._jwt = jwt.encode(
                    {"iss": self.team_id, "iat": int(now)},
                    self.key,
                    algorithm="ES256",
                    headers={"kid": self.key_id},
                )
                self._jwt_at = now
            return self._jwt

    def wake(self, target: Target) -> None:
        host = APNS_SANDBOX_HOST if target.sandbox else APNS_HOST
        answer = self._client.post(
            f"{host}/3/device/{target.token}",
            content=json.dumps(APNS_PAYLOAD, separators=(",", ":")).encode(),
            headers={
                "authorization": "bearer " + self.provider_token(),
                "apns-push-type": "background",
                "apns-priority": "5",
                "apns-topic": self.topic,
                "content-type": "application/json",
            },
        )
        if answer.status_code == 200:
            return
        reason = _reason(answer)
        if answer.status_code == 410 or reason in ("BadDeviceToken", "Unregistered"):
            raise Gone
        raise SendFailed(f"APNs answered {answer.status_code} {reason}".strip())


class Fcm:
    """FCM HTTP v1, with an OAuth 2.0 access token of the publisher's service account (a
    JWT signed RS256, exchanged at its ``token_uri``)."""

    def __init__(self, account: dict[str, Any]) -> None:
        self.email = str(account["client_email"])
        self.key = str(account["private_key"])
        self.token_uri = str(account.get("token_uri") or "https://oauth2.googleapis.com/token")
        self.project = str(account["project_id"])
        if not self.token_uri.startswith("https://"):
            raise ValueError("token_uri is not https")
        self._access = ""
        self._until = 0.0
        self._lock = threading.Lock()
        self._client = _client()

    def access_token(self) -> str:
        with self._lock:
            now = time.time()
            if self._access and now < self._until:
                return self._access
            assertion = jwt.encode(
                {
                    "iss": self.email,
                    "scope": FCM_SCOPE,
                    "aud": self.token_uri,
                    "iat": int(now),
                    "exp": int(now) + 3600,
                },
                self.key,
                algorithm="RS256",
            )
            answer = self._client.post(
                self.token_uri,
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": assertion,
                },
            )
            if answer.status_code != 200:
                raise SendFailed(f"the OAuth server answered {answer.status_code}")
            body = answer.json()
            access = body.get("access_token") if isinstance(body, dict) else None
            if not isinstance(access, str) or not access:
                raise SendFailed("the OAuth server gave no access token")
            lifetime = body.get("expires_in", 3600)
            lifetime = lifetime if isinstance(lifetime, int) else 3600
            self._access, self._until = access, now + max(lifetime - 60, 0)
            return access

    def wake(self, target: Target) -> None:
        answer = self._client.post(
            f"{FCM_HOST}/v1/projects/{self.project}/messages:send",
            json={"message": {"token": target.token, "data": {}}},
            headers={"authorization": "Bearer " + self.access_token()},
        )
        if answer.status_code == 200:
            return
        if answer.status_code == 404 or _fcm_unregistered(answer):
            raise Gone
        raise SendFailed(f"FCM answered {answer.status_code}")


def _fcm_unregistered(answer: httpx.Response) -> bool:
    try:
        body = answer.json()
    except ValueError:
        return False
    details = body.get("error", {}).get("details", []) if isinstance(body, dict) else []
    return isinstance(details, list) and any(
        isinstance(d, dict) and d.get("errorCode") == "UNREGISTERED" for d in details
    )


class Gateway:
    """A push gateway (``POST <gateway>/v1/wake``): 204 sent, 410 the token is gone."""

    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/") + "/v1/wake"
        self._client = _client()

    def wake(self, target: Target) -> None:
        answer = self._client.post(
            self.url,
            json={"platform": target.platform, "token": target.token, "sandbox": target.sandbox},
        )
        if answer.status_code == 204:
            return
        if answer.status_code == 410:
            raise Gone
        raise SendFailed(f"the gateway answered {answer.status_code}")


def _setting(name: str) -> str:
    value = getattr(settings, name, "")
    return value if isinstance(value, str) else ""


def _config() -> tuple[str, ...]:
    names = (
        "RELAY_MODE",
        "RELAY_APNS_KEY_FILE",
        "RELAY_APNS_KEY_ID",
        "RELAY_APNS_TEAM_ID",
        "RELAY_APNS_TOPIC",
        "RELAY_FCM_SERVICE_ACCOUNT_FILE",
        "RELAY_PUSH_GATEWAY",
    )
    return tuple(_setting(name) for name in names)


_cache: dict[tuple[str, ...], tuple[dict[str, Sender], dict[str, Sender]]] = {}
_cache_lock = threading.Lock()


def _build(config: tuple[str, ...]) -> tuple[dict[str, Sender], dict[str, Sender]]:
    mode, key_file, key_id, team_id, topic, fcm_file, gateway = config
    direct: dict[str, Sender] = {}
    if key_file and key_id and team_id and topic:
        try:
            direct["apns"] = Apns(Path(key_file).read_text("utf-8"), key_id, team_id, topic)
        except OSError:
            logger.warning("APNs is off: the key file cannot be read.")
    if fcm_file:
        try:
            direct["fcm"] = Fcm(json.loads(Path(fcm_file).read_text("utf-8")))
        except (OSError, ValueError, KeyError, TypeError):
            logger.warning("FCM is off: the service account file cannot be read.")
    used = dict(direct)
    if mode != "gateway" and gateway.startswith("https://"):
        forward = Gateway(gateway)
        for platform in PLATFORMS:
            used.setdefault(platform, forward)
    elif mode != "gateway" and gateway:
        logger.warning("The push gateway is off: RELAY_PUSH_GATEWAY is not https.")
    return direct, used


def _senders() -> tuple[dict[str, Sender], dict[str, Sender]]:
    config = _config()
    with _cache_lock:
        if config not in _cache:
            _cache.clear()
            _cache[config] = _build(config)
        return _cache[config]


def direct_senders() -> dict[str, Sender]:
    """The platforms this process wakes with its own credentials."""
    return _senders()[0]


def senders() -> dict[str, Sender]:
    """The platforms this relay wakes, directly or through the gateway."""
    return _senders()[1]


def gateway_mode() -> bool:
    return _setting("RELAY_MODE") == "gateway"


def announced() -> dict[str, bool]:
    """``push`` of ``GET /v1/info``."""
    table = direct_senders() if gateway_mode() else senders()
    return {platform: platform in table for platform in PLATFORMS}


_executor: ThreadPoolExecutor | None = None
_executor_lock = threading.Lock()


def _in_thread(job: Callable[[], None]) -> None:
    try:
        job()
    except Exception as exc:  # never the message: it may hold a URL with a token
        logger.warning("Wake-ups failed: %s.", type(exc).__name__)
    finally:
        connection.close()


def run_later(job: Callable[[], None]) -> None:
    """Runs ``job`` in a thread of this process, after the answer. Replaced by the tests."""
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="relay-push")
        _executor.submit(_in_thread, job)


def schedule(space_id: str, from_device: str) -> int:
    """Called in the transaction of an accepted batch of ``from_device``: marks the other
    devices of the space whose last wake-up is older than the interval, and sends their
    wake-ups once the batch is committed. Returns how many are due."""
    table = senders()
    if not table:
        return 0
    now = timezone.now()
    since = now - timedelta(seconds=limits.wake_interval())
    due = Q(last_wake__isnull=True) | Q(last_wake__lte=since)
    rows = list(
        PushToken.objects.filter(space_id=space_id, platform__in=list(table))
        .exclude(device=from_device)
        .filter(due)
        .values_list("pk", "platform", "token", "sandbox")
    )
    taken: list[tuple[int, Target]] = []
    for pk, platform, token, sandbox in rows:
        # A conditional update: of two batches at the same time, one alone takes it.
        if PushToken.objects.filter(pk=pk).filter(due).update(last_wake=now):
            taken.append((pk, Target(platform, token, sandbox)))
    if taken:
        transaction.on_commit(lambda: run_later(lambda: deliver(taken)))
    return len(taken)


def deliver(items: list[tuple[int, Target]]) -> None:
    table = senders()
    for pk, target in items:
        sender = table.get(target.platform)
        if sender is None:
            continue
        try:
            sender.wake(target)
        except Gone:
            PushToken.objects.filter(pk=pk, token=target.token).delete()
            logger.info("A push token refused by %s was deleted.", target.platform)
        except Exception as exc:  # never the message: it may hold a URL with a token
            logger.warning("A wake-up through %s failed: %s.", target.platform, type(exc).__name__)
