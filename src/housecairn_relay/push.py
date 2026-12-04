# SPDX-License-Identifier: AGPL-3.0-only
"""Push wake-ups (protocol section 3.5, ADR 0005 of the mobile repository).

When a batch is accepted, the other devices of the space that registered a push token are
woken, at most once every ``RELAY_WAKE_INTERVAL`` seconds (20 minutes) per device. The
wake-up carries nothing: APNs ``{"aps": {"content-available": 1}}`` as a background
notification of priority 5, FCM a data message with no key, UnifiedPush a Web Push message
whose plaintext is empty (``webpush.py``). It never holds a space id, a count or a title.

Each device has one target: an APNs or FCM token, or the endpoint a UnifiedPush distributor
gave, with its encryption keys. The app chooses (UnifiedPush first on Android when the phone
has a distributor, FCM otherwise, APNs on iOS) and replaces its target when it changes.

APNs and FCM are woken directly when their credentials are set (an APNs token key, an FCM
service account), otherwise through ``RELAY_PUSH_GATEWAY`` when it is set, otherwise not at
all. UnifiedPush needs no credentials of the publisher: the relay signs with its own VAPID
key (``RELAY_VAPID_KEY_FILE``) and is never forwarded to a gateway. Wake-ups are sent by a
thread of the process after the batch is committed: the answer to the batch never waits for
them and never depends on them. A target that the push service refuses as gone is deleted.

A UnifiedPush endpoint is chosen by a phone, so its host may be any public host, slow or
mute. Its wake-ups have threads (and a DNS resolver) of their own, apart from APNs and FCM,
and at most ``RELAY_UNIFIEDPUSH_PER_HOST`` waiting or in flight per host and per address:
an endpoint that never answers delays neither APNs and FCM nor the other hosts. A device is
woken through UnifiedPush once per ``RELAY_WAKE_INTERVAL`` whatever target it registers or
removes in between, and a host receives at most ``RELAY_UNIFIEDPUSH_WAKES_PER_HOST`` wake-ups
within ``RELAY_UNIFIEDPUSH_HOST_WINDOW`` (sliding windows kept in the database, shared by
every process), and an address at most ``RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS`` within the
same window, whatever names lead to it: the relay cannot be made to flood a host or an
address of a phone's choosing.

A push token or endpoint is never written to a log nor given back in an answer; failures
are logged with the platform (and the endpoint's host) and the kind of error only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import httpx
import jwt
from django.conf import settings
from django.db import connection, transaction
from django.db.models import Q
from django.utils import timezone

from . import limits, webpush
from .models import PushToken, WakeSent
from .wire import Rejected, unb64

logger = logging.getLogger(__name__)

PLATFORMS = ("apns", "fcm", "unifiedpush")
# What a push gateway takes: the platforms that need the publisher's credentials.
GATEWAY_PLATFORMS = ("apns", "fcm")
TOKEN_MAX = 1024
NOT_PUBLIC = "endpoint is not an https URL of a public push server on port 443"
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
    """A device to wake: its platform, its push token (for UnifiedPush, the endpoint), the
    APNs environment, and for UnifiedPush the phone's encryption keys (RFC 8291, b64)."""

    platform: str
    token: str = ""
    sandbox: bool = False
    p256dh: str = ""
    auth: str = ""

    def __repr__(self) -> str:  # never the token, in a log or a traceback
        return f"Target({self.platform}, sandbox={self.sandbox})"

    @property
    def where(self) -> str:
        """The platform, and the endpoint's host for UnifiedPush: what a log line says."""
        if self.platform == "unifiedpush":
            return f"unifiedpush ({webpush.host_of(self.token)})"
        return self.platform


def parse_target(data: object, platforms: tuple[str, ...] = PLATFORMS) -> Target:
    """``{"platform", "token", "sandbox"}`` of ``PUT …/push`` and ``POST /v1/wake``, or
    ``{"platform": "unifiedpush", "endpoint", "keys": {"p256dh", "auth"}}`` (the form of a
    Web Push subscription). The refusal never repeats the token or the endpoint. The form
    only: the name of an endpoint is resolved by :func:`vet`."""
    if not isinstance(data, dict):
        raise Rejected("the body is not a JSON object")
    platform = data.get("platform")
    if not isinstance(platform, str) or platform not in platforms:
        raise Rejected(f"platform is not {', '.join(platforms[:-1])} or {platforms[-1]}")
    if platform == "unifiedpush":
        return _parse_unifiedpush(data)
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


def _parse_unifiedpush(data: dict[str, Any]) -> Target:
    endpoint = data.get("endpoint")
    try:
        webpush.parse_endpoint(endpoint)
    except webpush.Refused:
        raise Rejected(NOT_PUBLIC) from None
    assert isinstance(endpoint, str)  # noqa: S101 -- parse_endpoint took it, for mypy
    keys = data.get("keys")
    if not isinstance(keys, dict):
        raise Rejected("keys is not a JSON object")
    p256dh = unb64(keys.get("p256dh"), length=webpush.KEY_BYTES, what="keys.p256dh")
    if not webpush.is_p256_point(p256dh):
        raise Rejected("keys.p256dh is not a P-256 public key")
    unb64(keys.get("auth"), length=webpush.AUTH_BYTES, what="keys.auth")
    if not isinstance(data.get("sandbox", False), bool):
        raise Rejected("sandbox is not a boolean")
    return Target("unifiedpush", endpoint, False, keys["p256dh"], keys["auth"])


def vet(target: Target) -> None:
    """At registration, the name of a UnifiedPush endpoint must give public addresses only.
    A name that gives no answer now is taken: it is resolved and checked again before every
    wake-up, which alone decides where the relay connects."""
    if target.platform != "unifiedpush":
        return
    try:
        webpush.resolve(webpush.parse_endpoint(target.token))
    except webpush.Refused:
        raise Rejected(NOT_PUBLIC) from None
    except webpush.Unresolved:
        pass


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


class UnifiedPush:
    """A Web Push message to the endpoint (``webpush.py``): the name is resolved and vetted
    before each wake-up, the connection goes to the vetted address only. 2xx is delivered;
    404 and 410 (RFC 8030 section 7.3), or an endpoint that now leads to an address the
    relay may not reach, delete the target; anything else keeps it."""

    def __init__(self, vapid: webpush.Vapid) -> None:
        self.vapid = vapid
        self._client = httpx.Client(
            transport=transport if transport is not None else webpush.PublicTransport(),
            timeout=webpush.TIMEOUT,
            follow_redirects=False,
            trust_env=False,
        )

    def wake(self, target: Target) -> None:
        try:
            endpoint = webpush.parse_endpoint(target.token)
            address = webpush.resolve(endpoint, webpush.wake_resolver)
        except webpush.Refused:
            raise Gone from None
        except webpush.Unresolved:
            raise SendFailed("the endpoint's name did not resolve") from None
        body = webpush.encrypt(unb64(target.p256dh), unb64(target.auth))
        extensions = {} if address.compressed == endpoint.host else {"sni_hostname": endpoint.host}
        # Many names may lead to one address: at most a few wake-ups to it at once, and a
        # number an hour, counted on the address the exchange connects to.
        if not _addresses.take(address.compressed):
            raise SendFailed("too many wake-ups to this address at once")
        try:
            if not _address_allowed(address.compressed, timezone.now()):
                # One line, like the limit per host: the host alone, and no failure line after.
                logger.warning(
                    "UnifiedPush wake-ups to %s are over the limit of the address.", endpoint.host
                )
                return
            with (
                webpush.connecting_to(endpoint, address),
                self._client.stream(
                    "POST",
                    endpoint.url_at(address),
                    content=body,
                    headers=webpush.headers(self.vapid, endpoint),
                    extensions=extensions,
                ) as answer,
            ):  # the body of the answer is never read
                status = answer.status_code
        finally:
            _addresses.give(address.compressed)
        if 200 <= status < 300:
            return
        if status in (404, 410):
            raise Gone
        raise SendFailed(f"the push server answered {status}")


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
        "RELAY_VAPID_KEY_FILE",
        "RELAY_VAPID_SUBJECT",
    )
    return tuple(_setting(name) for name in names)


_cache: dict[tuple[str, ...], tuple[dict[str, Sender], dict[str, Sender]]] = {}
_cache_lock = threading.Lock()


def _build(config: tuple[str, ...]) -> tuple[dict[str, Sender], dict[str, Sender]]:
    mode, key_file, key_id, team_id, topic, fcm_file, gateway, vapid_file, subject = config
    direct: dict[str, Sender] = {}
    if vapid_file and mode != "gateway":  # a gateway wakes APNs and FCM only
        try:
            vapid = webpush.load_vapid(Path(vapid_file).read_text("ascii"), subject)
            direct["unifiedpush"] = UnifiedPush(vapid)
        except (OSError, ValueError, TypeError):  # never the message: it may quote the key
            logger.warning("UnifiedPush is off: the VAPID key file or subject cannot be used.")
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
        for platform in GATEWAY_PLATFORMS:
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


def vapid_public_key() -> str | None:
    """``vapid`` of ``GET /v1/info``: the relay's VAPID public key, which the app gives to
    its UnifiedPush distributor when it registers. ``None`` when UnifiedPush is off."""
    sender = senders().get("unifiedpush")
    return sender.vapid.public_b64 if isinstance(sender, UnifiedPush) else None


class _Slots:
    """Wake-ups of this process waiting or in flight, per key (a host, an address), at most
    ``limits.unifiedpush_per_host()`` each: a key that answers slowly holds that many
    threads, never more."""

    def __init__(self) -> None:
        self._held: dict[str, int] = {}
        self._lock = threading.Lock()

    def take(self, key: str) -> bool:
        with self._lock:
            held = self._held.get(key, 0)
            if held >= limits.unifiedpush_per_host():
                return False
            self._held[key] = held + 1
            return True

    def give(self, key: str) -> None:
        with self._lock:
            held = self._held.get(key, 0) - 1
            if held > 0:
                self._held[key] = held
            else:
                self._held.pop(key, None)


_hosts = _Slots()
_addresses = _Slots()

# APNs, FCM and the gateway: their hosts are fixed and answer quickly.
_executor: ThreadPoolExecutor | None = None
# UnifiedPush: hosts chosen by phones, which may never answer. Threads of their own, so
# that a slow endpoint never delays the wake-ups of APNs and FCM.
_unifiedpush: ThreadPoolExecutor | None = None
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


def run_unifiedpush(host: str, job: Callable[[], None]) -> bool:
    """Runs ``job``, the wake-up of one endpoint of ``host``, in a UnifiedPush thread of
    this process. ``False``, and nothing runs, when ``host`` already has
    ``RELAY_UNIFIEDPUSH_PER_HOST`` wake-ups waiting or in flight. Replaced by the tests."""
    global _unifiedpush
    if not _hosts.take(host):
        return False

    def job_of_host() -> None:
        try:
            _in_thread(job)
        finally:
            _hosts.give(host)

    with _executor_lock:
        if _unifiedpush is None:
            _unifiedpush = ThreadPoolExecutor(
                max_workers=limits.unifiedpush_threads(), thread_name_prefix="relay-unifiedpush"
            )
        _unifiedpush.submit(job_of_host)
    return True


def _key(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()


def _unifiedpush_allowed(host: str, space_id: str, device: str, now: datetime) -> bool:
    """The sliding windows of a UnifiedPush wake-up, shared by every process: one per device
    and ``RELAY_WAKE_INTERVAL``, whatever target the device registered or removed in
    between; ``RELAY_UNIFIEDPUSH_WAKES_PER_HOST`` per host and
    ``RELAY_UNIFIEDPUSH_HOST_WINDOW``. Counted when allowed."""
    of_host, of_device = _key("host", host), _key("device", space_id, device)
    window = timedelta(seconds=limits.unifiedpush_host_window())
    interval = timedelta(seconds=limits.wake_interval())
    WakeSent.objects.filter(key=of_host, at__lte=now - window).delete()
    WakeSent.objects.filter(key=of_device, at__lte=now - interval).delete()
    if WakeSent.objects.filter(key=of_device).exists():
        return False
    if WakeSent.objects.filter(key=of_host).count() >= limits.unifiedpush_wakes_per_host():
        logger.warning("UnifiedPush wake-ups to %s are over the limit of the host.", host)
        return False
    WakeSent.objects.bulk_create([WakeSent(key=of_host, at=now), WakeSent(key=of_device, at=now)])
    return True


def _address_allowed(address: str, now: datetime) -> bool:
    """The sliding window of the address a wake-up connects to, shared by every process:
    ``RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS`` per ``RELAY_UNIFIEDPUSH_HOST_WINDOW``. Many names
    (a wildcard record) lead to one address: the count is of the address, not of the name.
    Counted when allowed."""
    of_address = _key("address", address)
    window = timedelta(seconds=limits.unifiedpush_host_window())
    WakeSent.objects.filter(key=of_address, at__lte=now - window).delete()
    if WakeSent.objects.filter(key=of_address).count() >= limits.unifiedpush_wakes_per_address():
        return False
    WakeSent.objects.create(key=of_address, at=now)
    return True


def _send_unifiedpush(pk: int, target: Target) -> None:
    host = webpush.host_of(target.token)
    if not run_unifiedpush(host, lambda: deliver([(pk, target)])):
        logger.warning("A wake-up through %s was dropped: the host is busy.", target.where)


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
        .values_list("pk", "device", "platform", "token", "sandbox", "p256dh", "auth")
    )
    taken: list[tuple[int, Target]] = []
    for pk, device, platform, token, sandbox, p256dh, auth in rows:
        # A conditional update: of two batches at the same time, one alone takes it.
        if not PushToken.objects.filter(pk=pk).filter(due).update(last_wake=now):
            continue
        if platform == "unifiedpush" and not _unifiedpush_allowed(
            webpush.host_of(token), space_id, device, now
        ):
            continue
        taken.append((pk, Target(platform, token, sandbox, p256dh, auth)))
    if taken:
        transaction.on_commit(lambda: dispatch(taken))
    return len(taken)


def dispatch(items: list[tuple[int, Target]]) -> None:
    """Hands the wake-ups to their threads: one job for APNs, FCM and the gateway, one job
    per UnifiedPush endpoint, in threads of their own."""
    for pk, target in items:
        if target.platform == "unifiedpush":
            _send_unifiedpush(pk, target)
    others = [item for item in items if item[1].platform != "unifiedpush"]
    if others:
        run_later(lambda: deliver(others))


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
            logger.info("A push token refused by %s was deleted.", target.where)
        except Exception as exc:  # never the message: it may hold a URL with a token
            logger.warning("A wake-up through %s failed: %s.", target.where, type(exc).__name__)
