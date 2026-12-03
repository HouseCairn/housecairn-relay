# SPDX-License-Identifier: AGPL-3.0-only
"""UnifiedPush wake-ups (protocol section 3.5, ``webpush.py``): the endpoint a phone gives,
the Web Push message the relay sends to it, and every way the endpoint could make the relay
reach what it must not (SSRF). Push servers are fake (``httpx.MockTransport``) and names are
resolved by a fake resolver: no request and no DNS query leaves the process.

Private addresses are built from numbers, not written out: the repository is public and its
checks refuse a private address written in a file."""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import re
import secrets
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from io import StringIO
from pathlib import Path
from typing import Any

import httpcore
import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.core.management import CommandError, call_command
from django.utils import timezone
from rest_framework.test import APIClient

from conftest import (
    ADMIN,
    LOG,
    MEMBER,
    SPACE,
    VECTOR_RECOVERY,
    b64,
    create_space,
    genesis,
    login,
    make_batch,
)
from housecairn_relay import push, webpush
from housecairn_relay.models import PushToken, WakeSent

pytestmark = pytest.mark.django_db
S = b64(SPACE)
OCTETS = "application/octet-stream"
HOST = "push.example.net"
SECRET = "up" + secrets.token_urlsafe(24)  # the capability part of the endpoint
ENDPOINT = f"https://{HOST}/{SECRET}?up=1"
# Global unicast addresses, as a public push server has; nothing ever connects to them.
PUBLIC = "9.9.9.9"
PUBLIC6 = "2600::1"


def _v4(*octets: int) -> str:
    return str(ipaddress.IPv4Address(bytes(octets)))


# One address of each class the relay must never reach.
FORBIDDEN = {
    "loopback": "127.0.0.1",
    "loopback6": "::1",
    "private 10/8": _v4(10, 0, 0, 1),
    "private 172.16/12": _v4(172, 16, 0, 1),
    "private 192.168/16": _v4(192, 168, 1, 1),
    "shared 100.64/10": _v4(100, 64, 0, 1),
    "link local, cloud metadata": _v4(169, 254, 169, 254),
    "link local6": "fe80::1",
    "unique local (ULA), cloud metadata": "fd00:ec2::254",
    "unspecified": _v4(0, 0, 0, 0),
    "unspecified6": "::",
    "this network": _v4(0, 1, 2, 3),
    "documentation": _v4(192, 0, 2, 1),
    "benchmarking": _v4(198, 18, 0, 1),
    "multicast": _v4(224, 0, 0, 1),
    "multicast6": "ff02::1",
    "broadcast": _v4(255, 255, 255, 255),
    "reserved": _v4(240, 0, 0, 1),
    "IPv4-mapped loopback": "::ffff:127.0.0.1",
    "IPv4-mapped private": "::ffff:" + _v4(10, 1, 2, 3),
    "IPv4-mapped metadata": "::ffff:" + _v4(169, 254, 169, 254),
    "NAT64 of loopback": "64:ff9b::7f00:1",
    "6to4": "2002:909:909::1",
    "Teredo": "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    "documentation6": "2001:db8::1",
}


# --- Fakes ---------------------------------------------------------------------------------


@dataclass
class FakePush:
    """Every request the relay makes, and the answer to give."""

    seen: list[httpx.Request] = field(default_factory=list)
    answer: Callable[[httpx.Request], httpx.Response] = lambda _r: httpx.Response(201)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return self.answer(request)


@dataclass
class FakeDns:
    """The names the fake resolver knows; any other is NXDOMAIN."""

    table: dict[str, list[str]] = field(default_factory=dict)
    asked: list[str] = field(default_factory=list)

    def resolve(self, host: str) -> list[str]:
        self.asked.append(host)
        if host not in self.table:
            raise socket.gaierror(socket.EAI_NONAME, "unknown name")
        return self.table[host]


@pytest.fixture
def dns(monkeypatch: pytest.MonkeyPatch) -> FakeDns:
    fake = FakeDns({HOST: [PUBLIC]})
    monkeypatch.setattr(webpush, "resolver", fake.resolve)
    # Fresh resolvers: a lookup a test left hanging is never shared with the next test.
    monkeypatch.setattr(webpush, "registration_resolver", webpush.Resolver(4, "test-dns"))
    monkeypatch.setattr(webpush, "wake_resolver", webpush.Resolver(32, "test-dns-wake"))
    return fake


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch, dns: FakeDns) -> Iterator[FakePush]:
    fake = FakePush()
    monkeypatch.setattr(push, "transport", httpx.MockTransport(fake.handle))
    monkeypatch.setattr(push, "run_later", lambda job: job())
    monkeypatch.setattr(push, "run_unifiedpush", lambda _host, job: job() or True)
    push._cache.clear()
    yield fake
    push._cache.clear()


@pytest.fixture
def vapid(settings: Any, tmp_path: Path, server: FakePush) -> webpush.Vapid:
    """The relay's VAPID key, made for the test by the code the operator uses."""
    pem = webpush.new_vapid_pem()
    (tmp_path / "vapid.pem").write_text(pem)
    settings.RELAY_VAPID_KEY_FILE = str(tmp_path / "vapid.pem")
    settings.RELAY_VAPID_SUBJECT = "mailto:relay@example.com"
    push._cache.clear()
    return webpush.load_vapid(pem, "mailto:relay@example.com")


@dataclass
class PhoneKeys:
    """What a UnifiedPush connector makes for a registration (RFC 8291 section 2)."""

    key: ec.EllipticCurvePrivateKey = field(
        default_factory=lambda: ec.generate_private_key(ec.SECP256R1())
    )
    auth: bytes = field(default_factory=lambda: secrets.token_bytes(16))

    @property
    def public(self) -> bytes:
        return self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )

    def subscription(self, endpoint: str = ENDPOINT) -> dict[str, Any]:
        return {
            "platform": "unifiedpush",
            "endpoint": endpoint,
            "keys": {"p256dh": b64(self.public), "auth": b64(self.auth)},
        }

    def open(self, body: bytes) -> bytes:
        """Decrypts a push message as the phone's connector does (RFC 8291 section 3.4)."""
        salt, rs, idlen = body[:16], int.from_bytes(body[16:20]), body[20]
        as_public, record = body[21 : 21 + idlen], body[21 + idlen :]
        assert (rs, idlen) == (4096, 65)
        sender = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_public)
        shared = self.key.exchange(ec.ECDH(), sender)
        ikm = _hkdf(self.auth, shared, b"WebPush: info\x00" + self.public + as_public, 32)
        cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
        nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
        plain = AESGCM(cek).decrypt(nonce, record, None)
        assert plain.endswith(b"\x02")  # the padding delimiter of the last record
        return plain[:-1].rstrip(b"\x00")


def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _space(client: APIClient) -> tuple[APIClient, APIClient]:
    assert create_space(client).status_code == 201
    admin = login(client, ADMIN)
    assert admin.post(f"/v1/spaces/{S}/log", LOG[1], format="json").status_code == 201
    return admin, login(client, MEMBER)


def _register(device: APIClient, body: dict[str, Any], status: int = 204) -> Any:
    answer = device.put(f"/v1/spaces/{S}/push", body, format="json")
    assert answer.status_code == status, answer.content
    return answer


def _batch(member: APIClient, seq: int, capture: Callable[..., Any]) -> None:
    with capture(execute=True):
        answer = member.post(f"/v1/spaces/{S}/batches", make_batch(seq), content_type=OCTETS)
    assert answer.status_code == 201, answer.content


# --- The endpoint --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "host", "path"),
    [
        (ENDPOINT, HOST, f"/{SECRET}?up=1"),
        (f"HTTPS://Push.Example.NET:443/{SECRET}", HOST, f"/{SECRET}"),
        ("https://push.example.net", HOST, "/"),
        (f"https://{PUBLIC}/x", PUBLIC, "/x"),
        (f"https://[{PUBLIC6}]/x", PUBLIC6, "/x"),
    ],
)
def test_an_endpoint_is_taken(text: str, host: str, path: str) -> None:
    endpoint = webpush.parse_endpoint(text)
    assert (endpoint.host, endpoint.path) == (host, path)
    assert SECRET not in repr(endpoint)


@pytest.mark.parametrize(
    "text",
    [
        f"http://{HOST}/{SECRET}",
        f"ftp://{HOST}/{SECRET}",
        f"//{HOST}/{SECRET}",
        f"https:///{SECRET}",
        f"https://user:pass@{HOST}/{SECRET}",
        f"https://{HOST}@{PUBLIC}/{SECRET}",
        f"https://{HOST}:8443/{SECRET}",
        f"https://{HOST}:80/{SECRET}",
        f"https://{HOST}:0/{SECRET}",
        f"https://{HOST}:99999/{SECRET}",
        f"https://{HOST}/{SECRET}#fragment",
        f"https://{HOST}/{SECRET} x",
        f"https://{HOST}/\\{SECRET}",
        f"https://{HOST}/" + "a" * 1000,
        f"https://{HOST}/é",
        "https://localhost/x",
        "https://relay/x",
        "https://127.1/x",
        "https://0x7f.1/x",
        "https://2130706433/x",
        "https://017700000001/x",
        "https://push.example.123/x",
        "https://-bad-.example.net/x",
        *(f"https://[{a}]/x" if ":" in a else f"https://{a}/x" for a in FORBIDDEN.values()),
        "https://[fe80::1%25eth0]/x",
        12,
        None,
        ["https://push.example.net/x"],
    ],
)
def test_an_endpoint_is_refused(text: Any) -> None:
    with pytest.raises(webpush.Refused) as refused:
        webpush.parse_endpoint(text)
    assert SECRET not in str(refused.value)


@pytest.mark.parametrize("name", sorted(FORBIDDEN))
def test_every_forbidden_class_is_not_public(name: str) -> None:
    assert not webpush.is_public(ipaddress.ip_address(FORBIDDEN[name]))


@pytest.mark.parametrize("address", [PUBLIC, PUBLIC6, "::ffff:9.9.9.9", "64:ff9b::909:909"])
def test_public_addresses(address: str) -> None:
    assert webpush.is_public(ipaddress.ip_address(address))


@pytest.mark.parametrize("name", sorted(FORBIDDEN))
def test_a_name_that_resolves_to_a_forbidden_address_is_refused(dns: FakeDns, name: str) -> None:
    dns.table["evil.example.net"] = [FORBIDDEN[name]]
    with pytest.raises(webpush.Refused):
        webpush.resolve_public("evil.example.net")


def test_one_forbidden_address_among_public_ones_is_enough_to_refuse(dns: FakeDns) -> None:
    dns.table["mixed.example.net"] = [PUBLIC, PUBLIC6, FORBIDDEN["loopback"]]
    with pytest.raises(webpush.Refused):
        webpush.resolve_public("mixed.example.net")
    dns.table["mixed.example.net"] = [PUBLIC6, PUBLIC]
    assert str(webpush.resolve_public("mixed.example.net")) == PUBLIC6


def test_a_name_without_answer_is_unresolved(dns: FakeDns, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(webpush.Unresolved):
        webpush.resolve_public("nowhere.example.net")
    dns.table["empty.example.net"] = []
    with pytest.raises(webpush.Unresolved):
        webpush.resolve_public("empty.example.net")

    def slow(host: str) -> list[str]:
        time.sleep(0.5)
        return [PUBLIC]

    monkeypatch.setattr(webpush, "resolver", slow)
    monkeypatch.setattr(webpush, "DNS_TIMEOUT", 0.05)
    with pytest.raises(webpush.Unresolved):
        webpush.resolve_public(HOST)


def test_an_address_is_not_resolved(dns: FakeDns) -> None:
    assert str(webpush.resolve_public(PUBLIC)) == PUBLIC
    with pytest.raises(webpush.Refused):
        webpush.resolve_public("127.0.0.1")
    assert dns.asked == []


# --- RFC 8291 and RFC 8292 -----------------------------------------------------------------


def test_the_encryption_gives_the_vector_of_rfc_8291_appendix_a() -> None:
    def d(text: str) -> bytes:
        return _unb64(text.replace(" ", ""))

    body = webpush.encrypt(
        d(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcx"
            "aOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
        ),
        d("BTBZMqHH6r4Tts7J_aSIgg"),
        d("V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24"),
        salt=d("DGv6ra1nlYgDCS1FRnbzlw"),
        sender_secret=int.from_bytes(d("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")),
    )
    header = d(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z 9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml"
        "mlMoZIIgDll6e3vCYLocInmYWAmS6Tlz AC8wEqKK6PBru3jl7A8"
    )
    ciphertext = d(
        "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrd irN6GcG7sFz1y1sqLgVi1VhjVkHsUoEs bI_0LpXMuGvnzQ"
    )
    assert len(header) == 86
    assert body == header + ciphertext


def test_an_empty_wake_up_is_one_record_the_phone_opens() -> None:
    phone = PhoneKeys()
    body = webpush.encrypt(phone.public, phone.auth)
    assert len(body) == 86 + 1 + 16
    assert phone.open(body) == b""
    assert webpush.encrypt(phone.public, phone.auth) != body  # a new key and salt each time


@pytest.mark.parametrize(
    ("public", "auth"),
    [(b"\x04" + b"\x00" * 64, b"a" * 16), (b"\x02" + b"\x01" * 32, b"a" * 16), (None, b"a")],
)
def test_the_encryption_refuses_keys_that_are_not_of_rfc_8291(
    public: bytes | None, auth: bytes
) -> None:
    with pytest.raises(ValueError, match="RFC 8291"):
        webpush.encrypt(public if public is not None else PhoneKeys().public, auth)


def test_the_vapid_key_and_its_subject(tmp_path: Path) -> None:
    pem = webpush.new_vapid_pem()
    vapid = webpush.load_vapid(pem, "https://relay.example.com/contact")
    assert len(vapid.public_b64) == 87  # AND_3.1.0, Resources, "VAPID public key"
    assert vapid.public[0] == 4
    assert pem not in repr(vapid)
    with pytest.raises(ValueError, match="mailto"):
        webpush.load_vapid(pem, "relay@example.com")
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = other.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    with pytest.raises(ValueError, match="P-256"):
        webpush.load_vapid(rsa_pem)
    p384 = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(ValueError, match="P-256"):
        webpush.load_vapid(p384.decode())


def test_the_vapid_key_command(tmp_path: Path) -> None:
    out, err = StringIO(), StringIO()
    call_command("vapid_key", stdout=out, stderr=err)
    vapid = webpush.load_vapid(out.getvalue())
    assert vapid.public_b64 in err.getvalue()
    (tmp_path / "vapid.pem").write_text(out.getvalue())
    shown = StringIO()
    call_command("vapid_key", "--public", str(tmp_path / "vapid.pem"), stdout=shown)
    assert shown.getvalue().strip() == vapid.public_b64
    (tmp_path / "bad.pem").write_text("not a key")
    with pytest.raises(CommandError) as refused:
        call_command("vapid_key", "--public", str(tmp_path / "bad.pem"))
    assert "not a key" not in str(refused.value)


def test_a_bad_vapid_key_file_turns_unifiedpush_off(
    settings: Any, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "bad.pem").write_text("not a key")
    for path, subject in (
        (tmp_path / "bad.pem", ""),
        (tmp_path / "missing.pem", ""),
        (tmp_path / "bad.pem", "nobody"),
    ):
        settings.RELAY_VAPID_KEY_FILE = str(path)
        settings.RELAY_VAPID_SUBJECT = subject
        push._cache.clear()
        with caplog.at_level(logging.WARNING):
            assert push.announced()["unifiedpush"] is False
        assert push.vapid_public_key() is None
    assert "UnifiedPush is off" in caplog.text
    push._cache.clear()


# --- Registration --------------------------------------------------------------------------


def test_info_announces_unifiedpush_and_the_vapid_key(
    client: APIClient, settings: Any, server: FakePush, tmp_path: Path
) -> None:
    info = client.get("/v1/info").json()
    assert info["push"]["unifiedpush"] is False
    assert "vapid" not in info
    pem = webpush.new_vapid_pem()
    (tmp_path / "vapid.pem").write_text(pem)
    settings.RELAY_VAPID_KEY_FILE = str(tmp_path / "vapid.pem")
    info = client.get("/v1/info").json()
    assert info["push"] == {"apns": False, "fcm": False, "unifiedpush": True}
    assert info["vapid"] == webpush.load_vapid(pem).public_b64


def test_a_phone_registers_its_endpoint(client: APIClient, dns: FakeDns) -> None:
    admin, _ = _space(client)
    phone = PhoneKeys()
    _register(admin, phone.subscription())
    row = PushToken.objects.get()
    assert (row.platform, row.token, row.sandbox) == ("unifiedpush", ENDPOINT, False)
    assert (row.p256dh, row.auth) == (b64(phone.public), b64(phone.auth))
    assert dns.asked == [HOST]


@pytest.mark.parametrize("name", sorted(FORBIDDEN))
def test_an_endpoint_whose_name_resolves_to_a_forbidden_address_is_400(
    client: APIClient, dns: FakeDns, name: str
) -> None:
    dns.table[HOST] = [FORBIDDEN[name]]
    admin, _ = _space(client)
    answer = _register(admin, PhoneKeys().subscription(), 400)
    assert SECRET not in answer.content.decode()
    assert HOST not in answer.content.decode()
    assert not PushToken.objects.exists()


def test_an_endpoint_whose_name_does_not_resolve_now_is_taken(
    client: APIClient, dns: FakeDns
) -> None:
    """Checked again before every wake-up: a DNS failure at registration refuses nothing."""
    del dns.table[HOST]
    admin, _ = _space(client)
    _register(admin, PhoneKeys().subscription())
    assert PushToken.objects.get().platform == "unifiedpush"


def _bad_keys() -> list[dict[str, Any]]:
    good = PhoneKeys().subscription()
    keys = good["keys"]
    not_on_curve = b64(b"\x04" + b"\x01" * 64)
    return [
        {**good, "keys": None},
        {**good, "keys": [keys["p256dh"], keys["auth"]]},
        {**good, "keys": {"auth": keys["auth"]}},
        {**good, "keys": {"p256dh": keys["p256dh"]}},
        {**good, "keys": {**keys, "p256dh": not_on_curve}},
        {**good, "keys": {**keys, "p256dh": keys["p256dh"][:-4]}},
        {**good, "keys": {**keys, "p256dh": keys["p256dh"] + "="}},
        {**good, "keys": {**keys, "auth": b64(b"a" * 15)}},
        {**good, "keys": {**keys, "auth": 16}},
        {**good, "sandbox": "no"},
        {**good, "endpoint": None},
        {**good, "endpoint": ENDPOINT.replace("https", "http")},
        {"platform": "unifiedpush", "token": ENDPOINT},
    ]


@pytest.mark.parametrize("body", _bad_keys())
def test_a_bad_subscription_is_400_and_not_repeated(
    client: APIClient, dns: FakeDns, body: dict[str, Any]
) -> None:
    admin, _ = _space(client)
    answer = _register(admin, body, 400)
    assert SECRET not in answer.content.decode()
    assert not PushToken.objects.exists()


def test_the_space_is_created_with_an_endpoint(client: APIClient, dns: FakeDns) -> None:
    phone = PhoneKeys()
    body = {"space": S, "genesis": LOG[0], "envelopes": [], "push": phone.subscription()}
    assert client.post("/v1/spaces", body, format="json").status_code == 201
    row = PushToken.objects.get()
    assert (row.device, row.platform, row.p256dh) == (
        b64(ADMIN.id),
        "unifiedpush",
        b64(phone.public),
    )


def test_a_space_with_a_forbidden_endpoint_is_not_created(client: APIClient, dns: FakeDns) -> None:
    dns.table[HOST] = [FORBIDDEN["link local, cloud metadata"]]
    new = secrets.token_bytes(16)
    body = {
        "space": b64(new),
        "genesis": genesis(new, ADMIN, VECTOR_RECOVERY),
        "push": PhoneKeys().subscription(),
    }
    assert client.post("/v1/spaces", body, format="json").status_code == 400
    assert not PushToken.objects.exists()
    assert client.get(f"/v1/recovery/{VECTOR_RECOVERY['id']}").status_code == 404


def test_one_target_per_device_replaced_wholly(client: APIClient, dns: FakeDns) -> None:
    """FCM, then a distributor, then another distributor, then FCM again: one row, with
    the keys of the current target only. The interval starts again for a new FCM token,
    never for an endpoint: its host is chosen by the phone."""
    admin, _ = _space(client)
    fcm = {"platform": "fcm", "token": "fcm-" + secrets.token_urlsafe(40)}
    _register(admin, fcm)
    woken = timezone.now()
    PushToken.objects.update(last_wake=woken)
    first, second = PhoneKeys(), PhoneKeys()
    _register(admin, first.subscription())
    row = PushToken.objects.get()
    assert (row.platform, row.p256dh, row.last_wake) == ("unifiedpush", b64(first.public), woken)
    _register(admin, first.subscription())  # the same again (each start of the app)
    assert PushToken.objects.get().last_wake == woken
    dns.table["ntfy.example.org"] = [PUBLIC6]
    _register(admin, second.subscription(f"https://ntfy.example.org/{SECRET}"))
    row = PushToken.objects.get()
    assert (row.token, row.auth, row.last_wake) == (
        f"https://ntfy.example.org/{SECRET}",
        b64(second.auth),
        woken,
    )
    _register(admin, fcm)
    row = PushToken.objects.get()
    assert (row.platform, row.token, row.p256dh, row.auth) == ("fcm", fcm["token"], "", "")
    assert row.last_wake is None  # another platform: the interval starts again


# --- Wake-ups ------------------------------------------------------------------------------


def test_a_batch_wakes_the_endpoint_with_an_empty_encrypted_message(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    phone = PhoneKeys()
    _register(admin, phone.subscription())
    _batch(member, 1, django_capture_on_commit_callbacks)
    [sent] = server.seen
    # To the vetted address, with the name for Host, TLS server name and certificate.
    assert str(sent.url) == f"https://{PUBLIC}/{SECRET}?up=1"
    assert sent.headers["host"] == HOST
    assert sent.extensions["sni_hostname"] == HOST
    assert sent.method == "POST"
    assert sent.headers["ttl"] == "3600"
    assert sent.headers["urgency"] == "normal"
    assert sent.headers["topic"] == "wake"
    assert sent.headers["content-encoding"] == "aes128gcm"
    assert sent.headers["content-type"] == "application/octet-stream"
    # The body: one record, which the phone opens to nothing.
    assert len(sent.content) == 103
    assert phone.open(sent.content) == b""
    # Nothing of the space, and not the keys of the phone.
    for secret in (S, b64(ADMIN.id), b64(MEMBER.id), b64(phone.auth)):
        assert secret not in sent.content.decode("latin-1")
        assert secret not in str(sent.url)
        assert secret not in str(sent.headers)


def test_the_vapid_header_is_a_valid_rfc_8292_signature(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription())
    _batch(member, 1, django_capture_on_commit_callbacks)
    [sent] = server.seen
    scheme, _, params = sent.headers["authorization"].partition(" ")
    assert scheme == "vapid"
    fields = dict(part.strip().split("=", 1) for part in params.split(","))
    assert fields["k"] == vapid.public_b64
    # Verified with the public key the header gives, as the push server does.
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _unb64(fields["k"]))
    claims = jwt.decode(fields["t"], public, algorithms=["ES256"], audience=f"https://{HOST}")
    assert claims["sub"] == "mailto:relay@example.com"
    assert time.time() < claims["exp"] <= time.time() + 24 * 3600
    assert jwt.get_unverified_header(fields["t"]) == {"alg": "ES256", "typ": "JWT"}
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(fields["t"], other, algorithms=["ES256"], audience=f"https://{HOST}")


def test_an_ipv6_endpoint_is_woken_without_a_server_name(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    dns: FakeDns,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription(f"https://[{PUBLIC6}]/{SECRET}"))
    _batch(member, 1, django_capture_on_commit_callbacks)
    [sent] = server.seen
    assert str(sent.url) == f"https://[{PUBLIC6}]/{SECRET}"
    assert sent.headers["host"] == f"[{PUBLIC6}]"
    assert "sni_hostname" not in sent.extensions
    assert dns.asked == []


@pytest.mark.parametrize("name", ["loopback", "private 10/8", "link local, cloud metadata"])
def test_dns_rebinding_between_registration_and_wake_up_reaches_nothing(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    dns: FakeDns,
    django_capture_on_commit_callbacks: Any,
    caplog: pytest.LogCaptureFixture,
    name: str,
) -> None:
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription())  # public when registered
    dns.table[HOST] = [FORBIDDEN[name]]  # elsewhere when woken
    with caplog.at_level(logging.DEBUG):
        _batch(member, 1, django_capture_on_commit_callbacks)
    assert server.seen == []
    assert not PushToken.objects.exists()  # an endpoint that leads inside is dropped
    assert f"unifiedpush ({HOST})" in caplog.text
    assert SECRET not in caplog.text


def test_a_name_that_does_not_resolve_when_woken_keeps_the_target(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    dns: FakeDns,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription())
    del dns.table[HOST]
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert server.seen == []
    assert PushToken.objects.exists()


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirection_is_not_followed(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    django_capture_on_commit_callbacks: Any,
    status: int,
) -> None:
    server.answer = lambda _r: httpx.Response(status, headers={"location": "https://127.0.0.1/"})
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription())
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert len(server.seen) == 1
    assert PushToken.objects.exists()


@pytest.mark.parametrize(
    ("status", "kept"),
    [
        (201, True),
        (200, True),
        (202, True),
        (404, False),
        (410, False),
        (400, True),
        (413, True),
        (429, True),
        (500, True),
        (503, True),
    ],
)
def test_404_and_410_drop_the_target(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    django_capture_on_commit_callbacks: Any,
    status: int,
    kept: bool,
) -> None:
    server.answer = lambda _r: httpx.Response(status, text="x" * 100)
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription())
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert len(server.seen) == 1
    assert PushToken.objects.exists() is kept


def test_the_logs_hold_the_host_and_never_the_endpoint(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    django_capture_on_commit_callbacks: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Delivered, refused, failed, gone: the host may be logged, the URL never (it is the
    capability), nor the keys."""
    phone = PhoneKeys()
    admin, member = _space(client)

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}", request=request)

    with caplog.at_level(logging.DEBUG):
        for seq, answer in enumerate(
            [
                lambda _r: httpx.Response(201),
                down,
                lambda _r: httpx.Response(500),
                lambda _r: httpx.Response(410),
            ],
            start=1,
        ):
            _register(admin, phone.subscription())
            PushToken.objects.update(last_wake=None)
            WakeSent.objects.all().delete()
            server.answer = answer
            _batch(member, seq, django_capture_on_commit_callbacks)
    assert len(server.seen) == 4
    assert not PushToken.objects.exists()
    assert "ConnectError" in caplog.text
    assert f"unifiedpush ({HOST})" in caplog.text
    for secret in (SECRET, b64(phone.auth), b64(phone.public)):
        assert secret not in caplog.text


def test_the_interval_applies_to_unifiedpush(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription())
    for seq in range(1, 4):
        _batch(member, seq, django_capture_on_commit_callbacks)
    assert len(server.seen) == 1
    PushToken.objects.update(last_wake=timezone.now() - timedelta(minutes=21))
    WakeSent.objects.update(at=timezone.now() - timedelta(minutes=21))
    _batch(member, 4, django_capture_on_commit_callbacks)
    assert len(server.seen) == 2


def test_without_a_vapid_key_no_endpoint_is_woken(
    client: APIClient,
    settings: Any,
    server: FakePush,
    django_capture_on_commit_callbacks: Any,
) -> None:
    """Not forwarded to a push gateway either: the gateway wakes APNs and FCM only."""
    settings.RELAY_PUSH_GATEWAY = "https://gateway.example.com"
    push._cache.clear()
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription())
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert server.seen == []
    assert push.announced() == {"apns": True, "fcm": True, "unifiedpush": False}


def test_a_gateway_never_takes_unifiedpush(
    client: APIClient, settings: Any, server: FakePush, vapid: webpush.Vapid
) -> None:
    settings.RELAY_MODE = "gateway"
    settings.ROOT_URLCONF = "tests.gateway_urlconf"
    push._cache.clear()
    assert client.get("/v1/info").json()["push"]["unifiedpush"] is False
    answer = client.post(
        "/v1/wake", PhoneKeys().subscription(), format="json", REMOTE_ADDR="192.0.2.1"
    )
    assert answer.status_code == 400
    assert SECRET not in answer.content.decode()
    assert server.seen == []


# --- The transport: the address actually connected -----------------------------------------


class FakeSocket:
    def __init__(self, peer: str) -> None:
        self.peer = peer

    def getpeername(self) -> tuple[str, int]:
        return (self.peer, 443)


class FakeStream(httpcore.NetworkStream):
    """A connection that answers one HTTP/1.1 request with ``answer``."""

    def __init__(self, peer: str, answer: bytes) -> None:
        self.peer, self.answer = peer, answer
        self.written = b""
        self.server_hostname: str | None = None
        self.closed = False
        self.timeouts: list[float | None] = []

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        self.timeouts.append(timeout)
        data, self.answer = self.answer[:max_bytes], self.answer[max_bytes:]
        return data

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.written += buffer

    def close(self) -> None:
        self.closed = True

    def start_tls(
        self, ssl_context: Any, server_hostname: str | None = None, timeout: float | None = None
    ) -> httpcore.NetworkStream:
        self.server_hostname = server_hostname
        return self

    def get_extra_info(self, info: str) -> Any:
        return FakeSocket(self.peer) if info == "socket" else None


class FakeBackend(httpcore.NetworkBackend):
    def __init__(self, peer: str = PUBLIC, answer: bytes = b"") -> None:
        self.peer = peer
        self.answer = answer or b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"
        self.connected: list[tuple[str, int]] = []
        self.streams: list[FakeStream] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        self.connected.append((host, port))
        stream = FakeStream(self.peer, self.answer)
        self.streams.append(stream)
        return stream


def _client(backend: httpcore.NetworkBackend) -> httpx.Client:
    return httpx.Client(
        transport=webpush.PublicTransport(webpush.PublicBackend(backend)),
        follow_redirects=False,
        trust_env=False,
    )


def test_the_transport_connects_to_the_vetted_address_with_the_name_for_tls() -> None:
    backend = FakeBackend()
    with _client(backend) as client:
        answer = client.post(
            f"https://{PUBLIC}/{SECRET}",
            content=b"x",
            headers={"host": HOST},
            extensions={"sni_hostname": HOST},
        )
    assert answer.status_code == 201
    assert backend.connected == [(PUBLIC, 443)]
    [stream] = backend.streams
    assert stream.server_hostname == HOST
    assert stream.written.startswith(f"POST /{SECRET} HTTP/1.1\r\n".encode())
    assert f"\r\nhost: {HOST}\r\n".encode() in stream.written.lower()
    assert PUBLIC.encode() not in stream.written  # the address is only where to connect


@pytest.mark.parametrize(
    "url",
    [
        f"https://{HOST}/x",  # a name: never resolved by the transport itself
        "https://127.0.0.1/x",
        f"https://{_v4(10, 0, 0, 1)}/x",
        f"https://{_v4(169, 254, 169, 254)}/x",
        "https://[::1]/x",
        "https://[::ffff:127.0.0.1]/x",
        f"https://{PUBLIC}:8443/x",
        f"http://{PUBLIC}/x",
    ],
)
def test_the_transport_refuses_before_connecting(url: str) -> None:
    backend = FakeBackend()
    with _client(backend) as client, pytest.raises(httpx.ConnectError):
        client.post(url, content=b"x")
    assert backend.connected == []


def test_the_transport_checks_the_connected_socket() -> None:
    backend = FakeBackend(peer="127.0.0.1")
    with _client(backend) as client, pytest.raises(httpx.ConnectError):
        client.post(f"https://{PUBLIC}/x", content=b"x")
    assert backend.connected == [(PUBLIC, 443)]
    assert backend.streams[0].closed


def test_the_transport_follows_no_redirection_and_reads_no_body() -> None:
    backend = FakeBackend(
        answer=b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://127.0.0.1/\r\n"
        b"Content-Length: 1000000\r\n\r\n" + b"x" * 10
    )
    with _client(backend) as client, client.stream("POST", f"https://{PUBLIC}/x") as answer:
        assert answer.status_code == 307
    assert backend.connected == [(PUBLIC, 443)]


def test_the_transport_refuses_a_unix_socket() -> None:
    with pytest.raises(httpcore.ConnectError):
        webpush.PublicBackend(FakeBackend()).connect_unix_socket("/run/x.sock")


def test_the_whole_exchange_has_a_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1000.0]
    monkeypatch.setattr(webpush, "clock", lambda: now[0])
    stream = webpush.PublicBackend(FakeBackend()).connect_tcp(PUBLIC, 443, timeout=5)
    stream.write(b"x", timeout=5)
    now[0] += webpush.DEADLINE - 2
    stream.read(10, timeout=5)  # waits at most what is left: 2 s, not 5
    inner = stream._inner  # type: ignore[attr-defined]
    assert inner.timeouts[-1] == pytest.approx(2)
    tls = stream.start_tls(ssl.create_default_context(), HOST, timeout=5)
    now[0] += 3
    with pytest.raises(httpcore.ReadTimeout):
        tls.read(10, timeout=5)
    with pytest.raises(httpcore.WriteTimeout):
        stream.write(b"x", timeout=5)
    with pytest.raises(httpcore.ConnectTimeout):
        stream.start_tls(ssl.create_default_context(), HOST, timeout=5)
    assert stream.get_extra_info("socket").getpeername() == (PUBLIC, 443)
    stream.close()
    assert inner.closed


def test_the_real_sender_uses_the_public_transport(settings: Any, tmp_path: Path) -> None:
    """Without the tests' fake transport, the sender is built on PublicTransport."""
    (tmp_path / "vapid.pem").write_text(webpush.new_vapid_pem())
    settings.RELAY_VAPID_KEY_FILE = str(tmp_path / "vapid.pem")
    push._cache.clear()
    try:
        sender = push.senders()["unifiedpush"]
        assert isinstance(sender, push.UnifiedPush)
        assert isinstance(sender._client._transport, webpush.PublicTransport)
        assert sender._client.follow_redirects is False
        assert sender._client.trust_env is False
    finally:
        push._cache.clear()


def test_the_endpoint_is_never_in_the_body_of_an_answer(client: APIClient, dns: FakeDns) -> None:
    admin, _ = _space(client)
    _register(admin, PhoneKeys().subscription())
    for path in (f"/v1/spaces/{S}/head", "/v1/info", f"/v1/spaces/{S}/log?after=0"):
        assert SECRET not in admin.get(path).content.decode()
    target = push.parse_target(PhoneKeys().subscription())
    assert SECRET not in repr(target)
    assert SECRET not in json.dumps(target.where)


# --- Limits: no flood of a host, and a mute endpoint delays nobody -------------------------


def test_a_device_is_woken_once_per_interval_whatever_target_it_gives(
    client: APIClient,
    server: FakePush,
    vapid: webpush.Vapid,
    dns: FakeDns,
    django_capture_on_commit_callbacks: Any,
) -> None:
    """A new endpoint, a removal then a registration, or a detour through an FCM token,
    before each batch: the device is still woken once per interval, whatever the host."""
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription())
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert len(server.seen) == 1
    seq = 2
    for i in range(3):
        endpoint = f"https://h{i}.example.net/{SECRET}"
        dns.table[f"h{i}.example.net"] = [PUBLIC]
        _register(admin, PhoneKeys().subscription(endpoint))
        _batch(member, seq, django_capture_on_commit_callbacks)
        assert admin.delete(f"/v1/spaces/{S}/push").status_code == 204
        _register(admin, PhoneKeys().subscription(endpoint))
        _batch(member, seq + 1, django_capture_on_commit_callbacks)
        _register(admin, {"platform": "fcm", "token": "fcm-" + secrets.token_urlsafe(40)})
        _register(admin, PhoneKeys().subscription(endpoint))
        _batch(member, seq + 2, django_capture_on_commit_callbacks)
        seq += 3
    assert len(server.seen) == 1
    # Once the interval has passed, the current endpoint is woken.
    PushToken.objects.update(last_wake=timezone.now() - timedelta(minutes=21))
    WakeSent.objects.update(at=timezone.now() - timedelta(minutes=21))
    _batch(member, seq, django_capture_on_commit_callbacks)
    assert [r.headers["host"] for r in server.seen] == [HOST, "h2.example.net"]


def test_a_host_takes_at_most_its_limit_in_a_sliding_window(settings: Any) -> None:
    settings.RELAY_UNIFIEDPUSH_WAKES_PER_HOST = 3
    settings.RELAY_UNIFIEDPUSH_HOST_WINDOW = 3600
    t0 = timezone.now()

    def allowed(host: str, device: str, after: timedelta) -> bool:
        return push._unifiedpush_allowed(host, S, device, t0 + after)

    minute = timedelta(minutes=1)
    assert [allowed(HOST, f"d{i}", i * minute) for i in range(5)] == [True] * 3 + [False] * 2
    assert allowed("other.example.net", "d9", 5 * minute)  # another host has its own count
    # Sliding: the first wake-up leaves the window an hour after it, not at a round hour.
    assert not allowed(HOST, "d5", 59 * minute)
    assert allowed(HOST, "d6", 60 * minute + timedelta(seconds=1))
    assert not allowed(HOST, "d7", 60 * minute + timedelta(seconds=2))
    # Neither a host nor a device is kept in clear: a SHA-256, in hexadecimal.
    assert allowed("other.example.net", "phone-x", 6 * minute)
    for key in WakeSent.objects.values_list("key", flat=True):
        assert re.fullmatch(r"[0-9a-f]{64}", key)


def test_a_host_over_its_limit_is_not_woken(
    client: APIClient,
    settings: Any,
    server: FakePush,
    vapid: webpush.Vapid,
    django_capture_on_commit_callbacks: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings.RELAY_UNIFIEDPUSH_WAKES_PER_HOST = 0
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription())
    with caplog.at_level(logging.WARNING):
        _batch(member, 1, django_capture_on_commit_callbacks)
    assert server.seen == []
    assert PushToken.objects.exists()  # kept: woken again once the host is under its limit
    assert f"to {HOST} are over the limit of the host" in caplog.text
    assert SECRET not in caplog.text


def test_fifty_names_for_one_address_are_held_to_the_limit_of_the_address(
    settings: Any,
    server: FakePush,
    vapid: webpush.Vapid,
    dns: FakeDns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A wildcard record: every name is new, so the limit per host never bites; the limit
    per address does, counted on the address the exchange connects to."""
    settings.RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS = 5
    items = []
    for i in range(50):
        name = f"w{i}.example.net"
        dns.table[name] = [PUBLIC]
        items.append((i, _up(f"https://{name}/{SECRET}")))
    with caplog.at_level(logging.WARNING):
        push.deliver(items)
    assert len(server.seen) == 5
    assert {str(r.url).split("/")[2] for r in server.seen} == {PUBLIC}
    assert caplog.text.count("are over the limit of the address") == 45
    assert caplog.text.count("UnifiedPush wake-ups to w") == 45
    assert "SendFailed" not in caplog.text
    assert "unifiedpush (" not in caplog.text
    assert "UnifiedPush wake-ups to w49.example.net are over the limit of the address." in (
        caplog.text
    )
    assert SECRET not in caplog.text
    # Another address has its own count, and the window slides.
    dns.table["other.example.net"] = ["9.9.9.10"]
    push.deliver([(99, _up(f"https://other.example.net/{SECRET}"))])
    assert len(server.seen) == 6
    WakeSent.objects.update(at=timezone.now() - timedelta(hours=1, seconds=1))
    push.deliver(items[:1])
    assert len(server.seen) == 7
    for key in WakeSent.objects.values_list("key", flat=True):
        assert re.fullmatch(r"[0-9a-f]{64}", key)


def test_the_counts_of_wake_ups_are_pruned(settings: Any) -> None:
    from housecairn_relay.retention import prune

    now = timezone.now()
    WakeSent.objects.create(key="a" * 64, at=now - timedelta(hours=2))
    WakeSent.objects.create(key="b" * 64, at=now - timedelta(minutes=30))
    prune(now)
    assert list(WakeSent.objects.values_list("key", flat=True)) == ["b" * 64]


@pytest.fixture
def threads(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real threads of push.py, fresh for the test."""
    monkeypatch.setattr(push, "_executor", None)
    monkeypatch.setattr(push, "_unifiedpush", None)
    monkeypatch.setattr(push, "_hosts", push._Slots())
    monkeypatch.setattr(push, "_addresses", push._Slots())


def test_a_busy_host_gets_no_more_threads(settings: Any, threads: None) -> None:
    settings.RELAY_UNIFIEDPUSH_PER_HOST = 2
    release, names = threading.Event(), []

    def mute() -> None:
        names.append(threading.current_thread().name)
        release.wait(timeout=10)

    try:
        assert push.run_unifiedpush("mute.example.net", mute)
        assert push.run_unifiedpush("mute.example.net", mute)
        assert not push.run_unifiedpush("mute.example.net", mute)  # dropped, not queued
        other = threading.Event()
        assert push.run_unifiedpush(HOST, other.set)
        assert other.wait(timeout=2)
    finally:
        release.set()
    assert all(name.startswith("relay-unifiedpush") for name in names)
    deadline = time.monotonic() + 5
    while not push._hosts.take("mute.example.net"):  # free again once they are done
        assert time.monotonic() < deadline
        time.sleep(0.01)


def _wake_setup(
    settings: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    answer: Callable[[httpx.Request], httpx.Response],
    resolve: Callable[[str], list[str]],
) -> None:
    """UnifiedPush and APNs on, the push servers and the DNS faked, the threads real."""
    (tmp_path / "vapid.pem").write_text(webpush.new_vapid_pem())
    settings.RELAY_VAPID_KEY_FILE = str(tmp_path / "vapid.pem")
    apns_pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (tmp_path / "key.p8").write_bytes(apns_pem)
    settings.RELAY_APNS_KEY_FILE = str(tmp_path / "key.p8")
    settings.RELAY_APNS_KEY_ID = "KEYID12345"
    settings.RELAY_APNS_TEAM_ID = "TEAMID1234"
    settings.RELAY_APNS_TOPIC = "app.example.housecairn"
    monkeypatch.setattr(push, "transport", httpx.MockTransport(answer))
    # The count per address lives in the database, which a test's own thread cannot see
    # (its transaction is not committed): it has its own test, without threads.
    monkeypatch.setattr(push, "_address_allowed", lambda _address, _now: True)
    monkeypatch.setattr(webpush, "resolver", resolve)
    monkeypatch.setattr(webpush, "wake_resolver", webpush.Resolver(32, "test-dns-wake"))
    push._cache.clear()


def _up(endpoint: str) -> push.Target:
    phone = PhoneKeys()
    return push.Target("unifiedpush", endpoint, False, b64(phone.public), b64(phone.auth))


APPLE = "api.push.apple.com"


def test_mute_endpoints_never_delay_apns(
    settings: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, threads: None
) -> None:
    """The measure of the review: four endpoints that never answer, then an APNs wake-up.
    The APNs wake-up leaves at once, while the four still hang."""
    release, hanging = threading.Event(), threading.Semaphore(0)
    sent: dict[str, float] = {}

    def answer(request: httpx.Request) -> httpx.Response:
        host = request.headers["host"]
        if host.startswith("mute-"):
            hanging.release()
            release.wait(timeout=15)
            return httpx.Response(201)
        sent[host] = time.monotonic()
        return httpx.Response(200)

    def resolve(host: str) -> list[str]:  # four hosts, four addresses
        return [f"9.9.9.{10 + int(host[5])}"]

    _wake_setup(settings, tmp_path, monkeypatch, answer, resolve)
    mute = [_up(f"https://mute-{i}.example.net/{SECRET}") for i in range(4)]
    try:
        push.dispatch([(i, target) for i, target in enumerate(mute)])
        for _ in mute:  # the four are in flight, each holding a thread
            assert hanging.acquire(timeout=5)
        start = time.monotonic()
        push.dispatch([(9, push.Target("apns", secrets.token_hex(32)))])
        deadline = start + 5
        while APPLE not in sent:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert sent[APPLE] - start < 1.0  # not the 10 s of a mute endpoint
        assert not release.is_set()  # the mute ones still hang
    finally:
        release.set()
        push._cache.clear()


def test_a_mute_address_takes_no_more_threads_under_other_names(
    settings: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    threads: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Many names may lead to one address: the limit holds per address as well as per host,
    and a wake-up beyond it is dropped at once, never queued."""
    release, hanging = threading.Event(), threading.Semaphore(0)
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["host"])
        hanging.release()
        release.wait(timeout=15)
        return httpx.Response(201)

    _wake_setup(settings, tmp_path, monkeypatch, answer, lambda _host: [PUBLIC])
    settings.RELAY_UNIFIEDPUSH_PER_HOST = 1
    try:
        with caplog.at_level(logging.WARNING):
            push.dispatch([(1, _up(f"https://mute.example.net/{SECRET}"))])
            assert hanging.acquire(timeout=5)
            push.dispatch([(2, _up(f"https://mute.example.net/{SECRET}"))])  # the same host
            push.dispatch([(3, _up(f"https://alias.example.net/{SECRET}"))])  # same address
            deadline = time.monotonic() + 5
            while "unifiedpush (alias.example.net) failed: SendFailed" not in caplog.text:
                assert time.monotonic() < deadline
                time.sleep(0.01)
        assert "through unifiedpush (mute.example.net) was dropped" in caplog.text
        assert seen == ["mute.example.net"]
        assert SECRET not in caplog.text
    finally:
        release.set()
        push._cache.clear()


def test_names_that_never_resolve_do_not_fail_the_others(
    settings: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, threads: None
) -> None:
    """Four names whose lookup hangs, then an endpoint whose name resolves: it is woken at
    once, not refused as unresolved; and a name that hangs holds one lookup, not more."""
    release = threading.Event()
    sent: dict[str, float] = {}
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent[request.headers["host"]] = time.monotonic()
        return httpx.Response(201)

    def resolve(host: str) -> list[str]:
        asked.append(host)
        if host.startswith("dark-"):
            release.wait(timeout=15)
        return [PUBLIC]

    _wake_setup(settings, tmp_path, monkeypatch, answer, resolve)
    dark = [_up(f"https://dark-{i}.example.net/{SECRET}") for i in range(4)]
    try:
        push.dispatch([(i, target) for i, target in enumerate(dark)])
        deadline = time.monotonic() + 5
        while len(asked) < 4:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        start = time.monotonic()
        push.dispatch([(9, _up(ENDPOINT))])
        while HOST not in sent:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert sent[HOST] - start < 1.0  # not the 3 s of a lookup that hangs
        # The same names again: they wait for the lookups in flight, and ask for no more.
        monkeypatch.setattr(webpush, "DNS_TIMEOUT", 0.2)
        for name in ("dark-0.example.net", "dark-1.example.net"):
            with pytest.raises(webpush.Unresolved):
                webpush.resolve_public(name, webpush.wake_resolver)
        assert sorted(asked) == sorted([f"dark-{i}.example.net" for i in range(4)] + [HOST])
    finally:
        release.set()
        push._cache.clear()


# --- The test mode: the push server of a test network (testmode.py) ------------------------

LAB_HOST = "ntfy"
LAB_ORIGIN = "http://ntfy:80"
LAB_ENDPOINT = f"http://{LAB_HOST}/{SECRET}?up=1"
# The address Docker gives the ntfy container of a test network, and another container's.
LAB_ADDRESS = _v4(172, 18, 0, 2)
LAB_OTHER = _v4(172, 18, 0, 3)


@pytest.fixture
def lab(settings: Any, dns: FakeDns) -> FakeDns:
    """RELAY_TEST_MODE on, with the one origin of the test network's ntfy server."""
    settings.RELAY_TEST_MODE = True
    settings.RELAY_TEST_PUSH_ORIGINS = (LAB_ORIGIN,)
    dns.table[LAB_HOST] = [LAB_ADDRESS]
    dns.table["other"] = [LAB_OTHER]
    dns.table["relay"] = [LAB_OTHER]
    return dns


@pytest.mark.parametrize(
    ("text", "path"),
    [
        (LAB_ENDPOINT, f"/{SECRET}?up=1"),
        (f"HTTP://NTFY:80/{SECRET}", f"/{SECRET}"),
        ("http://ntfy:80", "/"),
    ],
)
def test_an_endpoint_of_a_listed_origin_is_taken(lab: FakeDns, text: str, path: str) -> None:
    endpoint = webpush.parse_endpoint(text)
    assert (endpoint.host, endpoint.path, endpoint.scheme, endpoint.port) == (
        LAB_HOST,
        path,
        "http",
        80,
    )
    assert endpoint.test
    assert SECRET not in repr(endpoint)
    assert webpush.resolve(endpoint) == ipaddress.ip_address(LAB_ADDRESS)


@pytest.mark.parametrize(
    "text",
    [
        f"http://ntfy:8080/{SECRET}",  # another port of the same host
        f"https://ntfy/{SECRET}",  # another scheme
        f"https://ntfy:80/{SECRET}",
        f"http://other/{SECRET}",  # another host of the test network
        f"http://other:80/{SECRET}",
        f"http://relay:8000/{SECRET}",
        f"http://{LAB_ADDRESS}/{SECRET}",  # the server's own address: not the origin listed
        f"http://{LAB_ADDRESS}:80/{SECRET}",
        f"http://ntfy.example.net/{SECRET}",
        f"http://user@ntfy/{SECRET}",
        f"http://ntfy/{SECRET}#fragment",
        f"http://ntfy:0/{SECRET}",
        f"http://ntfy:99999/{SECRET}",
        f"http://{HOST}/{SECRET}",  # a public host, over HTTP
        *(f"https://[{a}]/x" if ":" in a else f"https://{a}/x" for a in FORBIDDEN.values()),
    ],
)
def test_an_origin_not_listed_is_still_refused(lab: FakeDns, text: str) -> None:
    with pytest.raises(webpush.Refused) as refused:
        webpush.parse_endpoint(text)
    assert SECRET not in str(refused.value)


def test_a_listed_name_without_answer_is_unresolved(lab: FakeDns) -> None:
    """A name of the list is resolved before each wake-up, as any other: no answer, an
    empty one or one that is not an address keeps the target and connects nowhere."""
    endpoint = webpush.parse_endpoint(LAB_ENDPOINT)
    for answer in (None, [], ["not-an-address"]):
        if answer is None:
            del lab.table[LAB_HOST]
        else:
            lab.table[LAB_HOST] = answer
        with pytest.raises(webpush.Unresolved):
            webpush.resolve(endpoint)
    # An address of the list is not resolved at all.
    lab.asked.clear()
    literal = webpush.Endpoint(LAB_ADDRESS, "/x", "http", 80, test=True)
    assert webpush.resolve(literal) == ipaddress.ip_address(LAB_ADDRESS)
    assert lab.asked == []


def test_a_name_not_listed_that_resolves_inside_is_still_refused(lab: FakeDns) -> None:
    """The setting opens the origins listed, not the private addresses: a public-looking
    name that resolves into the test network is vetted as without it."""
    lab.table[HOST] = [LAB_ADDRESS]
    with pytest.raises(webpush.Refused):
        webpush.resolve(webpush.parse_endpoint(ENDPOINT))


def test_the_origins_are_ignored_without_the_test_mode(lab: FakeDns, settings: Any) -> None:
    settings.RELAY_TEST_MODE = False
    with pytest.raises(webpush.Refused):
        webpush.parse_endpoint(LAB_ENDPOINT)


def test_a_phone_registers_an_endpoint_of_the_test_network(client: APIClient, lab: FakeDns) -> None:
    admin, _ = _space(client)
    _register(admin, PhoneKeys().subscription(LAB_ENDPOINT))
    assert PushToken.objects.get().token == LAB_ENDPOINT
    for refused in (f"http://other:80/{SECRET}", f"http://ntfy:8080/{SECRET}"):
        answer = _register(admin, PhoneKeys().subscription(refused), status=400)
        assert push.NOT_PUBLIC in answer.content.decode()
        assert SECRET not in answer.content.decode()
    lab.table[HOST] = [LAB_OTHER]
    _register(admin, PhoneKeys().subscription(), status=400)
    assert PushToken.objects.get().token == LAB_ENDPOINT


@pytest.mark.parametrize(
    ("origin", "endpoint", "url", "host"),
    [
        (LAB_ORIGIN, LAB_ENDPOINT, f"http://{LAB_ADDRESS}/{SECRET}?up=1", "ntfy"),
        (
            "http://ntfy:8080",
            f"http://ntfy:8080/{SECRET}",
            f"http://{LAB_ADDRESS}:8080/{SECRET}",
            "ntfy:8080",
        ),
    ],
)
def test_a_batch_wakes_the_test_network_push_server(
    client: APIClient,
    settings: Any,
    lab: FakeDns,
    server: FakePush,
    vapid: webpush.Vapid,
    django_capture_on_commit_callbacks: Any,
    origin: str,
    endpoint: str,
    url: str,
    host: str,
) -> None:
    settings.RELAY_TEST_PUSH_ORIGINS = (origin,)
    admin, member = _space(client)
    phone = PhoneKeys()
    _register(admin, phone.subscription(endpoint))
    _batch(member, 1, django_capture_on_commit_callbacks)
    [sent] = server.seen
    assert str(sent.url) == url
    assert sent.headers["host"] == host
    # The same message as to a public push server: empty, encrypted for the phone.
    assert len(sent.content) == 103
    assert phone.open(sent.content) == b""
    fields = dict(
        part.strip().split("=", 1) for part in sent.headers["authorization"][6:].split(",")
    )
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _unb64(fields["k"]))
    jwt.decode(fields["t"], public, algorithms=["ES256"], audience=f"http://{host}")


def test_the_test_network_gets_no_redirection_and_the_same_limits(
    client: APIClient,
    settings: Any,
    lab: FakeDns,
    server: FakePush,
    vapid: webpush.Vapid,
    django_capture_on_commit_callbacks: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    admin, member = _space(client)
    _register(admin, PhoneKeys().subscription(LAB_ENDPOINT))
    server.answer = lambda _r: httpx.Response(307, headers={"location": "http://other/"})
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert len(server.seen) == 1  # not followed
    assert PushToken.objects.exists()
    server.answer = lambda _r: httpx.Response(201)
    for limit in ("RELAY_UNIFIEDPUSH_WAKES_PER_HOST", "RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS"):
        setattr(settings, limit, 0)
        PushToken.objects.update(last_wake=None)
        WakeSent.objects.all().delete()
        with caplog.at_level(logging.WARNING):
            _batch(member, 2 if limit.endswith("HOST") else 3, django_capture_on_commit_callbacks)
        setattr(settings, limit, 1200)
    assert len(server.seen) == 1  # neither limit let a wake-up through
    assert "UnifiedPush wake-ups to ntfy are over the limit of the host." in caplog.text
    assert "UnifiedPush wake-ups to ntfy are over the limit of the address." in caplog.text
    assert SECRET not in caplog.text


def _lab_endpoint() -> webpush.Endpoint:
    return webpush.Endpoint(LAB_HOST, "/x", "http", 80, test=True)


def test_the_transport_reaches_the_test_server_only_within_its_wake_up(lab: FakeDns) -> None:
    address = ipaddress.ip_address(LAB_ADDRESS)
    backend = FakeBackend(peer=LAB_ADDRESS)
    public = webpush.PublicBackend(backend)
    with pytest.raises(httpcore.ConnectError):  # outside a wake-up of the endpoint
        public.connect_tcp(LAB_ADDRESS, 80)
    with webpush.connecting_to(_lab_endpoint(), address):
        public.connect_tcp(LAB_ADDRESS, 80).close()
        for other in ((LAB_ADDRESS, 81), (LAB_OTHER, 80), ("127.0.0.1", 80), (LAB_ADDRESS, 443)):
            with pytest.raises(httpcore.ConnectError):
                public.connect_tcp(*other)
    with pytest.raises(httpcore.ConnectError):  # and no longer after it
        public.connect_tcp(LAB_ADDRESS, 80)
    # An endpoint vetted as public opens nothing more.
    with (
        webpush.connecting_to(webpush.Endpoint(HOST, "/x"), address),
        pytest.raises(httpcore.ConnectError),
    ):
        public.connect_tcp(LAB_ADDRESS, 443)
    assert backend.connected == [(LAB_ADDRESS, 80)]


def test_the_transport_checks_the_socket_of_the_test_server(lab: FakeDns) -> None:
    address = ipaddress.ip_address(LAB_ADDRESS)
    backend = FakeBackend(peer=LAB_OTHER)
    with (
        webpush.connecting_to(_lab_endpoint(), address),
        _client(backend) as client,
        pytest.raises(httpx.ConnectError),
    ):
        client.post(f"http://{LAB_ADDRESS}/x", content=b"x")
    assert backend.streams[0].closed
    backend = FakeBackend(peer=LAB_ADDRESS)
    with webpush.connecting_to(_lab_endpoint(), address), _client(backend) as client:
        answer = client.post(f"http://{LAB_ADDRESS}/x", content=b"x", headers={"host": "ntfy"})
    assert answer.status_code == 201
    assert backend.connected == [(LAB_ADDRESS, 80)]
    assert backend.streams[0].server_hostname is None  # plain HTTP: no TLS
