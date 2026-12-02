# SPDX-License-Identifier: AGPL-3.0-only
"""Push tokens, wake-ups and the push gateway (protocol section 3.5, ADR 0005 of the mobile
repository). APNs, FCM, their OAuth server and the gateway are fake servers
(``httpx.MockTransport``): no request leaves the process."""

from __future__ import annotations

import importlib
import json
import logging
import secrets
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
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
    record,
)
from housecairn_relay import push
from housecairn_relay.models import PushToken

pytestmark = pytest.mark.django_db
S = b64(SPACE)
OCTETS = "application/octet-stream"
APNS_TOKEN = secrets.token_hex(32)
FCM_TOKEN = "fcm-" + secrets.token_urlsafe(100)


@dataclass
class FakeServers:
    """Every request the relay makes, and the answers to give, by host."""

    seen: list[httpx.Request] = field(default_factory=list)
    answers: dict[str, Callable[[httpx.Request], httpx.Response]] = field(default_factory=dict)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        answer = self.answers.get(request.url.host)
        if answer is not None:
            return answer(request)
        if request.url.host == "oauth.example.com":
            return httpx.Response(200, json={"access_token": "access-1", "expires_in": 3600})
        if request.url.host == "gateway.example.com":
            return httpx.Response(204)
        return httpx.Response(200, json={})

    def to(self, host: str) -> list[httpx.Request]:
        return [r for r in self.seen if r.url.host == host]


@pytest.fixture
def servers(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeServers]:
    fake = FakeServers()
    monkeypatch.setattr(push, "transport", httpx.MockTransport(fake.handle))
    # Wake-ups run in the test, once the batch is committed, instead of in a thread.
    monkeypatch.setattr(push, "run_later", lambda job: job())
    push._cache.clear()
    yield fake
    push._cache.clear()


@pytest.fixture
def apns_key(tmp_path: Path) -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def apns(settings: Any, tmp_path: Path, apns_key: ec.EllipticCurvePrivateKey) -> None:
    """APNs credentials made for the test: a P-256 key, never a real one."""
    pem = apns_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (tmp_path / "key.p8").write_bytes(pem)
    settings.RELAY_APNS_KEY_FILE = str(tmp_path / "key.p8")
    settings.RELAY_APNS_KEY_ID = "KEYID12345"
    settings.RELAY_APNS_TEAM_ID = "TEAMID1234"
    settings.RELAY_APNS_TOPIC = "app.example.housecairn"
    push._cache.clear()


@pytest.fixture
def fcm(settings: Any, tmp_path: Path) -> rsa.RSAPrivateKey:
    """An FCM service account made for the test: an RSA key, never a real one."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    account = {
        "type": "service_account",
        "project_id": "example-project",
        "client_email": "relay@example.com",
        "private_key": pem,
        "token_uri": "https://oauth.example.com/token",
    }
    (tmp_path / "account.json").write_text(json.dumps(account))
    settings.RELAY_FCM_SERVICE_ACCOUNT_FILE = str(tmp_path / "account.json")
    push._cache.clear()
    return key


def _space(client: APIClient) -> tuple[APIClient, APIClient]:
    """The admin and the member of the vectors, each with a token."""
    assert create_space(client).status_code == 201
    admin = login(client, ADMIN)
    assert admin.post(f"/v1/spaces/{S}/log", LOG[1], format="json").status_code == 201
    return admin, login(client, MEMBER)


def _register(device: APIClient, platform: str = "apns", token: str = APNS_TOKEN) -> None:
    body = {"platform": platform, "token": token, "sandbox": False}
    assert device.put(f"/v1/spaces/{S}/push", body, format="json").status_code == 204


def _batch(member: APIClient, seq: int, capture: Callable[..., Any], status: int = 201) -> None:
    with capture(execute=True):
        answer = member.post(f"/v1/spaces/{S}/batches", make_batch(seq), content_type=OCTETS)
    assert answer.status_code == status, answer.content


# --- Push tokens -------------------------------------------------------------------------


def test_a_device_registers_and_removes_its_token(client: APIClient) -> None:
    admin, _ = _space(client)
    _register(admin)
    row = PushToken.objects.get()
    assert (row.device, row.platform, row.token, row.sandbox) == (
        b64(ADMIN.id),
        "apns",
        APNS_TOKEN,
        False,
    )
    _register(admin, "fcm", FCM_TOKEN)  # replaces it
    assert PushToken.objects.get().platform == "fcm"
    assert admin.delete(f"/v1/spaces/{S}/push").status_code == 204
    assert not PushToken.objects.exists()
    assert admin.delete(f"/v1/spaces/{S}/push").status_code == 204


@pytest.mark.parametrize(
    "body",
    [
        {"platform": "apns", "token": "ab" * 5000},
        {"platform": "apns", "token": "é" * 64},
        {"platform": "apns", "token": "../" * 20},
        {"platform": "apns", "token": "zz" * 32},
        {"platform": "fcm", "token": "a b" * 20},
        {"platform": "fcm", "token": "x/" * 20},
        {"platform": "fcm", "token": "😀" * 20},
        {"platform": "wns", "token": APNS_TOKEN},
        {"platform": ["apns"], "token": APNS_TOKEN},
        {"platform": "apns", "token": APNS_TOKEN, "sandbox": "yes"},
        {"platform": "apns", "token": APNS_TOKEN, "sandbox": 1},
        {"platform": "apns", "token": 12},
        {"platform": "apns"},
        [],
    ],
)
def test_a_bad_push_token_is_400_and_not_repeated(client: APIClient, body: Any) -> None:
    admin, _ = _space(client)
    answer = admin.put(f"/v1/spaces/{S}/push", body, format="json")
    assert answer.status_code == 400
    if isinstance(body, dict) and isinstance(body.get("token"), str):
        assert body["token"] not in answer.content.decode()
    assert not PushToken.objects.exists()


def test_another_space_or_no_token(client: APIClient) -> None:
    admin, _ = _space(client)
    other = "AAAAAAAAAAAAAAAAAAAAAA"
    body = {"platform": "apns", "token": APNS_TOKEN}
    assert admin.put(f"/v1/spaces/{other}/push", body, format="json").status_code == 403
    assert admin.delete(f"/v1/spaces/{other}/push").status_code == 403
    assert client.put(f"/v1/spaces/{S}/push", body, format="json").status_code == 401


def test_a_removed_device_and_a_deleted_space_keep_no_token(client: APIClient) -> None:
    admin, member = _space(client)
    _register(admin)
    _register(member, "fcm", FCM_TOKEN)
    removal = record(SPACE, 2, LOG[1], ADMIN, "remove", device=b64(MEMBER.id), last_seq=0)
    assert admin.post(f"/v1/spaces/{S}/log", removal, format="json").status_code == 201
    assert list(PushToken.objects.values_list("device", flat=True)) == [b64(ADMIN.id)]
    assert admin.delete(f"/v1/spaces/{S}").status_code == 204
    assert not PushToken.objects.exists()


def test_the_space_is_created_with_a_push_token(client: APIClient) -> None:
    body = {
        "space": b64(SPACE),
        "genesis": LOG[0],
        "envelopes": [],
        "push": {"platform": "fcm", "token": FCM_TOKEN},
    }
    assert client.post("/v1/spaces", body, format="json").status_code == 201
    row = PushToken.objects.get()
    assert (row.device, row.token) == (b64(ADMIN.id), FCM_TOKEN)


def test_a_bad_push_token_at_creation_creates_nothing(client: APIClient) -> None:
    new = secrets.token_bytes(16)
    body = {
        "space": b64(new),
        "genesis": genesis(new, ADMIN, VECTOR_RECOVERY),
        "push": {"platform": "apns", "token": "nope"},
    }
    assert client.post("/v1/spaces", body, format="json").status_code == 400
    assert not PushToken.objects.exists()
    assert client.get(f"/v1/recovery/{VECTOR_RECOVERY['id']}").status_code == 404


# --- Info ----------------------------------------------------------------------------------


def test_info_announces_push_by_configuration(
    client: APIClient, settings: Any, servers: FakeServers, apns: None
) -> None:
    assert client.get("/v1/info").json()["push"] == {
        "apns": True,
        "fcm": False,
        "unifiedpush": False,
    }
    settings.RELAY_PUSH_GATEWAY = "https://gateway.example.com"
    assert client.get("/v1/info").json()["push"] == {
        "apns": True,
        "fcm": True,
        "unifiedpush": False,
    }
    settings.RELAY_APNS_KEY_FILE = ""
    settings.RELAY_PUSH_GATEWAY = "http://gateway.example.com"  # not https: off
    assert client.get("/v1/info").json()["push"] == {
        "apns": False,
        "fcm": False,
        "unifiedpush": False,
    }
    settings.RELAY_APNS_KEY_FILE = "/nowhere/key.p8"
    assert client.get("/v1/info").json()["push"] == {
        "apns": False,
        "fcm": False,
        "unifiedpush": False,
    }


# --- Wake-ups ------------------------------------------------------------------------------


def test_a_batch_wakes_the_other_devices_with_an_empty_apns_push(
    client: APIClient,
    servers: FakeServers,
    apns: None,
    apns_key: ec.EllipticCurvePrivateKey,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    _register(admin)
    _register(member, token=secrets.token_hex(32))  # the sender's own: not woken
    _batch(member, 1, django_capture_on_commit_callbacks)
    [sent] = servers.seen
    assert str(sent.url) == f"https://api.push.apple.com/3/device/{APNS_TOKEN}"
    assert sent.content == b'{"aps":{"content-available":1}}'
    assert sent.headers["apns-push-type"] == "background"
    assert sent.headers["apns-priority"] == "5"
    assert sent.headers["apns-topic"] == "app.example.housecairn"
    scheme, _, provider = sent.headers["authorization"].partition(" ")
    assert scheme == "bearer"
    claims = jwt.decode(provider, apns_key.public_key(), algorithms=["ES256"])
    assert claims["iss"] == "TEAMID1234"
    assert jwt.get_unverified_header(provider)["kid"] == "KEYID12345"
    # Nothing of the space in the push.
    assert S not in sent.content.decode()
    assert S not in str(sent.url)


def test_a_sandbox_token_goes_to_the_sandbox(
    client: APIClient,
    servers: FakeServers,
    apns: None,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    body = {"platform": "apns", "token": APNS_TOKEN, "sandbox": True}
    assert admin.put(f"/v1/spaces/{S}/push", body, format="json").status_code == 204
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert [r.url.host for r in servers.seen] == ["api.sandbox.push.apple.com"]


def test_one_wake_up_per_device_every_20_minutes(
    client: APIClient,
    servers: FakeServers,
    apns: None,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    _register(admin)
    for seq in range(1, 8):
        _batch(member, seq, django_capture_on_commit_callbacks)
    assert len(servers.seen) == 1
    PushToken.objects.update(last_wake=timezone.now() - timedelta(minutes=19))
    _batch(member, 8, django_capture_on_commit_callbacks)
    assert len(servers.seen) == 1
    PushToken.objects.update(last_wake=timezone.now() - timedelta(minutes=21))
    _batch(member, 9, django_capture_on_commit_callbacks)
    assert len(servers.seen) == 2


def test_the_same_batch_again_wakes_nobody(
    client: APIClient,
    servers: FakeServers,
    apns: None,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    _register(admin)
    data = make_batch(1)
    for status in (201, 200):
        PushToken.objects.update(last_wake=None)
        with django_capture_on_commit_callbacks(execute=True):
            answer = member.post(f"/v1/spaces/{S}/batches", data, content_type=OCTETS)
        assert answer.status_code == status
    assert len(servers.seen) == 1


def test_without_push_configured_nothing_is_sent(
    client: APIClient, servers: FakeServers, django_capture_on_commit_callbacks: Any
) -> None:
    admin, member = _space(client)
    _register(admin)
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert servers.seen == []
    assert PushToken.objects.get().last_wake is None


@pytest.mark.parametrize(
    ("answer", "kept"),
    [
        (httpx.Response(410, json={"reason": "Unregistered"}), False),
        (httpx.Response(400, json={"reason": "BadDeviceToken"}), False),
        (httpx.Response(429, json={"reason": "TooManyRequests"}), True),
        (httpx.Response(500, text="oops"), True),
    ],
)
def test_a_token_apns_refuses_is_deleted(
    client: APIClient,
    servers: FakeServers,
    apns: None,
    django_capture_on_commit_callbacks: Any,
    answer: httpx.Response,
    kept: bool,
) -> None:
    servers.answers["api.push.apple.com"] = lambda _r: answer
    admin, member = _space(client)
    _register(admin)
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert PushToken.objects.exists() is kept


def test_a_failing_push_service_changes_nothing_of_the_batch(
    client: APIClient,
    servers: FakeServers,
    apns: None,
    django_capture_on_commit_callbacks: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}", request=request)

    servers.answers["api.push.apple.com"] = down
    admin, member = _space(client)
    _register(admin)
    with caplog.at_level(logging.DEBUG):
        _batch(member, 1, django_capture_on_commit_callbacks)
    assert PushToken.objects.exists()
    assert "ConnectError" in caplog.text
    assert APNS_TOKEN not in caplog.text


def test_a_wake_up_logs_no_token(
    client: APIClient,
    servers: FakeServers,
    apns: None,
    django_capture_on_commit_callbacks: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """httpx logs each request with its URL at INFO, and the URL of APNs holds the token:
    the settings keep httpx and its HTTP/2 libraries at WARNING."""
    admin, member = _space(client)
    _register(admin)
    with caplog.at_level(logging.DEBUG):
        _batch(member, 1, django_capture_on_commit_callbacks)
    assert len(servers.seen) == 1
    assert APNS_TOKEN not in caplog.text


def test_the_batch_answer_does_not_wait_for_the_thread(
    client: APIClient,
    servers: FakeServers,
    apns: None,
    monkeypatch: pytest.MonkeyPatch,
    django_capture_on_commit_callbacks: Any,
) -> None:
    """With the real thread: the batch is answered while the push service still hangs."""
    release = threading.Event()

    def hang(request: httpx.Request) -> httpx.Response:
        release.wait(timeout=10)
        return httpx.Response(200)

    servers.answers["api.push.apple.com"] = hang
    queued: list[Callable[[], None]] = []
    monkeypatch.setattr(push, "run_later", queued.append)
    admin, member = _space(client)
    _register(admin)
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert len(queued) == 1
    assert servers.seen == []
    release.set()
    queued[0]()
    assert len(servers.seen) == 1


def test_run_later_runs_the_job_in_a_thread_and_logs_no_message(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A pool of the test's own, closed with wait=True: it returns once every job has
    # finished, the log line included. (A no-op submitted to the shared pool of two threads
    # may run on the other thread while the job is still between its event and its log line.)
    monkeypatch.setattr(push, "_executor", None)
    done = threading.Event()
    names: list[str] = []

    def job() -> None:
        names.append(threading.current_thread().name)
        done.set()
        raise RuntimeError(APNS_TOKEN)

    with caplog.at_level(logging.WARNING):
        push.run_later(job)
        assert done.wait(timeout=10)
        pool = push._executor
        assert pool is not None
        pool.shutdown(wait=True)
    assert names[0].startswith("relay-push")
    assert "RuntimeError" in caplog.text
    assert APNS_TOKEN not in caplog.text


def test_fcm_wakes_with_an_empty_data_message(
    client: APIClient,
    servers: FakeServers,
    fcm: rsa.RSAPrivateKey,
    django_capture_on_commit_callbacks: Any,
) -> None:
    admin, member = _space(client)
    _register(admin, "fcm", FCM_TOKEN)
    _batch(member, 1, django_capture_on_commit_callbacks)
    PushToken.objects.update(last_wake=None)
    _batch(member, 2, django_capture_on_commit_callbacks)
    [oauth] = servers.to("oauth.example.com")  # the access token is kept for the second
    form = parse_qs(oauth.content.decode())
    assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    claims = jwt.decode(
        form["assertion"][0],
        fcm.public_key(),
        algorithms=["RS256"],
        audience="https://oauth.example.com/token",
    )
    assert claims["iss"] == "relay@example.com"
    assert claims["scope"] == "https://www.googleapis.com/auth/firebase.messaging"
    sends = servers.to("fcm.googleapis.com")
    assert len(sends) == 2
    assert str(sends[0].url) == (
        "https://fcm.googleapis.com/v1/projects/example-project/messages:send"
    )
    assert sends[0].headers["authorization"] == "Bearer access-1"
    assert json.loads(sends[0].content) == {"message": {"token": FCM_TOKEN, "data": {}}}


@pytest.mark.parametrize(
    ("answer", "kept"),
    [
        (
            httpx.Response(
                404,
                json={
                    "error": {
                        "status": "NOT_FOUND",
                        "details": [{"errorCode": "UNREGISTERED"}],
                    }
                },
            ),
            False,
        ),
        (
            httpx.Response(400, json={"error": {"details": [{"errorCode": "UNREGISTERED"}]}}),
            False,
        ),
        (httpx.Response(503, text="later"), True),
        (httpx.Response(400, json={"error": {"details": "?"}}), True),
        (httpx.Response(400, text="not json"), True),
    ],
)
def test_a_token_fcm_refuses_is_deleted(
    client: APIClient,
    servers: FakeServers,
    fcm: rsa.RSAPrivateKey,
    django_capture_on_commit_callbacks: Any,
    answer: httpx.Response,
    kept: bool,
) -> None:
    servers.answers["fcm.googleapis.com"] = lambda _r: answer
    admin, member = _space(client)
    _register(admin, "fcm", FCM_TOKEN)
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert PushToken.objects.exists() is kept


@pytest.mark.parametrize(
    "oauth",
    [
        httpx.Response(401, json={"error": "invalid_grant"}),
        httpx.Response(200, json={"token_type": "Bearer"}),
    ],
)
def test_an_oauth_failure_keeps_the_token(
    client: APIClient,
    servers: FakeServers,
    fcm: rsa.RSAPrivateKey,
    django_capture_on_commit_callbacks: Any,
    oauth: httpx.Response,
) -> None:
    servers.answers["oauth.example.com"] = lambda _r: oauth
    admin, member = _space(client)
    _register(admin, "fcm", FCM_TOKEN)
    _batch(member, 1, django_capture_on_commit_callbacks)
    assert PushToken.objects.exists()
    assert servers.to("fcm.googleapis.com") == []


def test_a_bad_service_account_turns_fcm_off(settings: Any, tmp_path: Path) -> None:
    for content in (
        "{oops",
        json.dumps({"project_id": "p"}),
        json.dumps(
            {"client_email": "a", "private_key": "k", "project_id": "p", "token_uri": "http://x"}
        ),
    ):
        (tmp_path / "bad.json").write_text(content)
        settings.RELAY_FCM_SERVICE_ACCOUNT_FILE = str(tmp_path / "bad.json")
        push._cache.clear()
        assert push.announced() == {"apns": False, "fcm": False, "unifiedpush": False}


def test_a_relay_without_credentials_forwards_to_the_gateway(
    client: APIClient,
    settings: Any,
    servers: FakeServers,
    django_capture_on_commit_callbacks: Any,
) -> None:
    settings.RELAY_PUSH_GATEWAY = "https://gateway.example.com/"
    admin, member = _space(client)
    body = {"platform": "apns", "token": APNS_TOKEN, "sandbox": True}
    assert admin.put(f"/v1/spaces/{S}/push", body, format="json").status_code == 204
    _batch(member, 1, django_capture_on_commit_callbacks)
    [sent] = servers.seen
    assert str(sent.url) == "https://gateway.example.com/v1/wake"
    assert json.loads(sent.content) == body
    # The gateway says the token is gone: it is deleted here too.
    servers.answers["gateway.example.com"] = lambda _r: httpx.Response(410)
    PushToken.objects.update(last_wake=None)
    _batch(member, 2, django_capture_on_commit_callbacks)
    assert not PushToken.objects.exists()


# --- The push gateway ----------------------------------------------------------------------


@pytest.fixture
def gateway(settings: Any, servers: FakeServers, apns: None) -> FakeServers:
    settings.RELAY_MODE = "gateway"
    settings.ROOT_URLCONF = "tests.gateway_urlconf"
    push._cache.clear()
    return servers


def _wake(client: APIClient, body: Any, address: str = "192.0.2.1") -> Any:
    return client.post("/v1/wake", body, format="json", REMOTE_ADDR=address)


def test_the_gateway_wakes_and_keeps_nothing(client: APIClient, gateway: FakeServers) -> None:
    answer = _wake(client, {"platform": "apns", "token": APNS_TOKEN, "sandbox": False})
    assert answer.status_code == 204
    assert answer.content == b""
    [sent] = gateway.seen
    assert str(sent.url) == f"https://api.push.apple.com/3/device/{APNS_TOKEN}"
    assert sent.content == b'{"aps":{"content-available":1}}'
    assert not PushToken.objects.exists()


def test_the_gateway_info_and_no_relay_route(client: APIClient, gateway: FakeServers) -> None:
    info = client.get("/v1/info").json()
    assert info["push"] == {"apns": True, "fcm": False, "unifiedpush": False}
    assert info["features"] == ["wake"]
    assert info["limits"] == {"wakes_per_hour_per_relay": 3600, "wakes_per_hour_per_token": 12}
    assert create_space(client).status_code == 404
    assert client.post("/v1/invites", {}, format="json").status_code == 404


def test_the_relay_has_no_wake_route(client: APIClient) -> None:
    assert _wake(client, {"platform": "apns", "token": APNS_TOKEN}).status_code == 404


def test_the_mode_picks_the_routes(settings: Any) -> None:
    import relay_project.urls as root

    try:
        settings.RELAY_MODE = "gateway"
        assert "wake" in str(importlib.reload(root).urlpatterns[0].url_patterns)
        settings.RELAY_MODE = "relay"
        assert "wake" not in str(importlib.reload(root).urlpatterns[0].url_patterns)
    finally:
        settings.RELAY_MODE = "relay"
        importlib.reload(root)


def test_the_gateway_limits_a_push_token(
    client: APIClient, gateway: FakeServers, settings: Any
) -> None:
    settings.RELAY_GATEWAY_WAKES_PER_TOKEN = 3
    body = {"platform": "apns", "token": APNS_TOKEN}
    codes = [_wake(client, body, f"192.0.2.{n}").status_code for n in range(1, 6)]
    assert codes == [204, 204, 204, 429, 429]
    refused = _wake(client, body)
    assert refused.json()["limit"] == 3
    assert APNS_TOKEN not in refused.content.decode()
    assert len(gateway.seen) == 3
    other = {"platform": "apns", "token": secrets.token_hex(32)}
    assert _wake(client, other).status_code == 204


def test_the_gateway_limits_a_relay(client: APIClient, gateway: FakeServers, settings: Any) -> None:
    settings.RELAY_GATEWAY_WAKES_PER_RELAY = 5
    codes = [
        _wake(client, {"platform": "apns", "token": secrets.token_hex(32)}).status_code
        for _ in range(8)
    ]
    assert codes == [204] * 5 + [429] * 3
    assert _wake(client, {"platform": "apns", "token": APNS_TOKEN}, "192.0.2.9").status_code == 204


@pytest.mark.parametrize(
    "body",
    [
        {"platform": "apns", "token": "ab" * 5000},
        {"platform": "apns", "token": "é" * 64},
        {"platform": "mpns", "token": APNS_TOKEN},
        {"platform": "apns", "token": APNS_TOKEN, "sandbox": "false"},
        {"platform": "apns", "token": APNS_TOKEN, "sandbox": None},
        "token",
        [APNS_TOKEN],
    ],
)
def test_the_gateway_refuses_hostile_bodies(
    client: APIClient, gateway: FakeServers, body: Any
) -> None:
    answer = _wake(client, body)
    assert answer.status_code == 400
    assert gateway.seen == []


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (httpx.Response(410, json={"reason": "Unregistered"}), 410),
        (httpx.Response(500), 503),
    ],
)
def test_the_gateway_answers_what_the_push_service_said(
    client: APIClient, gateway: FakeServers, answer: httpx.Response, status: int
) -> None:
    gateway.answers["api.push.apple.com"] = lambda _r: answer
    reply = _wake(client, {"platform": "apns", "token": APNS_TOKEN})
    assert reply.status_code == status
    assert APNS_TOKEN not in reply.content.decode()


def test_the_gateway_refuses_a_platform_it_has_no_key_for(
    client: APIClient, gateway: FakeServers
) -> None:
    assert _wake(client, {"platform": "fcm", "token": FCM_TOKEN}).status_code == 404


def test_a_gateway_forwards_to_no_gateway(settings: Any, servers: FakeServers) -> None:
    settings.RELAY_MODE = "gateway"
    settings.RELAY_PUSH_GATEWAY = "https://gateway.example.com"
    push._cache.clear()
    assert push.announced() == {"apns": False, "fcm": False, "unifiedpush": False}
    assert push.senders() == {}


def test_the_gateway_in_a_loop_never_fails(
    client: APIClient, gateway: FakeServers, settings: Any
) -> None:
    settings.RELAY_GATEWAY_WAKES_PER_RELAY = 50
    codes = {
        _wake(client, {"platform": "apns", "token": APNS_TOKEN}).status_code for _ in range(80)
    }
    assert codes == {204, 429}
