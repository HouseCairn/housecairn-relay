# SPDX-License-Identifier: AGPL-3.0-only
"""Shared helpers: the record vectors of the mobile repository, and a phone that signs as
one of their test devices."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from appstoreserverlibrary.api_client import AppStoreServerAPIClient
from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.signing import SigningKey
from rest_framework.test import APIClient

from housecairn_relay.entitlement import apple, google
from stores import (
    APP_ID,
    BUNDLE,
    PUBSUB_ACCOUNT,
    PUBSUB_AUDIENCE,
    AppleApi,
    Authority,
    GoogleFake,
    apple_key_file,
)

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "protocol_vectors_record.json").read_text("utf-8")
)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


SPACE = bytes.fromhex(VECTORS["space"])
OTHER_SPACE = bytes.fromhex(VECTORS["other_space"])
LOG: list[dict[str, str]] = VECTORS["record"]["valid"]["log"]


class Phone:
    """A test device: one of the vectors by its name, or a new one with random keys."""

    def __init__(self, name: str | None = None) -> None:
        if name is None:
            self.id = secrets.token_bytes(16)
            self.sign = SigningKey.generate()
            self.box_pk = PrivateKey.generate().public_key.encode()
            return
        d = VECTORS["devices"][name]
        self.id = bytes.fromhex(d["id"])
        self.sign = SigningKey(bytes.fromhex(d["sign_seed"]))
        self.box_pk = bytes.fromhex(d["box_pk"])

    def json(self) -> dict[str, str]:
        """The device as a record names it (section 2.5)."""
        return {
            "id": b64(self.id),
            "sign_pk": b64(self.sign.verify_key.encode()),
            "box_pk": b64(self.box_pk),
        }


ADMIN = Phone("admin")
MEMBER = Phone("member")
# The recovery key of the vectors' genesis (LOG[0]): its public keys only.
VECTOR_RECOVERY = {
    key: b64(bytes.fromhex(VECTORS["record"]["recovery"][key]))
    for key in ("id", "sign_pk", "box_pk")
}


def record(
    space: bytes,
    n: int,
    previous: dict[str, str] | None,
    by: Phone,
    rtype: str,
    **extra: Any,
) -> dict[str, str]:
    """A record of section 2.5, signed by ``by``, after ``previous`` (none at ``n = 0``)."""
    fields: dict[str, Any] = {"v": 1, "space": b64(space), "n": n}
    if previous is not None:
        fields["prev"] = b64(hashlib.blake2b(unb64(previous["payload"]), digest_size=32).digest())
    fields |= {"type": rtype, "by": b64(by.id), "c": "0193a1b2c3d40000", **extra}
    payload = json.dumps(fields, separators=(",", ":")).encode()
    return {"payload": b64(payload), "sig": b64(by.sign.sign(payload).signature)}


def genesis(space: bytes, device: Phone, recovery: Phone | dict[str, str]) -> dict[str, str]:
    rec = recovery if isinstance(recovery, dict) else recovery.json()
    return record(space, 0, None, device, "genesis", device=device.json(), recovery=rec)


def envelope(
    space: bytes, epoch: int, to: Phone, by: Phone, key: bytes = b"k" * 32
) -> dict[str, Any]:
    sealed = SealedBox(PublicKey(to.box_pk)).encrypt(key)
    message = b"hckey1" + space + struct.pack(">I", epoch) + to.id + sealed
    return {
        "epoch": epoch,
        "device": b64(to.id),
        "sealed": b64(sealed),
        "by": b64(by.id),
        "sig": b64(by.sign.sign(message).signature),
    }


def create_space(client: APIClient, envelopes: list[dict[str, Any]] | None = None) -> Any:
    return client.post(
        "/v1/spaces",
        {"space": b64(SPACE), "genesis": LOG[0], "envelopes": envelopes or []},
        format="json",
    )


def token_for(client: APIClient, phone: Phone, space: bytes = SPACE) -> Any:
    """The answer of POST /v1/auth/token after a challenge signed by ``phone``."""
    challenge = client.post(
        "/v1/auth/challenge", {"space": b64(space), "device": b64(phone.id)}, format="json"
    )
    assert challenge.status_code == 200, challenge.content
    nonce = unb64(challenge.json()["nonce"])
    sig = phone.sign.sign(b"hcauth1" + space + phone.id + nonce).signature
    return client.post(
        "/v1/auth/token",
        {"space": b64(space), "device": b64(phone.id), "nonce": b64(nonce), "sig": b64(sig)},
        format="json",
    )


def login(client: APIClient, phone: Phone, space: bytes = SPACE) -> APIClient:
    answer = token_for(client, phone, space)
    assert answer.status_code == 200, answer.content
    authed = APIClient()
    authed.credentials(HTTP_AUTHORIZATION="Bearer " + answer.json()["token"])
    return authed


@pytest.fixture
def client() -> APIClient:
    return APIClient()


@pytest.fixture(autouse=True)
def files_dir(settings: Any, tmp_path: Path) -> Path:
    """Every test stores its snapshot and blob files in a directory of its own."""
    folder = tmp_path / "files"
    settings.RELAY_FILES_DIR = folder
    return folder


DATA_VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "protocol_vectors_data.json").read_text("utf-8")
)


def with_member(client: APIClient) -> APIClient:
    """Creates the space of the vectors, adds the member device (``LOG[1]``) and returns a
    client with the member's token."""
    assert create_space(client).status_code == 201
    admin = login(client, ADMIN)
    assert admin.post(f"/v1/spaces/{b64(SPACE)}/log", LOG[1], format="json").status_code == 201
    return login(client, MEMBER)


def _signed_bytes(magic: bytes, header: dict[str, Any], body: bytes, by: Phone) -> bytes:
    head = json.dumps(header, separators=(",", ":")).encode()
    signed = magic + struct.pack(">H", len(head)) + head + body
    return signed + by.sign.sign(signed).signature


def make_batch(
    seq: int,
    *,
    by: Phone | None = None,
    space: bytes = SPACE,
    epoch: int = 1,
    padded: int = 1024,
    header: dict[str, Any] | None = None,
) -> bytes:
    """A batch of section 2.3 with random bytes in place of the ciphertext: the relay never
    opens it, it reads the header and checks the signature. ``header`` replaces fields."""
    by = by or MEMBER
    fields = {"v": 1, "space": b64(space), "epoch": epoch, "device": b64(by.id), "seq": seq}
    fields |= {"sv": 1, **(header or {})}
    header = fields
    return _signed_bytes(b"HCB1", header, secrets.token_bytes(24 + padded + 16), by)


def make_snapshot(covers: int, *, by: Phone | None = None, size: int = 100) -> bytes:
    by = by or MEMBER
    header = {"v": 1, "space": b64(SPACE), "epoch": 1, "device": b64(by.id), "covers": covers}
    header |= {"vv": {}, "sv": 1}
    return _signed_bytes(b"HCS1", header, secrets.token_bytes(24 + size + 17), by)


def make_blob(chunks: int = 1) -> bytes:
    """A blob of section 2.9 of ``chunks`` chunks, random bytes after the magic."""
    return b"HCF1" + secrets.token_bytes(24 + chunks * (65536 + 17))


# The subscription (tests/test_entitlement*.py): a relay that requires it, with the fake
# stores of stores.py.
ENTITLEMENT = f"/v1/spaces/{b64(SPACE)}/entitlement"


@pytest.fixture
def authority() -> Authority:
    return Authority()


@pytest.fixture
def apple_api(
    settings: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, authority: Authority
) -> Iterator[AppleApi]:
    settings.RELAY_REQUIRE_ENTITLEMENT = True
    settings.RELAY_APPLE_KEY_FILE = str(apple_key_file(tmp_path))
    settings.RELAY_APPLE_KEY_ID = "ABCDEF1234"
    settings.RELAY_APPLE_ISSUER_ID = "57246542-96fe-1a63-e053-0824d011072a"
    settings.RELAY_APPLE_BUNDLE_ID = BUNDLE
    settings.RELAY_APPLE_ENVIRONMENT = "Production"
    settings.RELAY_APPLE_APP_ID = str(APP_ID)
    settings.RELAY_APPLE_ACCEPT_SANDBOX = True
    monkeypatch.setattr(apple, "test_roots", [authority.root_der()])
    monkeypatch.setattr(apple, "online_checks", False)
    api = AppleApi(authority)

    def execute(self: AppStoreServerAPIClient, *args: Any) -> Any:
        return api.execute(*args)

    monkeypatch.setattr(AppStoreServerAPIClient, "_execute_request", execute)
    apple._cache.clear()
    yield api
    apple._cache.clear()


@pytest.fixture
def play(settings: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[GoogleFake]:
    fake = GoogleFake()
    settings.RELAY_REQUIRE_ENTITLEMENT = True
    settings.RELAY_GOOGLE_SERVICE_ACCOUNT_FILE = str(fake.account(tmp_path))
    settings.RELAY_GOOGLE_PACKAGE_NAME = BUNDLE
    settings.RELAY_GOOGLE_PUBSUB_AUDIENCE = PUBSUB_AUDIENCE
    settings.RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT = PUBSUB_ACCOUNT
    monkeypatch.setattr(google, "transport", httpx.MockTransport(fake.handle))
    google._accounts.clear()
    google._keys.update({"set": None, "until": 0.0, "fetched": 0.0})
    yield fake
    google._accounts.clear()
    google._keys.update({"set": None, "until": 0.0, "fetched": 0.0})


def new_space(client: APIClient) -> tuple[str, APIClient]:
    """Another space, created by a new phone; its id and a client with its token."""
    phone, space = Phone(), secrets.token_bytes(16)
    created = client.post(
        "/v1/spaces",
        {"space": b64(space), "genesis": genesis(space, phone, Phone()), "envelopes": []},
        format="json",
    )
    assert created.status_code == 201, created.content
    return b64(space), login(client, phone, space)


@pytest.fixture
def space_admin(client: APIClient) -> APIClient:
    """The admin of the space of the vectors, created on the relay."""
    assert create_space(client).status_code == 201
    return login(client, ADMIN)
