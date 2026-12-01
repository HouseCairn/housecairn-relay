# SPDX-License-Identifier: AGPL-3.0-only
"""Shared helpers: the record vectors of the mobile repository, and a phone that signs as
one of their test devices."""

from __future__ import annotations

import base64
import json
import struct
from pathlib import Path
from typing import Any

import pytest
from nacl.public import PublicKey, SealedBox
from nacl.signing import SigningKey
from rest_framework.test import APIClient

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
    """A test device of the vectors: its id and signing key."""

    def __init__(self, name: str) -> None:
        d = VECTORS["devices"][name]
        self.id = bytes.fromhex(d["id"])
        self.sign = SigningKey(bytes.fromhex(d["sign_seed"]))
        self.box_pk = bytes.fromhex(d["box_pk"])


ADMIN = Phone("admin")
MEMBER = Phone("member")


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


def login(client: APIClient, phone: Phone) -> APIClient:
    answer = token_for(client, phone)
    assert answer.status_code == 200, answer.content
    authed = APIClient()
    authed.credentials(HTTP_AUTHORIZATION="Bearer " + answer.json()["token"])
    return authed


@pytest.fixture
def client() -> APIClient:
    return APIClient()
