# SPDX-License-Identifier: AGPL-3.0-only
"""Shared helpers: the record vectors of the mobile repository, and a phone that signs as
one of their test devices."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from pathlib import Path
from typing import Any

import pytest
from nacl.public import PrivateKey, PublicKey, SealedBox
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
