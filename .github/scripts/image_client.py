# SPDX-License-Identifier: AGPL-3.0-only
"""A small client of the relay for the smoke test of the image (image-smoke.sh).

Usage: python image_client.py <base URL> <fixtures directory> first|again

Runs in a container of the image itself, which has PyNaCl, against the relay under test, with
the protocol vectors the tests use (tests/fixtures):

- ``first``: creates the space of the vectors, adds the member device with the admin's
  token, then, as the member, sends the batch vector and pulls it back at position 1, and
  stores the first blob vector (a file of the files directory) and reads it back;
- ``again``: after a restart on the same volume, the member authenticates again and reads the
  same batch and blob.

Prints one line per step and exits non-zero at the first unexpected answer.
"""

from __future__ import annotations

import base64
import http.client
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from nacl.signing import SigningKey


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Relay:
    def __init__(self, base: str) -> None:
        parts = urlsplit(base)
        self.host = parts.hostname or "localhost"
        self.port = parts.port or 80

    def call(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        content_type: str = "application/json",
        token: str | None = None,
    ) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=20)
        # The relay answers only the host names of ALLOWED_HOSTS: the smoke test sets
        # "localhost".
        headers = {"Host": "localhost"}
        if body is not None:
            headers["Content-Type"] = content_type
        if token:
            headers["Authorization"] = "Bearer " + token
        conn.request(method, path, body=body, headers=headers)
        answer = conn.getresponse()
        return answer.status, answer.read()

    def json(
        self, method: str, path: str, data: Any = None, token: str | None = None
    ) -> tuple[int, Any]:
        body = None if data is None else json.dumps(data).encode()
        status, raw = self.call(method, path, body, token=token)
        return status, json.loads(raw) if raw else None


def say(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def expect(step: str, status: int, wanted: int, body: Any) -> None:
    if status != wanted:
        sys.exit(f"FAIL: {step}: {status} (expected {wanted}) {body!r}"[:500])
    say(f"ok: {step}: {status}")


def login(relay: Relay, space: bytes, device: dict[str, str], name: str) -> str:
    device_id = bytes.fromhex(device["id"])
    key = SigningKey(bytes.fromhex(device["sign_seed"]))
    ids = {"space": b64(space), "device": b64(device_id)}
    status, body = relay.json("POST", "/v1/auth/challenge", ids)
    expect(f"challenge of the {name}", status, 200, body)
    nonce = unb64(body["nonce"])
    sig = key.sign(b"hcauth1" + space + device_id + nonce).signature
    status, body = relay.json(
        "POST", "/v1/auth/token", {**ids, "nonce": b64(nonce), "sig": b64(sig)}
    )
    expect(f"token of the {name}", status, 200, body)
    return str(body["token"])


def main() -> None:
    base, fixtures, mode = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    record = json.loads((fixtures / "protocol_vectors_record.json").read_text("utf-8"))
    data = json.loads((fixtures / "protocol_vectors_data.json").read_text("utf-8"))
    space = bytes.fromhex(record["space"])
    log = record["record"]["valid"]["log"]
    batch = bytes.fromhex(data["batch"]["valid"][0]["bytes"])
    blob = data["blob"]["valid"][0]
    blob_bytes = bytes.fromhex(blob["bytes"])
    blob_url = f"/v1/spaces/{b64(space)}/blobs/{b64(bytes.fromhex(blob['id']))}"
    relay = Relay(base)
    s = b64(space)

    status, info = relay.json("GET", "/v1/info")
    expect("GET /v1/info", status, 200, info)

    if mode == "first":
        status, body = relay.json(
            "POST", "/v1/spaces", {"space": s, "genesis": log[0], "envelopes": []}
        )
        expect("space created", status, 201, body)
        admin = login(relay, space, record["devices"]["admin"], "admin")
        status, body = relay.json("POST", f"/v1/spaces/{s}/log", log[1], token=admin)
        expect("member device added to the membership log", status, 201, body)

    member = login(relay, space, record["devices"]["member"], "member")
    if mode == "first":
        status, raw = relay.call(
            "POST", f"/v1/spaces/{s}/batches", batch, "application/octet-stream", member
        )
        expect("batch vector sent", status, 201, raw)
        if json.loads(raw) != {"pos": 1}:
            sys.exit(f"FAIL: batch stored at {raw!r}, expected position 1")
        status, raw = relay.call("PUT", blob_url, blob_bytes, "application/octet-stream", member)
        expect("blob vector stored", status, 201, raw)

    status, body = relay.json("GET", f"/v1/spaces/{s}/batches", token=member)
    expect("batches pulled", status, 200, body)
    if body != {"batches": [{"pos": 1, "data": b64(batch)}], "more": False}:
        sys.exit("FAIL: the pulled batch is not the vector sent, at position 1")
    say(f"ok: the batch vector ({len(batch)} bytes) is pulled back unchanged at position 1")
    status, raw = relay.call("GET", blob_url, token=member)
    expect("blob read", status, 200, raw[:100])
    if raw != blob_bytes:
        sys.exit("FAIL: the blob read is not the vector stored")
    say(f"ok: the blob vector ({len(blob_bytes)} bytes) is read back unchanged")


if __name__ == "__main__":
    main()
