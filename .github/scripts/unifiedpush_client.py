# SPDX-License-Identifier: AGPL-3.0-only
"""A real UnifiedPush wake-up through a ntfy server, for image-unifiedpush.sh.

Usage: python unifiedpush_client.py <relay URL> <ntfy origin> <fixtures directory>

Runs in a container of the relay's image (it has PyNaCl and pyca/cryptography), on the
Docker network of the relay under test and of a ntfy server, the relay started with
``RELAY_TEST_MODE=true`` and ``RELAY_TEST_PUSH_ORIGINS=<ntfy origin>``:

1. ``GET /v1/info`` announces UnifiedPush and the relay's VAPID key;
2. with the setting active, endpoints of origins not listed are refused with 400 (another
   port of the ntfy host, HTTPS, the relay's own host, the ntfy server by its address);
3. the admin device of the protocol vectors registers a ntfy endpoint (a topic drawn here,
   the form ntfy gives a distributor: ``<origin>/up<random>?up=1``) and its keys;
4. a subscriber reads the topic (``GET /<topic>/json``), then the member device sends a
   batch: the relay wakes the admin device through ntfy;
5. the subscriber receives the message ntfy relays: 103 bytes of ``aes128gcm`` that the
   phone's keys open to nothing (RFC 8291). Decrypting here is the phone's part: the
   relay itself never decrypts (tests/test_never_decrypts.py covers src/ only).

Prints one line per step, and the topic on a line ``topic: <topic>`` so that the caller can
check the relay's log never names it. Exits non-zero at the first unexpected answer.
"""

from __future__ import annotations

import base64
import http.client
import json
import queue
import secrets
import socket
import sys
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from image_client import Relay, b64, expect, login, say

WAIT = 30.0  # seconds for ntfy to start, and for the wake-up to arrive


def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


class Phone:
    """The keys a UnifiedPush connector makes for a registration (RFC 8291 section 2)."""

    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.auth = secrets.token_bytes(16)
        self.public = self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )

    def open(self, body: bytes) -> bytes:
        salt, rs, idlen = body[:16], int.from_bytes(body[16:20]), body[20]
        if (rs, idlen) != (4096, 65):
            sys.exit(f"FAIL: record size {rs} and key length {idlen}, expected 4096 and 65")
        as_public, record = body[21 : 21 + idlen], body[21 + idlen :]
        sender = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_public)
        shared = self.key.exchange(ec.ECDH(), sender)
        ikm = _hkdf(self.auth, shared, b"WebPush: info\x00" + self.public + as_public, 32)
        cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
        nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
        plain = AESGCM(cek).decrypt(nonce, record, None)
        if not plain.endswith(b"\x02"):
            sys.exit("FAIL: the record has no padding delimiter of a last record")
        return plain[:-1].rstrip(b"\x00")


class Ntfy:
    def __init__(self, origin: str) -> None:
        parts = urlsplit(origin)
        self.host = parts.hostname or "ntfy"
        self.port = parts.port or 80

    def connection(self, timeout: float) -> http.client.HTTPConnection:
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)

    def wait_healthy(self) -> None:
        for _ in range(int(WAIT)):
            try:
                conn = self.connection(2)
                conn.request("GET", "/v1/health")
                answer = conn.getresponse()
                if answer.status == 200 and json.loads(answer.read()).get("healthy"):
                    say("ok: ntfy answers /v1/health")
                    return
            except (OSError, ValueError):
                pass
            threading.Event().wait(1)
        sys.exit("FAIL: ntfy did not become healthy")

    def subscribe(self, topic: str, events: queue.Queue[dict[str, Any]]) -> None:
        """Reads the topic as a subscriber does, one JSON object a line, into ``events``."""
        conn = self.connection(WAIT + 5)
        conn.request("GET", f"/{topic}/json")
        answer = conn.getresponse()
        if answer.status != 200:
            events.put({"event": "error", "status": answer.status})
            return
        while True:
            line = answer.readline()
            if not line:
                return
            events.put(json.loads(line))


def next_event(events: queue.Queue[dict[str, Any]], wanted: str) -> dict[str, Any]:
    while True:
        try:
            event = events.get(timeout=WAIT)
        except queue.Empty:
            sys.exit(f"FAIL: no {wanted} event from ntfy within {WAIT:g} s")
        if event.get("event") == wanted:
            return event
        if event.get("event") not in ("open", "keepalive"):
            sys.exit(f"FAIL: unexpected event from ntfy: {event!r}"[:300])


def main() -> None:
    relay_url, origin, fixtures = sys.argv[1], sys.argv[2].rstrip("/"), Path(sys.argv[3])
    record = json.loads((fixtures / "protocol_vectors_record.json").read_text("utf-8"))
    data = json.loads((fixtures / "protocol_vectors_data.json").read_text("utf-8"))
    space = bytes.fromhex(record["space"])
    log = record["record"]["valid"]["log"]
    batch = bytes.fromhex(data["batch"]["valid"][0]["bytes"])
    relay, ntfy, s = Relay(relay_url), Ntfy(origin), b64(space)
    ntfy.wait_healthy()

    status, info = relay.json("GET", "/v1/info")
    expect("GET /v1/info", status, 200, info)
    if info["push"]["unifiedpush"] is not True or len(info.get("vapid") or "") != 87:
        sys.exit(f"FAIL: UnifiedPush is not announced with a VAPID key: {info!r}"[:300])
    say("ok: UnifiedPush announced, with the relay's VAPID public key (87 characters)")

    status, body = relay.json(
        "POST", "/v1/spaces", {"space": s, "genesis": log[0], "envelopes": []}
    )
    expect("space created", status, 201, body)
    admin = login(relay, space, record["devices"]["admin"], "admin")
    status, body = relay.json("POST", f"/v1/spaces/{s}/log", log[1], token=admin)
    expect("member device added to the membership log", status, 201, body)

    phone = Phone()
    keys = {"p256dh": b64(phone.public), "auth": b64(phone.auth)}
    topic = "up" + secrets.token_hex(6)
    say(f"topic: {topic}")

    # With the setting active, an origin not listed is refused as without it.
    relay_host = urlsplit(relay_url)
    address = socket.getaddrinfo(ntfy.host, ntfy.port, type=socket.SOCK_STREAM)[0][4][0]
    at = f"[{address}]" if ":" in address else address
    refused = {
        "another port of the ntfy host": f"http://{ntfy.host}:{ntfy.port + 1}/{topic}?up=1",
        "HTTPS to the ntfy host": f"https://{ntfy.host}/{topic}?up=1",
        "the relay's own host": f"http://{relay_host.hostname}:{relay_host.port}/{topic}",
        "the ntfy server by its private address": f"http://{at}:{ntfy.port}/{topic}?up=1",
    }
    for what, endpoint in refused.items():
        status, raw = relay.call(
            "PUT",
            f"/v1/spaces/{s}/push",
            json.dumps({"platform": "unifiedpush", "endpoint": endpoint, "keys": keys}).encode(),
            token=admin,
        )
        expect(f"refused, not listed: {what}", status, 400, raw)
        if topic.encode() in raw:
            sys.exit("FAIL: the refusal repeats the endpoint")

    endpoint = f"{origin}/{topic}?up=1"
    status, raw = relay.call(
        "PUT",
        f"/v1/spaces/{s}/push",
        json.dumps({"platform": "unifiedpush", "endpoint": endpoint, "keys": keys}).encode(),
        token=admin,
    )
    expect("ntfy endpoint of the listed origin registered for the admin device", status, 204, raw)

    events: queue.Queue[dict[str, Any]] = queue.Queue()
    threading.Thread(target=ntfy.subscribe, args=(topic, events), daemon=True).start()
    next_event(events, "open")
    say("ok: subscribed to the topic")

    member = login(relay, space, record["devices"]["member"], "member")
    status, raw = relay.call(
        "POST", f"/v1/spaces/{s}/batches", batch, "application/octet-stream", member
    )
    expect("batch sent by the member device", status, 201, raw)

    message = next_event(events, "message")
    if message.get("encoding") != "base64":
        sys.exit(f"FAIL: ntfy did not relay a binary message: {message!r}"[:300])
    body = base64.b64decode(message["message"])
    extra = set(message) - {"id", "time", "expires", "event", "topic", "message", "encoding"}
    if extra:
        sys.exit(f"FAIL: the message has more than a body: {sorted(extra)}")
    say(f"ok: the subscriber received a message of {len(body)} bytes through ntfy")
    if len(body) != 103:
        sys.exit(f"FAIL: the wake-up is {len(body)} bytes, expected 103")
    if phone.open(body) != b"":
        sys.exit("FAIL: the wake-up is not empty")
    say("ok: the phone's keys open it (RFC 8291 aes128gcm) to an empty wake-up")
    for secret in (s, b64(bytes.fromhex(record["devices"]["admin"]["id"]))):
        if secret.encode() in body:
            sys.exit("FAIL: the wake-up holds an identifier")


if __name__ == "__main__":
    main()
