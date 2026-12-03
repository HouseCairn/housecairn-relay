# SPDX-License-Identifier: AGPL-3.0-only
"""UnifiedPush wake-ups: one Web Push message to an endpoint a phone gave (protocol section
3.5, push part).

Specification followed: UnifiedPush for Android, version AND_3.1.0
(https://unifiedpush.org/developers/spec/android/), section "Resources":

- the *endpoint* is the URL of a push resource of RFC 8030, at most 1000 bytes. It is a
  capability URL: whoever knows it can push to the phone, so it is a secret, never written
  to a log (the host alone is) and never given back in an answer;
- the *push message* is the raw body POSTed to the endpoint, 1 to 4096 bytes, encrypted as
  RFC 8291 says, with the P-256 key and the 16-byte authentication secret the phone gave
  with the endpoint;
- the *VAPID public key* (RFC 8292) is a P-256 point in uncompressed form, base64url: 87
  characters. The app reads it from ``GET /v1/info`` and gives it to its distributor when it
  registers; some push servers refuse a message without it.

The message is RFC 8030 section 5: ``POST`` with ``TTL``, ``Urgency`` and ``Topic``, and
``Authorization: vapid t=<JWT>, k=<public key>`` (RFC 8292 section 3). Its plaintext is
empty: the encrypted record holds the padding delimiter only (103 bytes on the wire). A
wake-up carries no data, no identifier of a space and no token.

**The endpoint is chosen by a client, so it is a request forgery surface (SSRF).** It is
taken only as ``https://`` on port 443, without user information or fragment, with a DNS
name or a public address. The name is resolved, and every address it gives must be public
(:func:`is_public`); then the relay connects to *that* address, with the name kept for the
``Host`` header, the TLS server name and the certificate check (``sni_hostname``). A name
that resolves elsewhere a second later (DNS rebinding) is never connected to. The transport
checks the address once more just before connecting and the address of the connected
socket after, follows no redirection, bounds every phase (5 s) and the whole exchange
(10 s), and never reads the answer's body: only its status is used.

**Tests only**: with ``RELAY_TEST_MODE`` on, an endpoint whose origin is written exactly in
``RELAY_TEST_PUSH_ORIGINS`` (``testmode.py``) may be ``http://``, on the port of its origin,
with a name of one label, at any address its name gives: the ntfy server of a test network.
The connection still goes to the address resolved, checked at the socket, with the same
delays, no redirection and the same limits. Any other endpoint is vetted as above.

This module is the only one of the relay that imports ``cryptography``, to *encrypt* the
empty wake-up with the phone's public key (RFC 8291): it never decrypts anything, and holds
no key able to (``tests/test_never_decrypts.py``).
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx
import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings

from . import testmode

ENDPOINT_MAX = 1000  # bytes (AND_3.1.0, Resources, "Endpoint")
# Port 443 only: push servers are public HTTPS services; another port would let a phone
# reach any service of a host (a mail or database port of a public address).
PORT = 443
KEY_BYTES = 65  # an uncompressed P-256 point
AUTH_BYTES = 16  # RFC 8291 section 3.2
RECORD_SIZE = 4096  # the "rs" of the single record (RFC 8291 section 4)
TTL = 3600  # seconds a push server may keep the wake-up (RFC 8030 section 5.2)
URGENCY = "normal"  # delivered on battery too (RFC 8030 section 5.3, AND_3.1.0 MESSAGE)
TOPIC = "wake"  # a newer wake-up replaces one not yet delivered (RFC 8030 section 5.4)
VAPID_LIFETIME = 12 * 3600  # RFC 8292 section 2: at most 24 hours
DNS_TIMEOUT = 3.0
TIMEOUT = 5.0  # each phase: connection, TLS, sending, waiting for the answer
DEADLINE = 10.0  # the whole exchange with one push server

_PRINTABLE = re.compile(r"[\x21-\x7e]+")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_TOP_LABEL = re.compile(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
# NAT64 (RFC 6052): an IPv6 address that stands for the IPv4 address in its last 32 bits.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")

Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class Refused(Exception):  # noqa: N818 -- a refusal of the endpoint, as wire.Rejected
    """The endpoint, or the address its name gives, is not one the relay may reach."""


class Unresolved(Exception):  # noqa: N818 -- the name gave no answer in time
    """The name of the endpoint could not be resolved now."""


# --- The endpoint --------------------------------------------------------------------------


def _ip(text: str) -> Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def is_public(address: Address) -> bool:
    """A global unicast address: not loopback, private (RFC 1918), shared (RFC 6598), link
    local (cloud metadata services among them), unique local (ULA), multicast, reserved,
    documentation or unspecified. An IPv4 address within IPv6 (mapped, NAT64, 6to4, Teredo)
    is judged by the IPv4 address it carries, or refused."""
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return is_public(address.ipv4_mapped)
        if address in _NAT64:
            return is_public(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
        if address.sixtofour is not None or address.teredo is not None:
            return False
    return address.is_global and not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


@dataclass(frozen=True)
class Endpoint:
    """An endpoint as the relay takes it: a host (a lower-case DNS name, or a public
    address) and the path with its query; ``https`` on port 443, unless its origin is one
    of ``RELAY_TEST_PUSH_ORIGINS`` (``test``). Its ``repr`` shows the host only."""

    host: str
    path: str
    scheme: str = "https"
    port: int = PORT
    test: bool = False

    def __repr__(self) -> str:  # never the path: it is the secret of the capability URL
        return f"Endpoint({self.host})"

    @property
    def netloc(self) -> str:
        return f"[{self.host}]" if ":" in self.host else self.host

    @property
    def _port(self) -> str:
        return "" if self.port == testmode.DEFAULT_PORTS[self.scheme] else f":{self.port}"

    @property
    def authority(self) -> str:
        """The ``Host`` header: the host, and the port when it is not the scheme's."""
        return self.netloc + self._port

    @property
    def origin(self) -> str:
        """The ``aud`` of the VAPID token (RFC 8292 section 2)."""
        return f"{self.scheme}://{self.authority}"

    def url_at(self, address: Address) -> str:
        """The endpoint's URL with the vetted address in place of the name."""
        at = f"[{address.compressed}]" if address.version == 6 else address.compressed
        return f"{self.scheme}://{at}{self._port}{self.path}"


def listed_origins() -> tuple[str, ...]:
    """``RELAY_TEST_PUSH_ORIGINS``, only while ``RELAY_TEST_MODE`` is on."""
    if not getattr(settings, "RELAY_TEST_MODE", False):
        return ()
    return tuple(getattr(settings, "RELAY_TEST_PUSH_ORIGINS", ()))


def _test_endpoint(text: str) -> Endpoint | None:
    """The endpoint, when its origin is exactly one of :func:`listed_origins`."""
    origins = listed_origins()
    if not origins:
        return None
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname or ""
    if scheme not in testmode.DEFAULT_PORTS or not host or "@" in parts.netloc:
        return None
    port = testmode.DEFAULT_PORTS[scheme] if port is None else port
    if testmode.key(scheme, host, port) not in origins:
        return None
    literal = _ip(host)
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    return Endpoint(literal.compressed if literal else host, path, scheme, port, test=True)


def parse_endpoint(text: object) -> Endpoint:
    """Checks the form of an endpoint, and the address when the host is one. The name of a
    host is resolved later (:func:`resolve`). The refusal never repeats the URL."""
    if (
        not isinstance(text, str)
        or len(text.encode("utf-8")) > ENDPOINT_MAX
        or not _PRINTABLE.fullmatch(text)
        or "#" in text
        or "\\" in text
    ):
        raise Refused("not a URL")
    listed = _test_endpoint(text)
    if listed is not None:
        return listed
    parts = urlsplit(text)
    if parts.scheme.lower() != "https":
        raise Refused("not https")
    if "@" in parts.netloc:
        raise Refused("user information")
    try:
        port = parts.port
    except ValueError:
        raise Refused("port") from None
    if port not in (None, PORT):
        raise Refused("port")
    host = parts.hostname or ""
    literal = _ip(host)
    if literal is not None:
        if not is_public(literal):
            raise Refused("address")
        host = literal.compressed
    else:
        labels = host.split(".")
        if (
            len(host) > 253
            or len(labels) < 2
            or not all(_LABEL.fullmatch(label) for label in labels)
            or not _TOP_LABEL.fullmatch(labels[-1])  # never all digits: "127.1", "0x7f.1"
        ):
            raise Refused("host")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return Endpoint(host, path)


def host_of(text: str) -> str:
    """The host of a stored endpoint, for a log line; never the rest of the URL."""
    try:
        return parse_endpoint(text).host
    except Refused:
        return "?"


def _getaddrinfo(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, PORT, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    return [str(info[4][0]) for info in infos]


# Set by the tests to a fake resolver: no name is resolved on the network.
resolver: Callable[[str], Iterable[str]] = _getaddrinfo


def _resolve_now(host: str) -> list[str]:
    return list(resolver(host))


class Resolver:
    """Resolves names in threads of its own, each lookup waited for ``DNS_TIMEOUT`` at
    most. The system resolver cannot be interrupted: a lookup that hangs keeps its thread
    until the system gives up. So a name has one lookup in flight at most, which every
    caller of that name waits for, and a name that hangs holds one thread, never more:
    names that hang cannot take the threads of the others."""

    def __init__(self, workers: int, prefix: str) -> None:
        self._workers, self._prefix = workers, prefix
        self._pool: ThreadPoolExecutor | None = None
        self._pending: dict[str, Future[list[str]]] = {}
        self._lock = threading.Lock()

    def _forget(self, host: str, done: Future[list[str]]) -> None:
        with self._lock:
            if self._pending.get(host) is done:
                del self._pending[host]

    def lookup(self, host: str) -> list[str]:
        new = False
        with self._lock:
            pending = self._pending.get(host)
            if pending is None:
                if self._pool is None:
                    self._pool = ThreadPoolExecutor(self._workers, thread_name_prefix=self._prefix)
                pending = self._pool.submit(_resolve_now, host)
                self._pending[host] = pending
                new = True
        if new:  # outside the lock: a lookup already done calls back in this thread
            pending.add_done_callback(lambda done: self._forget(host, done))
        return pending.result(timeout=DNS_TIMEOUT)


# Registrations (the request of the phone) and wake-ups (the threads of push.py) never wait
# for the same threads.
registration_resolver = Resolver(4, "relay-dns")
wake_resolver = Resolver(32, "relay-dns-wake")


def resolve_public(host: str, using: Resolver | None = None) -> Address:
    """The address to connect to: the host when it is an address, otherwise the first one
    its name gives, each of which must be public (:class:`Refused` otherwise).
    :class:`Unresolved` when the name gives no answer within ``DNS_TIMEOUT``."""
    literal = _ip(host)
    if literal is not None:
        if not is_public(literal):
            raise Refused("address")
        return literal
    try:
        found = (using or registration_resolver).lookup(host)
    except (FutureTimeout, OSError, UnicodeError):
        raise Unresolved from None
    addresses = [_ip(str(text).split("%")[0]) for text in found]
    if not addresses:
        raise Unresolved
    if not all(a is not None and is_public(a) for a in addresses):
        raise Refused("address")
    first = addresses[0]
    assert first is not None  # noqa: S101 -- checked by the line above, for mypy
    return first


def resolve(endpoint: Endpoint, using: Resolver | None = None) -> Address:
    """The address to connect to for ``endpoint``: :func:`resolve_public` of its host, or,
    for an endpoint of ``RELAY_TEST_PUSH_ORIGINS``, the first address its name gives,
    private or not (the test network's push server)."""
    if not endpoint.test:
        return resolve_public(endpoint.host, using)
    literal = _ip(endpoint.host)
    if literal is not None:
        return literal
    try:
        found = (using or registration_resolver).lookup(endpoint.host)
    except (FutureTimeout, OSError, UnicodeError):
        raise Unresolved from None
    addresses = [_ip(str(text).split("%")[0]) for text in found]
    if not addresses or addresses[0] is None:
        raise Unresolved
    return addresses[0]


# --- Encryption (RFC 8291) and VAPID (RFC 8292) --------------------------------------------


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def is_p256_point(data: bytes) -> bool:
    """RFC 8291 section 7: the public key of the phone is a point of the P-256 curve."""
    if len(data) != KEY_BYTES or data[0] != 4:
        return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
    except ValueError:
        return False
    return True


def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def encrypt(
    ua_public: bytes,
    auth_secret: bytes,
    plaintext: bytes = b"",
    *,
    salt: bytes | None = None,
    sender_secret: int | None = None,
) -> bytes:
    """The ``aes128gcm`` body of a push message (RFC 8291 section 3.4, RFC 8188 section
    2.1): a header of 86 bytes (salt, record size, the relay's one-time public key) and one
    record. ``salt`` and ``sender_secret`` (the one-time private scalar) are drawn for each
    message; the tests set them to the values of RFC 8291 appendix A."""
    if not is_p256_point(ua_public) or len(auth_secret) != AUTH_BYTES:
        raise ValueError("not a key of RFC 8291")
    salt = salt if salt is not None else os.urandom(16)
    curve = ec.SECP256R1()
    sender = (
        ec.generate_private_key(curve)
        if sender_secret is None
        else ec.derive_private_key(sender_secret, curve)
    )
    as_public = sender.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    shared = sender.exchange(
        ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, ua_public)
    )
    ikm = _hkdf(auth_secret, shared, b"WebPush: info\x00" + ua_public + as_public, 32)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    record = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)
    if len(record) > RECORD_SIZE:
        raise ValueError("over one record")
    return salt + struct.pack("!IB", RECORD_SIZE, len(as_public)) + as_public + record


@dataclass(frozen=True)
class Vapid:
    """The relay's VAPID key: its PEM text (signs) and its public point (announced)."""

    pem: str
    public: bytes
    subject: str = ""

    def __repr__(self) -> str:  # never the key
        return "Vapid()"

    @property
    def public_b64(self) -> str:
        return _b64(self.public)


def load_vapid(pem: str, subject: str = "") -> Vapid:
    """A P-256 private key in PEM (PKCS #8 or SEC 1). ``ValueError`` otherwise, or when the
    subject is neither ``mailto:`` nor ``https:`` (RFC 8292 section 2.1)."""
    if subject and not subject.startswith(("mailto:", "https://")):
        raise ValueError("RELAY_VAPID_SUBJECT is not a mailto: or https: URL")
    key = serialization.load_pem_private_key(pem.encode("ascii"), password=None).public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("not a P-256 key")
    public = key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return Vapid(pem, public, subject)


def new_vapid_pem() -> str:
    """A new P-256 private key, PEM PKCS #8: ``manage.py vapid_key``."""
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def authorization(vapid: Vapid, endpoint: Endpoint, now: float | None = None) -> str:
    """``vapid t=<JWT ES256>, k=<public key>`` (RFC 8292 sections 2 and 3)."""
    issued = int(time.time() if now is None else now)
    claims: dict[str, Any] = {"aud": endpoint.origin, "exp": issued + VAPID_LIFETIME}
    if vapid.subject:
        claims["sub"] = vapid.subject
    token = jwt.encode(claims, vapid.pem, algorithm="ES256", headers={"typ": "JWT"})
    return f"vapid t={token}, k={vapid.public_b64}"


def headers(vapid: Vapid, endpoint: Endpoint) -> dict[str, str]:
    """The headers of a push message (RFC 8030 section 5, RFC 8291 section 4)."""
    return {
        "host": endpoint.authority,
        "ttl": str(TTL),
        "urgency": URGENCY,
        "topic": TOPIC,
        "content-encoding": "aes128gcm",
        "content-type": "application/octet-stream",
        "authorization": authorization(vapid, endpoint),
    }


# --- The transport -------------------------------------------------------------------------

clock: Callable[[], float] = time.monotonic  # replaced by the test of the deadline


class _Stream(httpcore.NetworkStream):
    """A connection with a deadline for the whole exchange: every read and write waits at
    most what is left of it."""

    def __init__(self, inner: httpcore.NetworkStream, deadline: float) -> None:
        self._inner, self._deadline = inner, deadline

    def _left(self, timeout: float | None, late: type[Exception]) -> float:
        left = self._deadline - clock()
        if left <= 0:
            raise late("the push server took too long")
        return left if timeout is None else min(timeout, left)

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._inner.read(max_bytes, self._left(timeout, httpcore.ReadTimeout))

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._inner.write(buffer, self._left(timeout, httpcore.WriteTimeout))

    def close(self) -> None:
        self._inner.close()

    def start_tls(
        self,
        ssl_context: Any,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        left = self._left(timeout, httpcore.ConnectTimeout)
        return _Stream(self._inner.start_tls(ssl_context, server_hostname, left), self._deadline)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


def _peer(stream: httpcore.NetworkStream) -> Address | None:
    sock = stream.get_extra_info("socket")
    try:
        name = sock.getpeername() if sock is not None else None
    except OSError:
        return None
    return _ip(str(name[0]).split("%")[0]) if name else None


# The one address and port of a test push server the current wake-up may connect to, set by
# :func:`connecting_to` around the exchange with an endpoint of RELAY_TEST_PUSH_ORIGINS.
_test_target: ContextVar[tuple[Address, int] | None] = ContextVar("test_target", default=None)


@contextmanager
def connecting_to(endpoint: Endpoint, address: Address) -> Iterator[None]:
    """Within it, :class:`PublicBackend` may also connect to ``address`` on the endpoint's
    port, when the endpoint is of ``RELAY_TEST_PUSH_ORIGINS``; otherwise it changes
    nothing."""
    if not endpoint.test:
        yield
        return
    token = _test_target.set((address, endpoint.port))
    try:
        yield
    finally:
        _test_target.reset(token)


class PublicBackend(httpcore.NetworkBackend):
    """Connects to a public address on port 443 only, never to a name, and checks the
    address of the socket once connected. Within :func:`connecting_to` for an endpoint of
    ``RELAY_TEST_PUSH_ORIGINS``, also to the one address and port it names."""

    def __init__(self, inner: httpcore.NetworkBackend | None = None) -> None:
        self._inner = inner or httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        address = _ip(host)
        if address is None or not (
            (is_public(address) and port == PORT) or _test_target.get() == (address, port)
        ):
            raise httpcore.ConnectError("refused: not a public address on port 443")
        deadline = clock() + DEADLINE
        stream = self._inner.connect_tcp(host, port, timeout, local_address, socket_options)
        if _peer(stream) != address:
            stream.close()
            raise httpcore.ConnectError("refused: connected elsewhere")
        return _Stream(stream, deadline)

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise httpcore.ConnectError("refused: not a TCP connection")

    def sleep(self, seconds: float) -> None:  # pragma: no cover -- no retry is configured
        time.sleep(seconds)


class PublicTransport(httpx.HTTPTransport):
    """HTTP/1.1 through :class:`PublicBackend`: no proxy of the environment, no retry, no
    connection kept open between two wake-ups (each one has its own deadline)."""

    def __init__(self, backend: httpcore.NetworkBackend | None = None) -> None:
        super().__init__(trust_env=False, retries=0)
        self._pool = httpcore.ConnectionPool(
            ssl_context=httpx.create_ssl_context(trust_env=False),
            max_connections=8,
            max_keepalive_connections=0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=backend or PublicBackend(),
        )
