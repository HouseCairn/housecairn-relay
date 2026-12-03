# UnifiedPush wake-ups

How the relay wakes an Android phone through the UnifiedPush distributor its user chose,
without Google. The maintainer's decision: on Android, **UnifiedPush first** when the phone
has a distributor, **FCM otherwise**; on iOS, APNs. The choice is the app's; the relay takes
any of the three, one target per device. A wake-up never carries data, an identifier of a
space or a token.

Specification followed: UnifiedPush for Android, version **AND_3.1.0**
(<https://unifiedpush.org/developers/spec/android/>), section *Resources* (endpoint, push
message, VAPID public key), with the RFCs it names: RFC 8030 (Web Push), RFC 8291 (message
encryption), RFC 8292 (VAPID). The code is `src/housecairn_relay/webpush.py`.

This page describes the relay's side. The protocol of the mobile repository
([section 3.5](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/protocol.md))
is the reference for both sides and is to be brought in line with it.

## What the app sends and reads

`GET /v1/info` says whether the relay wakes UnifiedPush, and gives its VAPID public key
(87 characters, base64url of the uncompressed P-256 point) when it does:

```json
{"push": {"apns": false, "fcm": true, "unifiedpush": true}, "vapid": "BF...", ...}
```

The app gives `vapid` to its distributor when it registers (the `vapid` extra of
`org.unifiedpush.android.distributor.REGISTER`), then gives the relay the endpoint and the
keys of the registration, in the form of a Web Push subscription:

```http
PUT /v1/spaces/{s}/push
{"platform": "unifiedpush",
 "endpoint": "https://push.example.net/up/...",
 "keys": {"p256dh": "<b64, 65 bytes>", "auth": "<b64, 16 bytes>"}}
```

The same object may be the `push` of `POST /v1/spaces`. `p256dh` is the phone's P-256
public key (uncompressed point, checked to be on the curve), `auth` its 16-byte
authentication secret (RFC 8291 section 3.2); both are base64url without padding (protocol
section 1). They let the relay encrypt for the phone, never decrypt.

A `PUT` replaces the device's target wholly: an FCM token by an endpoint, an endpoint by
another (the user changed distributor), or back. A new APNs or FCM token starts the
20-minute interval between two wake-ups again; **an endpoint never does**, since its host is
chosen by the phone (see [Limits](#limits-no-flood-and-no-wait)). The same target sent again
(the app registers at each start) changes nothing. `DELETE /v1/spaces/{s}/push` removes it.

Refused with `400 bad_request`, without repeating the endpoint: an endpoint of the wrong
form, an endpoint whose name resolves to an address the relay may not reach (below), keys of
the wrong length or not on the curve. A name that gives no answer at the time is taken: it
is resolved and checked again before every wake-up.

## What the relay sends

When a batch is accepted, each other device of the space with an endpoint gets, at most once
every 20 minutes, one Web Push message (RFC 8030 section 5):

```http
POST /up/... HTTP/1.1
Host: push.example.net
TTL: 3600
Urgency: normal
Topic: wake
Content-Encoding: aes128gcm
Content-Type: application/octet-stream
Authorization: vapid t=<JWT ES256>, k=<VAPID public key>

<103 bytes>
```

- The body is `aes128gcm` (RFC 8291 section 3.4): a header of 86 bytes (random salt, record
  size 4096, the relay's one-time P-256 public key) and one record of 17 bytes, whose
  plaintext is empty (the padding delimiter only). AND_3.1.0 requires an encrypted body of 1
  to 4096 bytes: this is the smallest one. The phone's connector opens it to nothing.
- The JWT (RFC 8292 section 2) has `aud` the origin of the endpoint, `exp` 12 hours later,
  and `sub` when `RELAY_VAPID_SUBJECT` is set.
- `Topic: wake` lets a push server replace a wake-up it still holds by the newer one;
  `Urgency: normal` is delivered on battery too.

Answers: 2xx delivered; **404 or 410: the target is deleted** (RFC 8030 section 7.3), as for
APNs and FCM; any other status keeps it. Redirections are not followed (a 3xx is a failure).
The answer's body is never read.

## The endpoint is a request forgery surface

The endpoint comes from a client: without care, a member of a space could make the relay
send requests into the network it runs in (SSRF). The relay therefore:

1. **Takes only** `https://`, port 443 (written or implied), at most 1000 bytes (AND_3.1.0),
   printable ASCII, no user information, no fragment, a host that is a DNS name of at least
   two labels whose last one is not numeric, or a public address. Port 443 only: push
   servers are public HTTPS services, and another port would let a phone reach any service
   of a host.
2. **Resolves the name and refuses the endpoint unless every address it gives is public**:
   not loopback, private (RFC 1918), shared (RFC 6598), link local (where cloud metadata
   services answer, `169.254.169.254`), unique local (ULA, among them `fd00:ec2::254`),
   multicast, reserved, documentation, benchmarking, unspecified; an IPv4 address carried
   in IPv6 (mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96`) is judged by that IPv4 address,
   and 6to4 and Teredo are refused. This is done at registration, and **again before each
   wake-up**.
3. **Connects to the address it vetted**, not to the name: the request goes to that
   address, with the name for the `Host` header, the TLS server name and the certificate
   check. A name that resolves to a public address at registration and to an inner one a
   second later (DNS rebinding) is never connected to: the new answer is vetted, refused,
   and the target is deleted.
4. **Checks again at the socket**: the transport (`webpush.PublicTransport`) connects only to
   a public address on port 443, never to a name, then compares the address of the
   connected socket with it. No proxy of the environment is used.
5. **Bounds the exchange**: 3 seconds to resolve, 5 seconds for each phase (connection, TLS,
   sending, waiting), 10 seconds for the whole exchange, no redirection, no retry, no
   connection kept open, the answer's body never read (its headers are bounded by the HTTP
   library, 100 KiB).
6. **Logs the host only**: an endpoint is a capability URL (whoever knows it can push to the
   phone), so neither it nor the keys are written to a log or given back in an answer.
   httpx, which logs each URL, stays at `WARNING`.

`tests/test_unifiedpush.py` covers each class of refused address (as a literal and as the
answer of a name), a name that mixes public and inner addresses, DNS rebinding between
registration and wake-up, every redirection status, 404 and 410, the logs, the RFC 8291
vector of appendix A and the VAPID signature checked with the public key the header gives.

## Limits: no flood, and no wait

The host of an endpoint is any public host a phone names: the relay must neither become a
way to flood it with requests, nor let a host that never answers slow the wake-ups of the
other families.

- **One wake-up per device and interval, whatever its target.** A device is woken through
  UnifiedPush once per `RELAY_WAKE_INTERVAL` (1200 seconds). A new endpoint does not start
  the interval again, and neither does a removal followed by a new registration, nor a
  detour through an FCM token: the wake-ups sent are counted per device, apart from the
  device's target.
- **A limit per host**: at most `RELAY_UNIFIEDPUSH_WAKES_PER_HOST` wake-ups (1200, one every
  3 seconds on average) to one host within `RELAY_UNIFIEDPUSH_HOST_WINDOW` (3600 seconds),
  from every space of the relay. The window slides: a wake-up counts for exactly one window
  after it was sent. Beyond it, the wake-up is not sent (the log says
  `UnifiedPush wake-ups to <host> are over the limit of the host.`), the target is kept and
  the device is woken by a later batch. A relay that serves many families through one public
  distributor may raise it.
- **A limit per resolved address**: at most `RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS` wake-ups
  (1200) to one IP address within the same window. It is counted on the address the exchange
  connects to (the one the relay vetted and the transport checks on the socket), not on the
  name: a wildcard record gives a phone as many distinct names as it wishes, all leading to
  one address, and the limit per host alone would not hold. Beyond it, the wake-up is not
  sent (`UnifiedPush wake-ups to <host> are over the limit of the address.`), the target is
  kept, and the device waits `RELAY_WAKE_INTERVAL` before its next wake-up. The count is taken when the wake-up is about to be sent, so a wake-up the relay
  dropped before (host busy, name refused) is not counted. What is not guaranteed: a
  distributor reachable through several addresses (round-robin DNS) is limited per address
  that answered, not as a whole; the limit per host still bounds it by name.
- The counts are kept in the database, shared by every process of the relay, as SHA-256
  digests (neither the host, the address nor the device in clear), and removed by
  `prune_relay` once out of their window. Two threads, of one process or of two, counting at the same instant on
  PostgreSQL may each send one over the limit; SQLite serialises them.
- **Threads of their own.** APNs, FCM and the gateway are woken by two threads of each
  process; UnifiedPush endpoints by `RELAY_UNIFIEDPUSH_THREADS` (8) others, one wake-up per
  job, and their names are resolved by a resolver of their own (not the one of the
  registrations). An endpoint that never answers holds a UnifiedPush thread for 13 seconds
  at most (3 to resolve, 10 for the exchange), and never delays APNs or FCM.
- **At most `RELAY_UNIFIEDPUSH_PER_HOST` (2) per host and per address**, waiting or in
  flight, in each process: a wake-up beyond it is dropped at once (`was dropped: the host is
  busy` in the log), not queued, so a host that never answers holds two threads, never all.
  The limit per address covers many names that lead to one address.
- **A name whose lookup hangs** holds one lookup, which every wake-up of that name waits for
  (3 seconds at most), never a thread more: the system resolver cannot be interrupted, and
  names that hang do not make the others fail as unresolved.

`tests/test_unifiedpush.py` measures these: four endpoints that never answer, then an APNs
wake-up, which leaves at once; four names whose lookup hangs, then an endpoint that is
woken at once; a new endpoint, a removal or an FCM detour before each batch, still one
wake-up per interval; the sliding windows per host and per address (fifty names, one address).

## The relay never decrypts

The relay holds no key that opens anything: the one-time key of each message is drawn,
used for one ECDH with the phone's public key and dropped. `webpush.py` is the only module
that imports pyca/cryptography, and only what encrypts; `tests/test_never_decrypts.py` pins
the list.

## Test mode: the push server of a test network

A continuous integration that proves a real wake-up (relay, then a ntfy server in a
container, then the distributor of an emulator, then a sync) needs what the relay refuses
above, rightly: plain HTTP, a private address of the Docker network, a port other than 443.
Two settings open exactly that, for the origins named and nothing else
(`src/housecairn_relay/testmode.py`):

- `RELAY_TEST_MODE=true`, never true by default;
- `RELAY_TEST_PUSH_ORIGINS`, comma-separated origins, each written exactly
  `scheme://host:port`: `http` or `https`, a DNS name (one label is enough, `ntfy`) or an IP
  address, an explicit port, nothing after it. For example `http://ntfy:80`.

An endpoint whose origin is one of them (`http://ntfy/up...?up=1` is `http://ntfy:80`) may
be HTTP, on that port, at any address its name gives. **Everything else is unchanged**: an
endpoint of any other origin is vetted as above, even when its name leads into the same
network (another port of the same host, HTTPS to it, another container, the ntfy server by
its address: all refused); the relay still connects to the address it resolved and checks
it at the socket (only that address and port, only during that wake-up); no redirection,
the same delays, the same limits per host and per address, the same empty encrypted
message, the host alone in the log. There is no switch that opens private addresses as a
whole.

**Never on a relay others use.** A listed origin is trusted wholly: a phone could make the
relay send requests to it, over HTTP, without any check of the address. The relay therefore
refuses to start:

- with `RELAY_TEST_PUSH_ORIGINS` and without `RELAY_TEST_MODE=true`:
  `RELAY_TEST_PUSH_ORIGINS is set without RELAY_TEST_MODE=true: ...`;
- with `RELAY_TEST_MODE=true` and a setting of a relay in production: push credentials
  (`RELAY_APNS_*`, `RELAY_FCM_SERVICE_ACCOUNT_FILE`), a push gateway (`RELAY_PUSH_GATEWAY`),
  the gateway mode, or a reverse proxy in front of it (`RELAY_PROXIES` above 0):
  `RELAY_TEST_MODE=true with settings of a relay in production (...)`;
- with an origin not written exactly (`http://ntfy` without its port, a path, a wildcard).

The container stops before its migrations with `housecairn-relay: refused to start: <the
reason>`. `manage.py check --deploy` fails in test mode (`housecairn_relay.E001`), and each
process logs at start: `TEST MODE: UnifiedPush endpoints of http://ntfy:80 are reached over
HTTP, on the port of their origin, at private addresses. Never use it on a relay others use.`

The CI of this repository runs it on every pull request (`.github/scripts/image-unifiedpush.sh`,
in the `Image` job): the image under test and `binwiederhier/ntfy` on one Docker network, the
relay with `RELAY_TEST_PUSH_ORIGINS=http://ntfy:80`. A device registers
`http://ntfy/<topic>?up=1`, a subscriber reads the topic, another device sends a batch, and
the subscriber receives the 103 bytes of the wake-up, which the phone's keys open to nothing.
The same run checks the refusals at start, `check --deploy`, the four origins not listed,
and that the log never names the topic. [Self-hosting](self-hosting.md#test-mode-ntfy-in-a-test-network)
gives the Compose file of such a test network.

`tests/test_test_mode.py` covers the settings and every refusal; `tests/test_unifiedpush.py`
the endpoints taken and refused with the setting active, the wake-up, and the transport.

## Not done here

- No test against the push servers of real distributors on the Internet: the tests use fake
  ones (`httpx.MockTransport`), and the CI one ntfy server in a container, in test mode.
- The app's side (choosing a distributor, registering with `vapid`, the fallback to FCM) is
  in the mobile repository.
