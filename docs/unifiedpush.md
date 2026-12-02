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
another (the user changed distributor), or back. When the target changes, the 20-minute
interval between two wake-ups starts again for it; the same target sent again (the app
registers at each start) changes nothing. `DELETE /v1/spaces/{s}/push` removes it.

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

## The relay never decrypts

The relay holds no key that opens anything: the one-time key of each message is drawn,
used for one ECDH with the phone's public key and dropped. `webpush.py` is the only module
that imports pyca/cryptography, and only what encrypts; `tests/test_never_decrypts.py` pins
the list.

## Not done here

- No test against a real push server or distributor yet: the push servers are fake
  (`httpx.MockTransport`) in the tests.
- The app's side (choosing a distributor, registering with `vapid`, the fallback to FCM) is
  in the mobile repository.
