# HouseCairn relay

**Your home's upkeep, remembered for you.** [HouseCairn](https://github.com/HouseCairn/housecairn)
remembers the recurring upkeep of each room and appliance, keeps your repairs and projects with
their quotes and contractors, and shows what your home costs you in a year.

This repository is the relay of the [HouseCairn phone app](https://github.com/HouseCairn/housecairn-mobile):
a mailbox for the encrypted data of a household's phones, so that everyone in the household sees
the same homes. The phones encrypt everything before it leaves them; the relay stores what they
send and gives it back, and it holds no key that could open it. It verifies signatures, so that
only the phones of a household can write to its space, and never decrypts anything. It is for
the people who want to run the sync of the app on their own server, and for developers of the
protocol.

**[Self-hosting the relay](docs/self-hosting.md)** (for testing, see Status) &nbsp;·&nbsp;
**[The protocol it implements](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/protocol.md)**

![status: in development](https://img.shields.io/badge/status-in%20development-lightgrey.svg)

## Status

**In development, not usable yet.** No version is released. A container image is published
from `main`, with the tags `edge` and `sha-<commit>`: see
[Self-hosting the relay](docs/self-hosting.md).

<details>
<summary>What the code does today, from the
<a href="https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/protocol.md">protocol</a></summary>

- `GET /v1/info`;
- creating a space with its first record and key envelopes (`POST /v1/spaces`);
- authentication of a phone by a signed nonce, which gives a bearer token valid one hour,
  stored hashed (`POST /v1/auth/challenge`, `POST /v1/auth/token`);
- the membership log, verified from its first record before each new one is stored
  (section 2.5), the key envelopes of the calling device, the head of a space, deleting a
  space, and finding a space from its recovery key (section 3.2);
- rules the relay holds beyond the shapes of the protocol: one space per recovery key, key
  envelopes signed by an admin or the recovery key (section 2.6) and stored once, a nonce
  used once even by two requests at the same time, the same answer for every refused
  authentication, and a 4xx of section 3.6, never a server error, on input that is not what
  the protocol gives (`too_large` 413 over a limit).

- batches (section 3.3): checked (magic, version, space, device of the token and not removed,
  current or previous epoch, signature, padded size) and stored as they came, at a position
  that grows by one per accepted batch; the same `(device, seq)` again answers the same
  position, other bytes a 409; the pull after a position, by pages, answers 410 before
  `oldest_pos`, the position of the last batch the retention dropped;
- snapshots and blobs (sections 2.4 and 2.9), as files with names drawn by the relay in
  `RELAY_FILES_DIR`, written to a temporary file and renamed; the header and signature of a
  snapshot are checked, only the magic and the size of a blob;
- the retention of section 3.3: two snapshots are kept, the two with the greatest `covers`
  (the more recent first when two cover the same position), and the first is the one served
  and the head's `snapshot_covers`; any other snapshot goes as soon as a new one arrives. The
  same snapshot sent again by the same device answers 200 and stores nothing. The batches up
  to the smaller `covers` of the two kept go 30 days after the more recent of them arrived,
  by `manage.py prune_relay`, to run once a day, which also removes the temporary files of
  uploads cut off more than an hour ago;
- quotas (ADR 0005): the bytes of a space (batches, snapshots and blobs), a batch, a snapshot,
  a file, the devices of a space and the key envelopes of a device for an epoch, with a 413
  `too_large` and nothing stored over them; requests an hour per device, and per address on
  the routes without a token, with a 429 `rate_limited` and `retry_after`. These limits, the
  size of a batch or snapshot header and the size of a page of batches or blobs are settings
  (`RELAY_*`, listed in `src/relay_project/settings.py`) announced by `GET /v1/info`, as are
  two fixed ones, `record_bytes` and `envelopes_per_request`. One more setting,
  `RELAY_CHALLENGES_PER_DEVICE`, the nonces a device holds at once, is not announced.

- invitations (section 3.4): an admin registers the proof of an invitation for at most 15
  minutes (10 a day per space); one claim only, without a token, limited per address, with
  the same 404 for an invitation that is unknown, used, expired or claimed with a wrong
  proof; the claim (`nonce`, sealed `box`) is read back or deleted by the inviting device
  only; `prune_relay` drops expired invitations;
- push (section 3.5, push part): each device registers or removes its push target, one per
  device: an APNs or FCM token, or a UnifiedPush endpoint with its encryption keys; an
  accepted batch wakes the other devices of the space, at most once every 20 minutes per
  device, after the batch is committed and out of its request, with a wake-up that carries
  nothing (APNs background push of priority 5, FCM data message with no key, UnifiedPush a
  Web Push message whose encrypted plaintext is empty). APNs and FCM are woken directly when
  their credentials are set, otherwise through a push gateway (`RELAY_PUSH_GATEWAY`),
  otherwise not at all; UnifiedPush is woken by the relay itself, signed with its own VAPID
  key (`RELAY_VAPID_KEY_FILE`), and the endpoint a phone gives is only reached on a public
  address, vetted when it is registered and again before each wake-up
  ([docs/unifiedpush.md](docs/unifiedpush.md)). A target the push service reports gone is
  deleted; tokens and endpoints are never logged. With `RELAY_MODE=gateway` the same project
  is a push gateway for APNs and FCM: `POST /v1/wake {"platform", "token", "sandbox"}`. It
  receives the push token and the address of the calling relay, and stores only hourly
  rate-limit counts, under a SHA-256 hash of the platform and token and under the address of
  the relay, which the daily retention deletes once the hour is over; it keeps no push token; the address
  of the relay is kept only as the key of its hourly count. Tested against fake servers, and UnifiedPush also against a ntfy server in a container, in the CI's test mode
  (`RELAY_TEST_MODE`, never on a relay others use); not yet against the real APNs and FCM.

- subscription (section 3.5, entitlement part, ADR 0006 of the mobile repository): off by
  default (`RELAY_REQUIRE_ENTITLEMENT=false`, no store ever called). On the hosted relay, a
  phone sends its App Store transaction or Google Play purchase token; the relay verifies it
  with Apple's App Store Server Library and the App Store Server API, or with the Google
  Play Developer API (and acknowledges it), and keeps only the store, a SHA-256 of the
  purchase, the product, the expiry, the state and the date of its last check. App Store
  Server Notifications V2 and Google's Real-time developer notifications (Pub/Sub push, OIDC
  token checked) keep the state; a space without an active subscription is read-only, then
  deleted 30 days after its end by `prune_relay` ([docs/subscription.md](docs/subscription.md)).
  Tested against signatures of a test authority and fake stores, not yet against the real
  stores.

</details>

## How it is built

A reusable Django app, `housecairn_relay`, in a small standalone project (`relay_project`):
Python 3.13, Django 5.2 LTS, Django REST framework, PyNaCl for Ed25519 signatures, httpx
(with h2) and PyJWT for push wake-ups (with pyca/cryptography, which PyJWT already brings,
to encrypt a UnifiedPush wake-up), Apple's App Store Server Library for App Store purchases,
SQLite by default and PostgreSQL as an option. The decisions are in
[ADR 0005](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/adr/0005-relay-server.md)
of the mobile repository, and what the relay can and cannot see in its
[threat model](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/threat-model.md).

```sh
uv sync --locked            # add --extra postgres for PostgreSQL
mkdir -p data
uv run python manage.py migrate
uv run pytest
```

Settings are environment variables: `DATABASE_URL` (SQLite in `data/` by default),
`ALLOWED_HOSTS`, `DEBUG`, `RELAY_FILES_DIR` (`data/files` by default), the limits
(`RELAY_SPACE_BYTES` and the others), `RELAY_PROXIES`, the push credentials
(`RELAY_APNS_*`, `RELAY_FCM_SERVICE_ACCOUNT_FILE`), `RELAY_PUSH_GATEWAY`, the VAPID key of
UnifiedPush (`RELAY_VAPID_KEY_FILE`, `RELAY_VAPID_SUBJECT`), `RELAY_MODE`, the subscription
(`RELAY_REQUIRE_ENTITLEMENT`, `RELAY_APPLE_*`, `RELAY_GOOGLE_*`), and for tests
only `RELAY_TEST_MODE` and `RELAY_TEST_PUSH_ORIGINS`; see `src/relay_project/settings.py`.
Run `uv run python manage.py prune_relay` once a day; the container image does it by itself.

To run the relay in a container (one image, amd64 and arm64, one volume `/data`), see
[Self-hosting the relay](docs/self-hosting.md). To run a relay or a push gateway with Coolify,
see [Deploy with Coolify](docs/coolify.md).

## Related

- [HouseCairn/housecairn-mobile](https://github.com/HouseCairn/housecairn-mobile): the app,
  and the protocol this relay implements.
- [HouseCairn/housecairn](https://github.com/HouseCairn/housecairn): the self-hosted web
  application.
- Website: <https://housecairn.app>. Documentation of the web application, in English and
  French: <https://docs.housecairn.app>.

## How this project is built

HouseCairn is developed with an AI coding agent, under human review. Each pull request is
reviewed by a second AI model, then read and merged by the human maintainer, who is
responsible for what enters the repository. Every pull request states which AI tool and model
were used.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): the CLA of the project and a `Signed-off-by` on every
commit. Security problems are reported privately: see [SECURITY.md](SECURITY.md).

## License

HouseCairn relay is free software under the GNU Affero General Public License, version 3 only
(`AGPL-3.0-only`), as the rest of the project: see [LICENSE](LICENSE), and [NOTICE](NOTICE) for
the copyright and the additional terms (author attribution, trademark) under section 7.
