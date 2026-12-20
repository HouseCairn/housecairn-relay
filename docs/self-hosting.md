# Self-hosting the relay

The relay ships as one container image, `ghcr.io/housecairn/housecairn-relay`, for
`linux/amd64` and `linux/arm64`. It holds the application server (gunicorn) and a retention
loop. Everything it writes goes to one volume, `/data`: the SQLite database and the snapshot
and blob files. It is configured by environment variables only. The decisions behind it are in
[ADR 0005](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/adr/0005-relay-server.md)
of the mobile repository; the image follows the one of the
[web application](https://github.com/HouseCairn/housecairn).

**Status.** The relay is in development and has no release. The image is published from
`main` only, with the tags `edge` and `sha-<commit>`; pin it by digest
(`ghcr.io/housecairn/housecairn-relay:edge@sha256:...`).

With Coolify, use the Compose files of `deploy/coolify/`, for a relay and for a push gateway:
see [Deploy with Coolify](coolify.md).

## Run it

```sh
docker volume create relay-data
docker run -d --name relay --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v relay-data:/data \
  -p 127.0.0.1:8000:8000 \
  -e ALLOWED_HOSTS=relay.example.com \
  -e RELAY_PROXIES=1 \
  ghcr.io/housecairn/housecairn-relay:edge@sha256:<digest>
```

Or with Docker Compose:

```yaml
services:
  relay:
    image: ghcr.io/housecairn/housecairn-relay:edge@sha256:<digest>
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    ports: ["127.0.0.1:8000:8000"]
    environment:
      ALLOWED_HOSTS: relay.example.com
      RELAY_PROXIES: "1"
    volumes:
      - relay-data:/data

volumes:
  relay-data:
```

The relay runs as user `10001:10001`. A host directory mounted on `/data` instead of a named
volume must belong to that user: `chown -R 10001:10001 <host directory>`. The root file
system can be read-only, as above: the relay writes nothing outside `/data`, and needs no
writable `/tmp`.

On every start, the container applies the database migrations, then starts the application
server, on plain HTTP, port 8000, and the retention loop. If either stops, the container stops.
`docker stop` stops both cleanly. The image's health check calls `GET /v1/info` every 30
seconds (every 2 seconds while the container starts, which needs Docker Engine 25.0 or
later); `docker ps` shows `healthy` once it answers.

### Retention

The retention of the protocol (section 3.3), the temporary files of interrupted uploads, the
expired invitations and, on a relay that requires a subscription, the spaces past their
read-only period ([subscription](subscription.md)) are removed by `prune_relay`. The container
runs it at start, then once a day: no cron of the host is needed. Its result is in the log:
`Dropped 0 snapshots, 0 batches, 0 interrupted uploads, 0 expired invitations and 0 spaces
without a subscription.` A failed run
is logged and tried again the next day. To run it by hand:

```sh
docker exec relay python -m relay_project.entrypoint manage prune_relay
```

## Environment variables

Every variable is read by `src/relay_project/settings.py`, which describes them. The image sets
`DATABASE_URL` and `RELAY_FILES_DIR` to the `/data` volume; the other defaults are those of
the settings.

| Variable | Default in the image | Meaning |
| --- | --- | --- |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1]` | Comma-separated host names the relay answers. Set it to the host name of the relay. |
| `RELAY_PROXIES` | `0` | Number of reverse proxies in front of the relay (see [Reverse proxy](#reverse-proxy)). |
| `DATABASE_URL` | `sqlite:////data/relay.sqlite3` | The database: SQLite in the volume, or a PostgreSQL URL (`postgres://user:password@host:5432/name`). |
| `RELAY_FILES_DIR` | `/data/files` | The directory of the snapshot and blob files. |
| `DEBUG` | `false` | Never `true` on a relay others use. |
| `SECRET_KEY` | drawn at start | Optional: the relay signs nothing with it. |
| `RELAY_SPACE_BYTES` | `2147483648` (2 GiB) | Bytes of a space: batches, snapshots and blobs. |
| `RELAY_BATCH_BYTES` | `262144` (256 KiB) | Size of a batch, after padding. |
| `RELAY_SNAPSHOT_BYTES` | `52428800` (50 MiB) | Size of a snapshot. |
| `RELAY_FILE_BYTES` | `20971520` (20 MiB) | Size of a file, before encryption. |
| `RELAY_DEVICES_PER_SPACE` | `12` | Devices of a space. |
| `RELAY_REQUESTS_PER_HOUR` | `600` | Requests an hour per device. |
| `RELAY_ANONYMOUS_REQUESTS_PER_HOUR` | `120` | Requests an hour per address, on the routes without a token. |
| `RELAY_ENVELOPES_PER_DEVICE_EPOCH` | `16` | Key envelopes of a device for an epoch. |
| `RELAY_HEADER_BYTES` | `4096` | JSON header of a batch or a snapshot. |
| `RELAY_PAGE_BATCHES` | `1000` | Batches per pull. |
| `RELAY_PAGE_BYTES` | `4194304` (4 MiB) | Bytes per pull. |
| `RELAY_PAGE_BLOBS` | `1000` | Blobs per list. |
| `RELAY_CHALLENGES_PER_DEVICE` | `4` | Authentication nonces a device holds at once. |
| `RELAY_INVITES_PER_DAY` | `10` | Invitations a day per space. |
| `RELAY_INVITE_BOX_BYTES` | `4096` | Sealed request of a joiner. |
| `RELAY_APNS_KEY_FILE`, `RELAY_APNS_KEY_ID`, `RELAY_APNS_TEAM_ID`, `RELAY_APNS_TOPIC` | empty | APNs credentials, all four (see [Push](#push-wake-ups)). |
| `RELAY_FCM_SERVICE_ACCOUNT_FILE` | empty | FCM service account (JSON file). |
| `RELAY_PUSH_GATEWAY` | empty | An `https://` URL of a push gateway (APNs and FCM only). |
| `RELAY_VAPID_KEY_FILE` | empty | The relay's VAPID key (PEM file): turns UnifiedPush on (see [UnifiedPush](#unifiedpush)). |
| `RELAY_VAPID_SUBJECT` | empty | Optional: a `mailto:` or `https://` contact the push servers may use (RFC 8292). |
| `RELAY_WAKE_INTERVAL` | `1200` | Seconds between two wake-ups of a device. |
| `RELAY_UNIFIEDPUSH_WAKES_PER_HOST` | `1200` | UnifiedPush wake-ups to one host within the window below, from every space. |
| `RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS` | `1200` | UnifiedPush wake-ups to one resolved IP address within the same window, whatever names lead to it. |
| `RELAY_UNIFIEDPUSH_HOST_WINDOW` | `3600` | Seconds of both sliding windows (per host and per address). |
| `RELAY_UNIFIEDPUSH_THREADS` | `8` | Threads of each process for UnifiedPush, apart from APNs and FCM. |
| `RELAY_UNIFIEDPUSH_PER_HOST` | `2` | UnifiedPush wake-ups waiting or in flight per host and per address, in each process. |
| `RELAY_MODE` | `relay` | `relay`, or `gateway` to run a push gateway. |
| `RELAY_GATEWAY_WAKES_PER_RELAY` | `3600` | In gateway mode: wake-ups an hour per relay address. |
| `RELAY_GATEWAY_WAKES_PER_TOKEN` | `12` | In gateway mode: wake-ups an hour per push token. |
| `RELAY_REQUIRE_ENTITLEMENT` | `false` | The hosted relay only: a space needs a subscription to upload (see [Subscription](subscription.md)). Leave it off on your own relay. |
| `RELAY_APPLE_KEY_FILE`, `RELAY_APPLE_KEY_ID`, `RELAY_APPLE_ISSUER_ID` | empty | App Store Server API key (`.p8` file), its key id and issuer id. |
| `RELAY_APPLE_BUNDLE_ID` | `app.housecairn.mobile` | Bundle id of the app, checked in every App Store signature. |
| `RELAY_APPLE_ENVIRONMENT` | `Production` | `Production` or `Sandbox`. A `Sandbox` relay refuses Production purchases. |
| `RELAY_APPLE_APP_ID` | empty | Apple id of the app (a number), required in `Production`. |
| `RELAY_APPLE_ACCEPT_SANDBOX` | `true` | `true` or `false`. A `Production` relay also takes the Sandbox purchases and notifications of the same app (App Review, TestFlight), kept apart (see [Subscription](subscription.md#app-review-and-testflight)). No effect on a `Sandbox` relay. |
| `RELAY_GOOGLE_SERVICE_ACCOUNT_FILE` | empty | Service account (JSON file) allowed to read the orders of the app in Google Play Console. |
| `RELAY_GOOGLE_PACKAGE_NAME` | `app.housecairn.mobile` | Package name of the app. |
| `RELAY_GOOGLE_PUBSUB_AUDIENCE`, `RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT` | empty | Audience and service account of the OIDC token of the Pub/Sub push subscription. |
| `RELAY_TEST_MODE` | `false` | Tests only, never on a relay others use (see [Test mode](#test-mode-ntfy-in-a-test-network)). |
| `RELAY_TEST_PUSH_ORIGINS` | empty | Tests only: origins `scheme://host:port` of push servers of a test network, reached over HTTP at private addresses. Refused without `RELAY_TEST_MODE=true`. |

The limits are announced to the phones by `GET /v1/info`.

**Nothing to do for the subscription on your own relay.** `RELAY_REQUIRE_ENTITLEMENT` is off
by default: every space uploads, nothing is ever deleted for want of a purchase, no store is
called, and the app takes your relay at no cost. The `RELAY_APPLE_*` and `RELAY_GOOGLE_*`
variables are for the hosted relay ([subscription](subscription.md)); on such a relay, each
refused purchase or store notification is logged with its reason
([Reading a refusal](subscription.md#reading-a-refusal)).

## Reverse proxy

The relay listens on plain HTTP: put a reverse proxy that terminates HTTPS in front of it
(Caddy, Traefik, nginx...), and point it at `http://127.0.0.1:8000`.

**Set `RELAY_PROXIES`** to the number of proxies in front of the relay, `1` for one proxy. The
relay then reads the address of a client from the `X-Forwarded-For` header the proxy adds.
Left at `0` behind a proxy, every client has the address of the proxy, and all the phones
share the limit per address of the routes without a token
(`RELAY_ANONYMOUS_REQUESTS_PER_HOUR`): a few of them use it up for everyone. Set it only behind
a proxy that appends to `X-Forwarded-For`: without one, a client could choose its own address.

The proxy must also let large bodies through: a snapshot is up to `RELAY_SNAPSHOT_BYTES`
(50 MiB), and a request may last up to 120 seconds. nginx, for example, refuses bodies over
1 MiB by default (`client_max_body_size`).

## Backup

Everything is in the volume. The relay stores only what the phones encrypted: a backup holds no
clear text of a family, but it holds the encrypted data, the membership logs and the key
envelopes, and must be kept as carefully as the relay itself.

With SQLite, stop the container for a consistent copy:

```sh
docker stop relay
docker run --rm --user 0 -v relay-data:/data:ro -v "$PWD":/backup --entrypoint tar \
  ghcr.io/housecairn/housecairn-relay:edge@sha256:<digest> \
  -czf /backup/relay-data.tar.gz -C /data .
docker start relay
```

To restore, stop the container, extract the archive into an empty volume owned by
`10001:10001`, and start it. With PostgreSQL, back up the database with its own tools
(`pg_dump`) and the `/data` volume for the files.

## Push wake-ups

Push is off by default: the relay wakes no phone. To wake the other devices of a space when
one of them sends a batch, give the relay either the credentials of the publisher of the app
(`RELAY_APNS_*`, `RELAY_FCM_SERVICE_ACCOUNT_FILE`) or the address of a push gateway that has
them (`RELAY_PUSH_GATEWAY`). A self-hosted relay usually has no credentials of the app: it uses
a gateway. A wake-up carries nothing: no data, no identifier of a space.

The credential files are mounted read-only, for example under `/run/secrets`, and named by
their variable:

```sh
  -v ./apns-key.p8:/run/secrets/apns-key.p8:ro \
  -e RELAY_APNS_KEY_FILE=/run/secrets/apns-key.p8 \
```

The same image runs a push gateway with `RELAY_MODE=gateway` and the credentials: it then
serves only `GET /v1/info` and `POST /v1/wake`, and limits each relay by its
address (`RELAY_GATEWAY_WAKES_PER_RELAY`) and each push token
(`RELAY_GATEWAY_WAKES_PER_TOKEN`). A gateway wakes APNs and FCM only.

**What a gateway receives and keeps.** A wake-up request carries the platform, the push token
and the `sandbox` flag; the gateway also sees the address of the calling relay. It passes the
token to APNs or FCM and answers 204 (410 when the push service refuses the token). It keeps
no push token; the address of the relay is kept only as the key of its hourly count. Its
database holds only the counts of the two limits, one row per key and per hour: the per-token count under a SHA-256 hash of the platform and the token, the
per-relay count under the address of the relay (the address `RELAY_PROXIES` selects, as for
the limits of a relay). The retention loop, which runs in gateway mode too, deletes the
counts of past hours in its daily run, and a key's older rows go with its first request of a
new hour. A gateway writes nothing else to `/data`, and no token reaches its log.

Push has been tested against fake servers, and UnifiedPush also against a ntfy server in a container (the
[test mode](#test-mode-ntfy-in-a-test-network)); not yet against the real APNs and FCM.

### UnifiedPush

Android phones with a UnifiedPush distributor (ntfy, NextPush...) can be woken through it
rather than through Google: the app chooses, and gives the relay the endpoint its distributor
made. This needs no credentials of the publisher, only a key of the relay itself (VAPID,
RFC 8292), which signs each wake-up and which the app gives to its distributor. It is off
until you set one.

1. Make the key, once, and keep it with the other secrets of the relay:

   ```sh
   docker run --rm ghcr.io/housecairn/housecairn-relay:edge@sha256:<digest> \
     manage vapid_key > vapid.pem
   sudo chown 10001:10001 vapid.pem && sudo chmod 400 vapid.pem
   ```

   The private key goes to `vapid.pem`, which the relay's user `10001` must be able to read;
   the public key is printed on the terminal (it is also what `GET /v1/info` announces as
   `vapid`). `manage vapid_key --public <file>` prints the public key of an existing file.

2. Mount it read-only and name it:

   ```sh
     -v ./vapid.pem:/run/secrets/vapid.pem:ro \
     -e RELAY_VAPID_KEY_FILE=/run/secrets/vapid.pem \
     -e RELAY_VAPID_SUBJECT=mailto:admin@example.com \
   ```

   A key that cannot be read turns UnifiedPush off, with
   `UnifiedPush is off: the VAPID key file or subject cannot be used.` in the log.

Keep the same key: some push servers tie an endpoint to the key it was made for, so a phone
registered under an old key is woken again only once the app has registered anew with its
distributor under the new one.

The relay sends each wake-up itself, to the push server the endpoint names: it must be able
to reach the Internet on port 443. It reaches only public addresses on that port, never an
address of your network, whatever endpoint a phone gives (see
[UnifiedPush wake-ups](unifiedpush.md)). Its log names the host of a push server, never the
endpoint, which is a secret. It sends at most `RELAY_UNIFIEDPUSH_WAKES_PER_HOST` wake-ups an
hour to one host: if many families use one public distributor through your relay and the
log shows `are over the limit of the host`, raise it. A separate setting,
`RELAY_UNIFIEDPUSH_WAKES_PER_ADDRESS` (also 1200 by default, log: `are over the limit of the
address`), applies to one resolved address: a phone cannot go around the limit per host with
names that all lead to one address. A device refused by either limit is not woken again before
`RELAY_WAKE_INTERVAL` has passed.

### Test mode: ntfy in a test network

**For a test network only, never for a relay others use.** A continuous integration that
proves a real wake-up runs a ntfy server next to the relay, on plain HTTP, at a private
address of the Docker network: the relay refuses such an endpoint, unless its origin is
named, exactly, in `RELAY_TEST_PUSH_ORIGINS` and `RELAY_TEST_MODE=true` is set. A named
origin is trusted wholly: a phone could make the relay send requests to it, over HTTP and
without any check of its address. The relay refuses to start with the origins and without
the test mode, or with the test mode and a setting of production (push credentials, a push
gateway, the gateway mode, `RELAY_PROXIES`); `check --deploy` fails, and the log warns at
each start. [UnifiedPush wake-ups](unifiedpush.md#test-mode-the-push-server-of-a-test-network)
says what stays checked.

A complete test network, `compose.test.yaml`:

```yaml
# A test network only: never a relay others use.
services:
  ntfy:
    image: binwiederhier/ntfy:v2.38.3@sha256:874299b207a9815e7a0cf551b3a094241db7604fa2d274bbd86f569154b6ea51
    command: ["serve", "--base-url", "http://ntfy"]
    ports: ["127.0.0.1:8080:80"]  # for the distributor of an emulator, if it runs outside
  relay:
    image: ghcr.io/housecairn/housecairn-relay:edge@sha256:<digest>
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    ports: ["127.0.0.1:8000:8000"]
    environment:
      ALLOWED_HOSTS: localhost
      RELAY_VAPID_KEY_FILE: /run/secrets/vapid.pem
      RELAY_TEST_MODE: "true"
      RELAY_TEST_PUSH_ORIGINS: http://ntfy:80
    volumes:
      - relay-data:/data
      - ./vapid.pem:/run/secrets/vapid.pem:ro
    depends_on: [ntfy]

volumes:
  relay-data:
```

```sh
docker run --rm ghcr.io/housecairn/housecairn-relay:edge@sha256:<digest> \
  manage vapid_key > vapid.pem
chmod 444 vapid.pem  # a throwaway key of the test network
docker compose -f compose.test.yaml up -d
docker compose -f compose.test.yaml logs relay | grep 'TEST MODE'
```

ntfy gives a distributor endpoints built from its `--base-url`: `http://ntfy/up<random>?up=1`,
whose origin is `http://ntfy:80`. List the origin exactly as it appears in those endpoints,
and make it lead, from the relay, to the ntfy container (here, the service name on the
Compose network). An endpoint of any other origin is vetted as on a relay in production.
`.github/scripts/image-unifiedpush.sh` does the same with `docker run`, and checks the
wake-up a subscriber of the topic receives.

## What the relay and the gateway see

What a relay receives and keeps, against what it writes to its log, so that you can tell it
to the people who use yours:

- **Stored**: what the phones encrypted (snapshots and batches, with their sizes rounded up),
  the membership log, the key envelopes, the push target of each device (an APNs or FCM token,
  or a UnifiedPush endpoint with its keys), the invitations, the subscription state on a relay
  that requires one ([subscription](subscription.md)), and the rate-limit counts. The relay
  holds no key and cannot read the content.
- **Kept only as counts**: the address of a client is used for the limits of the routes
  without a token (`RELAY_ANONYMOUS_REQUESTS_PER_HOUR`) as a count per address and per hour.
  The address is kept as the key of that count until the daily retention deletes it once the
  hour is over.
- **Logged**: errors and warnings (they name a push platform or the host of a UnifiedPush
  distributor, never a token or an endpoint), the start and stop of its processes, and the
  result of the retention. The relay writes no access log,
  and no token, endpoint, request body or key reaches its log (`tests/test_logs.py`).
- **Not the relay's**: a reverse proxy in front of the relay may write an access log of its
  own (address, date, route, status, size, user agent). That log is the proxy's, with the
  retention you give it; tell your users how long you keep it.

A push gateway sees less: see [Push wake-ups](#push-wake-ups).

## Update

1. Back up the volume (above).
2. Change the digest of the image (and its tag) in your command or Compose file.
3. `docker compose pull && docker compose up -d`, or remove and run the container again with
   the new image.

The migrations run on start; a start that finds nothing to migrate logs
`No migrations to apply`.

## Verify the image

Each image published from `main` carries two attestations signed with Sigstore through GitHub:
its build provenance (SLSA) and the SBOM of each platform. Verify them with the GitHub CLI
before you deploy:

```sh
gh attestation verify oci://ghcr.io/housecairn/housecairn-relay@sha256:<digest> \
  --repo HouseCairn/housecairn-relay \
  --signer-workflow HouseCairn/housecairn-relay/.github/workflows/image.yml
```
