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

The retention of the protocol (section 3.3), the temporary files of interrupted uploads and
the expired invitations are removed by `prune_relay`. The container runs it at start, then
once a day: no cron of the host is needed. Its result is in the log:
`Dropped 0 snapshots, 0 batches, 0 interrupted uploads and 0 expired invitations.` A failed run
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
| `RELAY_PUSH_GATEWAY` | empty | An `https://` URL of a push gateway. |
| `RELAY_WAKE_INTERVAL` | `1200` | Seconds between two wake-ups of a device. |
| `RELAY_MODE` | `relay` | `relay`, or `gateway` to run a push gateway. |
| `RELAY_GATEWAY_WAKES_PER_RELAY` | `3600` | In gateway mode: wake-ups an hour per relay address. |
| `RELAY_GATEWAY_WAKES_PER_TOKEN` | `12` | In gateway mode: wake-ups an hour per push token. |

The limits are announced to the phones by `GET /v1/info`.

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
serves only `GET /v1/info` and `POST /v1/wake`, stores nothing, and limits each relay by its
address (`RELAY_GATEWAY_WAKES_PER_RELAY`) and each push token
(`RELAY_GATEWAY_WAKES_PER_TOKEN`). Push has been tested against fake servers only, not yet
against the real APNs and FCM.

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
