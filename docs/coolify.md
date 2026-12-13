# Deploy with Coolify

[Coolify](https://coolify.io/docs/) deploys Docker Compose files from a Git repository. The
repository has two files for it, one per resource:

- [`deploy/coolify/relay/docker-compose.yaml`](../deploy/coolify/relay/docker-compose.yaml):
  a relay. The hosted relay is this file with the subscription on; a self-hosted relay can use
  it as it is.
- [`deploy/coolify/gateway/docker-compose.yaml`](../deploy/coolify/gateway/docker-compose.yaml):
  the push gateway, the same image with `RELAY_MODE=gateway`, which wakes APNs and FCM for the
  relays that do not hold the credentials of the app.

Both run the image published from `main`, pinned by its digest, with the hardening of
[Self-hosting the relay](self-hosting.md) (read-only root file system, no capability, no
privilege escalation), and leave out what breaks under Coolify: no published port (Coolify's
proxy reaches the container over the resource's network), no `env_file` (every setting is a
variable Coolify shows), no fixed network range. `tests/test_coolify_compose.py` checks them
against the settings of the relay, this documentation's [variables](self-hosting.md#environment-variables)
and the Dockerfile.

This page follows Coolify's documentation of Docker Compose and its source; the files are
checked by the repository's tests, not by a deployment on a real Coolify server. Try them on a
test server before you rely on them.

## Create the resources

For each of the two resources:

1. In a project, **+ New**, then **Public Repository**, and paste
   `https://github.com/HouseCairn/housecairn-relay`. Branch: `main`.
2. **Build Pack**: **Docker Compose**. **Base Directory**: `/deploy/coolify/relay` (or
   `/deploy/coolify/gateway`). **Docker Compose Location**: `/docker-compose.yaml`.
3. Save: Coolify reads the file and lists the service (`relay` or `gateway`), its variables
   and its storages.
4. Before the first deployment: the domain, the credential files and the variables below.

Leave **Raw (deploy file as-is)** off: Coolify must add its proxy labels and its network, and
create the credential files.

## Domains

In **Domains**, give the service one domain, for example `https://relay.example.com` for the
relay and `https://push.example.com` for the gateway. The files declare
`SERVICE_URL_RELAY_8000` and `SERVICE_URL_GATEWAY_8000`: Coolify routes the domain to port 8000
of the container, gets the certificate, and passes the host name to `ALLOWED_HOSTS`
(`${SERVICE_FQDN_RELAY}`, `${SERVICE_FQDN_GATEWAY}`). A request for another host name gets a
400. Redeploy after a change of domain, so the variable follows it.

## Credential files

The credentials are files, mounted under `/run/secrets/` and named by their variable. The
files in the repository are empty: Coolify creates each one empty on the server, and you fill
it under **Persistent Storage**, then set its variable and redeploy.

| File | Variable | Resource | What to paste |
| --- | --- | --- | --- |
| `/run/secrets/apple-api-key.p8` | `RELAY_APPLE_KEY_FILE` | hosted relay | The App Store Server API key ([subscription](subscription.md#setting-up-the-hosted-relay)) |
| `/run/secrets/google-play-service-account.json` | `RELAY_GOOGLE_SERVICE_ACCOUNT_FILE` | hosted relay | The JSON key of the service account that reads the orders |
| `/run/secrets/apns-key.p8` | `RELAY_APNS_KEY_FILE` | hosted relay, gateway | The APNs token key (`.p8`) of the publisher |
| `/run/secrets/fcm-service-account.json` | `RELAY_FCM_SERVICE_ACCOUNT_FILE` | hosted relay, gateway | The JSON key of the FCM service account |
| `/run/secrets/vapid.pem` | `RELAY_VAPID_KEY_FILE` | relay | The relay's own VAPID key ([UnifiedPush](self-hosting.md#unifiedpush)) |

Set the variable to the path in the first column, for example
`RELAY_APNS_KEY_FILE=/run/secrets/apns-key.p8`.

- **An empty variable turns the function off**, and its file is never read: a resource starts
  with every file empty and every variable empty.
- **Fill the file before you set its variable.** A variable that names an empty file does not
  stop the relay from starting, and the log says which function is off:
  `UnifiedPush is off: the VAPID key file or subject cannot be used.`,
  `FCM is off: the service account file cannot be read.`,
  `The App Store is off: the API key file cannot be used.` and
  `Google Play is off: the service account file cannot be used.` (the last two at the first
  purchase or notification, which then fails). An empty APNs key is the exception: the relay
  announces APNs in `GET /v1/info` and each APNs wake-up fails.
- **Who can read them.** Coolify writes the files as root, under the resource's directory
  (`/data/coolify/applications/<resource>/secrets/`), and makes them readable by every user
  (`chmod a+rx`): the relay's user, `10001`, can read them. Anyone with a shell on the server
  can too; keep the server's accounts to its administrators.
- **Why they are not read-only mounts.** Coolify locks the editor of a file mounted read-only
  in the Compose file, so it could never be filled. The relay cannot change them anyway: its
  user is not their owner, they are not writable by others, and the container has no
  capability.
- **Back them up elsewhere.** Coolify's storage backups do not include file mounts; keep the
  keys where you keep the other secrets of the publisher.

The VAPID key is made once, on any machine with Docker (the private key goes to the file, the
public key is printed), then pasted into `vapid.pem`:

```sh
docker run --rm ghcr.io/housecairn/housecairn-relay:edge@sha256:<digest> \
  manage vapid_key > vapid.pem
```

## Variables

The files set what does not change under Coolify: `DEBUG=false`, `RELAY_MODE` (`relay` or
`gateway`) and the host name. Coolify lists the others under **Environment Variables**, with
the default of the image: none is required. The relay file exposes every variable of
[Environment variables](self-hosting.md#environment-variables) except five: `DATABASE_URL` and
`RELAY_FILES_DIR` (the image puts both in the `/data` volume), `SECRET_KEY` (the relay signs
nothing with it and draws one at start), and the two test settings, `RELAY_TEST_MODE` and
`RELAY_TEST_PUSH_ORIGINS`, never set on a relay others use. The gateway file has only what a
gateway reads: `RELAY_PROXIES`, the four `RELAY_APNS_*`, `RELAY_FCM_SERVICE_ACCOUNT_FILE`,
`RELAY_GATEWAY_WAKES_PER_RELAY` and `RELAY_GATEWAY_WAKES_PER_TOKEN`.

**The hosted relay**, before its first deployment:

| Variable | Value |
| --- | --- |
| `RELAY_REQUIRE_ENTITLEMENT` | `true` |
| `RELAY_APPLE_KEY_FILE`, `RELAY_APPLE_KEY_ID`, `RELAY_APPLE_ISSUER_ID`, `RELAY_APPLE_APP_ID` | The App Store Server API key and the Apple id of the app ([subscription](subscription.md#setting-up-the-hosted-relay)) |
| `RELAY_GOOGLE_SERVICE_ACCOUNT_FILE`, `RELAY_GOOGLE_PUBSUB_AUDIENCE`, `RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT` | The Google Play service account and the OIDC token of the Pub/Sub push subscription |
| `RELAY_APNS_KEY_FILE`, `RELAY_APNS_KEY_ID`, `RELAY_APNS_TEAM_ID`, `RELAY_APNS_TOPIC` | APNs, directly |
| `RELAY_FCM_SERVICE_ACCOUNT_FILE` | FCM, directly |
| `RELAY_VAPID_KEY_FILE`, `RELAY_VAPID_SUBJECT` | UnifiedPush |

`RELAY_REQUIRE_ENTITLEMENT=true` is for the hosted relay only, and from its creation: turned on
later, every space created more than 30 days before without a subscription is deleted at the
next retention run ([subscription](subscription.md)). With it on, the relay refuses to start
without the complete credentials of at least one store, or with a store set in part. Leave it
at `false` on any other relay. `RELAY_APPLE_BUNDLE_ID`, `RELAY_GOOGLE_PACKAGE_NAME`
(`app.housecairn.mobile`), `RELAY_APPLE_ENVIRONMENT` (`Production`) and
`RELAY_APPLE_ACCEPT_SANDBOX` (`true`: App Review and TestFlight buy in Apple's Sandbox) keep
their defaults.

The hosted relay wakes APNs and FCM with its own credentials rather than through the gateway:
the gateway limits each relay address to `RELAY_GATEWAY_WAKES_PER_RELAY` wake-ups an hour
(3600), a limit meant for one self-hosted relay, and the hosted relay would share it among all
its families.

**The push gateway**: the APNs and FCM credentials, as on the hosted relay, and the two limits
if their defaults do not suit (3600 an hour per relay address, 12 an hour per push token).
`GET /v1/info` on the gateway shows which platforms it wakes.

**A self-hosted relay** points at the gateway with
`RELAY_PUSH_GATEWAY=https://push.example.com` (the gateway's domain, without a path: the relay
calls `/v1/wake`) and has no APNs or FCM credentials. A relay with credentials of its own for a
platform wakes it directly; the gateway serves only the platforms without them.

## Store notifications

Once the hosted relay answers on its domain, declare its URLs:

- **App Store Connect**, *App Information, App Store Server Notifications*, version 2, Production
  server URL **and** Sandbox server URL: the same `https://relay.example.com/v1/stores/apple`.
  The relay tells the two environments apart by Apple's signature, and keeps the Sandbox
  purchases of App Review and TestFlight apart
  ([subscription](subscription.md#app-review-and-testflight)).
- **Google Play**: the Cloud Pub/Sub push subscription of the Real-time developer notifications
  topic, endpoint `https://relay.example.com/v1/stores/google`, with authentication on.

[Subscription](subscription.md#setting-up-the-hosted-relay) gives the whole procedure.

## Coolify's proxy

**Client addresses.** Coolify's proxy is Traefik. By default, Traefik does not trust the
`X-Forwarded-For` header a client sends and appends the address of the client it sees
(`forwardedHeaders.notAppendXForwardedFor` is `false`): the last address of the header is the
client's. The files therefore set `RELAY_PROXIES=1`, and the limits per address
(`RELAY_ANONYMOUS_REQUESTS_PER_HOUR`, and on the gateway `RELAY_GATEWAY_WAKES_PER_RELAY`) count
each client, not the proxy. Raise it only for another proxy in front of Traefik that appends to
the header too, and only if Traefik is told to trust it (`forwardedHeaders.trustedIPs`):
otherwise Traefik drops what that proxy added.

**Large and long requests.** A snapshot is up to 50 MiB (`RELAY_SNAPSHOT_BYTES`), and the relay
gives a request up to 120 seconds. Traefik sets no limit on the size of a body. It does limit
the time to read a request, body included: `respondingTimeouts.readTimeout`, 60 seconds by
default, which Coolify's proxy configuration does not change. A phone on a slow network that
needs more than a minute to send a snapshot is cut off. In **Servers**, the server, **Proxy**,
**Configuration**, add to the `command` of the `traefik` service:

```yaml
      - '--entrypoints.https.transport.respondingTimeouts.readTimeout=120s'
```

then restart the proxy. This applies to every resource of the server. The write and idle
timeouts (`writeTimeout` 0, none; `idleTimeout` 180 seconds) need no change.

## Data and backups

Everything a relay writes is in the `relay-data` volume (`gateway-data` for the gateway, which
holds only its hourly rate-limit counts, under the address of each relay and a hash of each
push token), mounted on `/data`. Coolify prefixes its name with the resource's
identifier; **Persistent Storage** shows it. The relay stores only what the phones encrypted,
but a backup holds the encrypted data, the membership logs and the key envelopes: keep it as
carefully as the relay.

In **Backups**, **Storage backups**, **Add**: the `relay-data` volume, `daily`, and an
S3-compatible storage under **S3**. The database is SQLite, which needs a consistent copy: set
**Archive behavior** to **Stop containers during archive**. The relay is unavailable while the
archive is made, and the copy matches what was committed: choose an hour of little use. Keep at
least one copy off the server, and try a restore: Coolify makes, keeps and downloads the
archives, but does not restore them. To restore, stop the resource, extract the archive into the empty volume,
owned by `10001:10001`, and start it ([Backup](self-hosting.md#backup)).

## Update

The files name the image published from `main` and its digest. To update:

1. Back up the volume (above).
2. Verify the new image ([Verify the image](self-hosting.md#verify-the-image)), then change
   the `image:` line of both files, tag and digest together, in a pull request.
3. Once it is merged, **Redeploy** each resource: Coolify reads the file again and pulls the
   new digest. The migrations run on start.

`pull_policy: missing` pulls an image only when the server does not have it, which is right for
a digest, which cannot move. If you replace it with a moving tag (`edge`), set
`pull_policy: always`, or each deployment keeps the image already on the server.

## Pitfalls

- **Bad Request (400)**: the request's host name is not in `ALLOWED_HOSTS`. Set the domain in
  **Domains**, and redeploy so the variable follows it.
- **The relay does not start** with `RELAY_REQUIRE_ENTITLEMENT=true`: the credentials of a store
  are missing or partial; the log names the variables.
- **A function stays off** after you filled a file: the variable still empty, or the resource not
  redeployed. The log of the start says which function is off.
- **No published port**: do not add `ports:`. A published port bypasses the proxy, and two
  resources on one server would ask for the same port.
- **`not a directory`** when the container starts: a file mount whose source Docker created as a
  directory. Coolify replaces an empty directory by the file on the next deployment; check
  **Persistent Storage**.
