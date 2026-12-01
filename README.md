# Housecairn relay

The relay of the [Housecairn mobile app](https://github.com/HouseCairn/housecairn-mobile): a
mailbox for the encrypted data of a family's phones. The phones encrypt everything before it
leaves them; the relay stores what they send and gives it back, and it holds no key that
could open it. It verifies signatures, so that only the phones of a family can write to its
space, and never decrypts anything.

![status: in development](https://img.shields.io/badge/status-in%20development-lightgrey.svg)

## Status

**In development, not usable yet.** No version is released and no image is published. What
the code does today, from the
[protocol](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/protocol.md):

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

Not there yet: batches, snapshots, files, quotas, invitations, push and the container image.
The head of a space answers zero for the batch, snapshot and usage fields until they are.

## How it is built

A reusable Django app, `housecairn_relay`, in a small standalone project (`relay_project`):
Python 3.13, Django 5.2 LTS, Django REST framework, PyNaCl for Ed25519 signatures, SQLite by
default and PostgreSQL as an option. The decisions are in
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
`ALLOWED_HOSTS`, `DEBUG`; see `src/relay_project/settings.py`.

## Related

- [HouseCairn/housecairn-mobile](https://github.com/HouseCairn/housecairn-mobile): the app,
  and the protocol this relay implements.
- [HouseCairn/housecairn](https://github.com/HouseCairn/housecairn): the self-hosted web
  application.

## How this project is built

Housecairn is developed with an AI coding agent, under human review. Each pull request is
reviewed by a second AI model, then read and merged by the human maintainer, who is
responsible for what enters the repository. Every pull request states which AI tool and model
were used.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): the CLA of the project and a `Signed-off-by` on every
commit. Security problems are reported privately: see [SECURITY.md](SECURITY.md).

## License

Housecairn relay is free software under the GNU Affero General Public License, version 3 only
(`AGPL-3.0-only`), as the rest of the project: see [LICENSE](LICENSE), and [NOTICE](NOTICE) for
the copyright and the additional terms (author attribution, trademark) under section 7.
