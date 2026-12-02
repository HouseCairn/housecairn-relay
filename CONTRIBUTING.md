# Contributing to Housecairn relay

Thank you for your interest. This repository is at an early stage: the relay serves the
first routes of the protocol and is not usable yet. Before starting significant work, please
open an issue to discuss it.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before your pull request can be merged

1. **Sign the CLA.** This repository is part of the Housecairn project and uses the same
   [Contributor License Agreement](https://github.com/HouseCairn/housecairn/blob/main/CLA.md)
   as the web application. You keep the copyright of your work; the agreement lets the
   maintainer distribute contributions under the project's license (AGPL-3.0-only) and
   under other licenses ([ADR 0007](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/adr/0007-license.md)
   of the mobile repository). On your first pull request, the CLA check posts
   a comment; read the CLA, then sign it by posting this comment on the pull request,
   exactly as written, with nothing else in the comment:

   ```text
   I have read the CLA Document and I hereby sign the CLA
   ```

   The `CLA` check then turns green. Your signature is recorded in this repository, on
   the `cla-signatures` branch, with your GitHub account id and the fingerprint of the CLA
   text, and covers all your later pull requests here. A comment signs only for its own
   author. The check requires a signature from the author of every commit and from the
   person who opens the pull request, so each commit must be authored with an email
   address linked to a GitHub account (or its noreply address). If the check does not
   update, comment `recheck`. The CLA is still a draft pending legal review: until that
   review is done, external contributions cannot be merged.
2. **Sign off every commit** with the
   [Developer Certificate of Origin](https://developercertificate.org/):

   ```sh
   git commit -s -m "docs: fix a typo in the protocol"
   ```

   This adds a `Signed-off-by: Your Name <you@example.com>` line, with the same address as
   the commit author.

## Local development

Requirements: [uv](https://docs.astral.sh/uv/) (0.13.7 in CI) and Python 3.13, which uv
installs if needed; Node.js for the tests of the CLA script.

```sh
uv sync --locked                        # the locked packages (add --extra postgres for PostgreSQL)
uv run ruff check . && uv run ruff format --check .
uv run mypy src tests
uv run pytest                           # SQLite; DATABASE_URL=postgres://... for PostgreSQL
node --test .github/scripts/cla.test.js
```

After a change to `src/housecairn_relay/models.py`, run `uv run python manage.py makemigrations`
and commit the migration; CI fails when one is missing.

## Rules of the relay

- The relay implements the
  [protocol](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/protocol.md) of the
  mobile repository. A change of what it accepts or answers follows that document; a change of
  the protocol itself starts there.
- It never decrypts: its code imports no decryption function of libsodium or PyNaCl, nor
  pyca/cryptography (`tests/test_never_decrypts.py` fails otherwise). It verifies signatures
  and hashes only. One exception, pinned by that test: `webpush.py` imports the few
  primitives of pyca/cryptography that *encrypt* a UnifiedPush wake-up for the phone
  (RFC 8291: ECDH, HKDF, AES-128-GCM), and names no decryption.
- An address a client gives (a UnifiedPush endpoint) is reached only through
  `webpush.PublicTransport`, never with a plain HTTP client: see
  [docs/unifiedpush.md](docs/unifiedpush.md).
- It logs no token, request body or key (`tests/test_logs.py`).
- The membership log is verified from its first record, with the same rules as the app; the
  test vectors of the mobile repository are copied in `tests/fixtures/` with the commit they
  come from.

## Conventions

- English is the language of the repository: code, documents, commit messages.
- One pull request per subject; documents change in the same pull request as the code they
  describe.
- Declare the AI tool and model you used, if any, in the pull request.
- Report security issues privately, as described in the [security policy](SECURITY.md),
  never in a public issue.
