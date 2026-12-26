# Security policy

## Supported versions

HouseCairn relay has no release yet; the images published from `main` and the code are for
testing only and receive no security fixes. When versions are published, only the
latest one will receive security fixes, in a new version.

| Version | Supported |
| ------- | --------- |
| none released | No |

## Reporting a vulnerability

Please report vulnerabilities **only** through GitHub Private Vulnerability
Reporting, with the private form at
<https://github.com/HouseCairn/housecairn-relay/security/advisories/new> (or: the
repository's **Security** tab, then **Report a vulnerability**). If that form is not
available, use the one of the web application,
<https://github.com/HouseCairn/housecairn/security/advisories/new>, and say that the
report concerns the relay. You need a GitHub account; the report is visible only
to you and the maintainer.

Do **not** open a public issue, pull request or discussion about a
vulnerability.

You will receive an acknowledgement within 7 days. We will then work with you
on an assessment and a fix, and agree on a disclosure date. If you wish, you
will be credited in the published advisory.

What the relay can see, what it cannot, and what a compromised relay can do are written in
the [threat model](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/threat-model.md)
of the mobile repository; the protocol is in its
[docs/protocol.md](https://github.com/HouseCairn/housecairn-mobile/blob/main/docs/protocol.md).

## How the code is protected

- every pull request passes automatic checks before the maintainer reads it: ruff, mypy, and
  the tests on SQLite and PostgreSQL;
- a test fails when the relay's code reaches a decryption function, and another when a
  token, a request body or a key reaches the logs;
- the UnifiedPush endpoint a phone gives is a request forgery surface: the relay reaches it
  only on port 443 of a public address, checked when it is registered, when its name is
  resolved before each wake-up and on the connected socket, without following redirections
  ([docs/unifiedpush.md](docs/unifiedpush.md)); tests cover each class of refused address,
  DNS rebinding and redirections;
- dependency review refuses a new dependency with a known vulnerability or a license outside
  the allowed list;
- zizmor checks the GitHub Actions workflows;
- GitHub Actions are pinned to full commit SHAs, workflow tokens are read-only unless a job
  needs more, and no workflow runs the code of a pull request with write access;
- Dependabot proposes dependency updates weekly, only once a release has been public for 7
  days; security updates are not delayed.
