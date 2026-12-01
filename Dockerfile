# Container image of the Housecairn relay (docs/self-hosting.md), modelled on the image of the
# web application (HouseCairn/housecairn, its Dockerfile and docs/adr/0015), as ADR 0005 of
# HouseCairn/housecairn-mobile asks: one container, amd64 and arm64, a non-root user, the
# database and the files in one volume, configuration by environment variables.
#
# Everything written at run time goes to the /data volume; the rest of the file system can
# be mounted read-only. Base images are pinned by digest, with their tag in the same line,
# and updated by Dependabot (tag and digest together).

# uv, to install the locked dependencies. Same image as the web application's.
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

# ---------------------------------------------------------------------------
# Build stage: locked dependencies and bytecode.
# ---------------------------------------------------------------------------
FROM python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

COPY --from=uv /uv /usr/local/bin/uv

# The virtual environment uses the Python of the base image (same path in the final stage);
# uv never downloads another one. Bytecode is compiled now, since the final image's file
# system is read-only.
ENV UV_PROJECT_ENVIRONMENT=/app/.venv \
    UV_PYTHON=/usr/local/bin/python3.13 \
    UV_PYTHON_DOWNLOADS=never \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1

WORKDIR /app

# Dependencies first, in their own layer: they change less often than the code. The
# postgres extra is included so the same image serves both databases. The project itself is
# not installed as a package: its source is on PYTHONPATH, which avoids downloading an
# unlocked build backend.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --extra postgres --no-install-project

COPY LICENSE NOTICE manage.py ./
COPY src/ src/

RUN .venv/bin/python -m compileall -q src

# ---------------------------------------------------------------------------
# Final stage.
# ---------------------------------------------------------------------------
FROM python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# Debian security fixes the base image does not carry yet, and version floors for those it
# does, as in the web application's image (its docs/adr/0015, amendments of 2026-11-08 and
# 2026-11-28): only the packages named here are upgraded, from the base image's own
# trixie-security source, and the build fails if an installed version is below the fixed
# one. Remove a package from the upgrade once the pinned base image carries its fix; its
# version floor stays.
# - libzstd1: CVE-2026-124851 (DSA-6657-1), fixed in 1.5.7+dfsg-1+deb13u1.
# - login.defs, passwd: CVE-2026-135901 (DSA-6661-1), fixed in 1:4.17.4-2+deb13u1.
# Floors only:
# - libc6, libc-bin: fixed in 2.41-12+deb13u5.
# - zlib1g: CVE-2026-76844, CVE-2026-85091 (DSA-6613-1), fixed in
#   1:1.3.dfsg+really1.3.1-1+deb13u1.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libzstd1 login.defs passwd \
    && dpkg-query -W -f='${Package} ${Version}\n' libc6 libc-bin libzstd1 login.defs passwd zlib1g \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libzstd1)" \
        ge '1.5.7+dfsg-1+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' login.defs)" \
        ge '1:4.17.4-2+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' passwd)" \
        ge '1:4.17.4-2+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" \
        ge '2.41-12+deb13u5' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc-bin)" \
        ge '2.41-12+deb13u5' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' zlib1g)" \
        ge '1:1.3.dfsg+really1.3.1-1+deb13u1' \
    && rm -rf /var/lib/apt/lists/*

# The base image's pip is not used at run time (dependencies are in /app/.venv): removed,
# with its advisories. Then a fixed, unprivileged identity, also the owner of /data. A host
# directory mounted on /data must belong to 10001:10001.
RUN python -m pip uninstall --yes --no-cache-dir pip \
    && groupadd --system --gid 10001 relay \
    && useradd --system --uid 10001 --gid relay --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin relay \
    && install -d -o 10001 -g 10001 -m 0700 /data

# Application and dependencies, owned by root: read-only for the application user.
COPY --from=build /app /app

# The database and the snapshot and blob files, both in /data (ADR 0005). ALLOWED_HOSTS is
# left to the operator: the relay answers only the host names it is given.
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONPATH=/app/src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_SETTINGS_MODULE=relay_project.settings \
    DATABASE_URL=sqlite:////data/relay.sqlite3 \
    RELAY_FILES_DIR=/data/files

USER 10001:10001
WORKDIR /app
EXPOSE 8000
VOLUME ["/data"]

# GET /v1/info answers without authentication and without a rate limit. Checked every 2 s
# while the container starts, then every 30 s.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s --retries=3 \
    CMD ["python", "-m", "relay_project.entrypoint", "healthcheck"]

ENTRYPOINT ["python", "-m", "relay_project.entrypoint"]
CMD ["run"]

# Last, so that a new commit only changes this layer's metadata.
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="Housecairn relay" \
    org.opencontainers.image.description="Relay of the Housecairn mobile app: a mailbox for end-to-end encrypted data it cannot read." \
    org.opencontainers.image.source="https://github.com/HouseCairn/housecairn-relay" \
    org.opencontainers.image.url="https://github.com/HouseCairn/housecairn-relay" \
    org.opencontainers.image.documentation="https://github.com/HouseCairn/housecairn-relay/blob/main/docs/self-hosting.md" \
    org.opencontainers.image.licenses="AGPL-3.0-only" \
    org.opencontainers.image.version="${VERSION}" \
    org.opencontainers.image.revision="${REVISION}"
