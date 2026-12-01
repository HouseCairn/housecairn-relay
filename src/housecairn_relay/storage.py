# SPDX-License-Identifier: AGPL-3.0-only
"""Files of snapshots and blobs: one directory, names drawn by the relay (32 hexadecimal
digits), never a path made from a request. A file is written to a temporary name in the same
directory, then renamed: a reader sees a whole file or none."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from django.http import HttpRequest

from . import limits
from .wire import Rejected, TooLarge

_NAME = re.compile(r"[0-9a-f]{32}")
_READ = 64 * 1024
_UPLOAD = ".upload-"  # prefix of the temporary file of an upload


def directory() -> Path:
    path = limits.files_dir()
    path.mkdir(parents=True, exist_ok=True)
    return path


def path_of(name: str) -> Path:
    """The path of a stored file; ``name`` comes from the database, written by the relay."""
    if not _NAME.fullmatch(name):  # pragma: no cover -- every name is drawn by new_name()
        raise ValueError("not a file name of the relay")
    return directory() / name


def new_name() -> str:
    return secrets.token_hex(16)


@dataclass
class Upload:
    """A request body written to a temporary file, not yet given a name."""

    temp: Path
    size: int
    digest: str
    head: bytes  # the first bytes, for the magic and the header

    def keep(self, name: str) -> None:
        os.replace(self.temp, path_of(name))

    def discard(self) -> None:
        self.temp.unlink(missing_ok=True)


def declared_length(request: HttpRequest, limit: int, what: str) -> None:
    """Refuses a body whose ``Content-Length`` is over ``limit`` before reading it."""
    try:
        length = int(request.META.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    if length > limit:
        raise TooLarge(what, limit)


def read_body(request: HttpRequest, limit: int, what: str) -> bytes:
    """The body of ``request``, ``limit`` bytes at most: :class:`TooLarge` beyond."""
    declared_length(request, limit, what)
    data = request.read(limit + 1)
    if len(data) > limit:
        raise TooLarge(what, limit)
    return data


def receive(request: HttpRequest, limit: int, what: str, head: int = 4096) -> Upload:
    """Writes the body of ``request`` to a temporary file of the files directory, ``limit``
    bytes at most (:class:`TooLarge` beyond, and the file is removed)."""
    declared_length(request, limit, what)
    fd, temp_name = _temp()
    temp = Path(temp_name)
    sha = hashlib.sha256()
    size = 0
    first = b""
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = request.read(_READ)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise TooLarge(what, limit)
                if len(first) < head:
                    first += chunk[: head - len(first)]
                sha.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    return Upload(temp=temp, size=size, digest=sha.hexdigest(), head=first)


def _temp() -> tuple[int, str]:
    folder = directory()
    while True:
        name = folder / (_UPLOAD + new_name())
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:  # pragma: no cover -- 128 random bits
            continue
        return fd, str(name)


def read_all(upload: Upload, limit: int) -> bytes:
    """The bytes of an upload, read back (a snapshot, whose signature covers all of them)."""
    data = upload.temp.read_bytes()
    if len(data) > limit:  # pragma: no cover -- receive() stopped at the limit
        raise Rejected("upload changed")
    return data


def remove(names: Iterable[str]) -> None:
    """Removes stored files; one already gone is not an error."""
    for name in names:
        path_of(name).unlink(missing_ok=True)


def remove_stale_uploads(before: datetime) -> int:
    """Removes the temporary files of uploads last written before ``before``: those a stop of
    the relay cut off. Returns how many went."""
    removed = 0
    limit = before.timestamp()
    for path in directory().glob(_UPLOAD + "*"):
        try:
            if path.is_file() and path.stat().st_mtime < limit:
                path.unlink()
                removed += 1
        except FileNotFoundError:  # pragma: no cover -- renamed or removed meanwhile
            continue
    return removed
