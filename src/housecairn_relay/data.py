# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of section 3.3 of the protocol: batches, snapshots and blobs. The relay reads the
magic, the JSON header and the signature of a batch or a snapshot, the magic and the size of
a blob, and stores the bytes as they came; it never decrypts anything."""

from __future__ import annotations

import hashlib
import json
import struct
from typing import Any, TypeGuard

from django.db import IntegrityError, transaction
from django.http import FileResponse, HttpResponseBase
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from rest_framework.request import Request
from rest_framework.response import Response

from . import limits, push, retention, storage
from .entitlement import access
from .errors import error
from .membership import Forbidden, is_epoch
from .models import Batch, Blob, Snapshot, Space
from .views import _INDEX, SpaceScopedView, _refusal, caller, stored_state, usage
from .wire import Rejected, TooLarge, b64, unb64

BATCH_MAGIC = b"HCB1"
SNAPSHOT_MAGIC = b"HCS1"
SIGNATURE = 64
NONCE = 24
TAG = 16
STREAM_HEADER = 24
STREAM_TAG = 17
# seq and covers are stored in a BigIntegerField: 2**63 - 1 at most on every database.
BIG_MAX = 2**63 - 1
NOT_OF_SPACE = "The token is not one of this space."
DEFAULT_PAGE = 100


def _is_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _signed_header(data: bytes, magic: bytes, what: str) -> tuple[dict[str, Any], int]:
    """Reads ``magic | header_len u16 | header JSON`` at the start of ``data``; returns the
    header and its end. The signature is the last 64 bytes, after at least the header."""
    if len(data) < 6 + SIGNATURE or data[:4] != magic:
        raise Rejected(f"{what} magic")
    (length,) = struct.unpack(">H", data[4:6])
    end = 6 + length
    if length == 0 or length > limits.header_bytes() or end + SIGNATURE > len(data):
        raise Rejected(f"{what} header length")
    try:
        header = json.loads(data[6:end].decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise Rejected(f"{what} header is not JSON") from exc
    if not isinstance(header, dict) or header.get("v") != 1 or not _is_int(header.get("v")):
        raise Rejected(f"{what} version")
    return header, end


def _check_writer(
    space: Space, request: Request, header: dict[str, Any], data: bytes, what: str
) -> int:
    """Checks the space, the device, the epoch and the signature of a header; returns the
    epoch. The device is the caller's, not removed, and signed every byte before the last
    64 (sections 2.3 and 2.4)."""
    if header.get("space") != space.id:
        raise Rejected(f"{what} space is not the one of the route")
    user = caller(request)
    if user is None or header.get("device") != user.device:
        raise Forbidden(f"{what} device is not the one of the token")
    epoch = header.get("epoch")
    if not is_epoch(epoch):
        raise Rejected(f"{what} epoch")
    if epoch not in (space.epoch, space.epoch - 1):
        raise Forbidden(f"{what} epoch is not the current one or the one before it")
    state = stored_state(space)
    member = state.device(unb64(user.device, length=16))
    if member is None or member.removed:
        raise Forbidden(f"{what} device is removed")
    try:
        VerifyKey(member.sign_pk).verify(data[:-SIGNATURE], data[-SIGNATURE:])
    except BadSignatureError as exc:
        raise Forbidden(f"{what} signature") from exc
    return epoch


def _check_quota(space: Space, adding: int) -> None:
    """413 when ``adding`` bytes would bring the space over its quota; nothing is stored."""
    limit = limits.space_bytes()
    if usage(space) + adding > limit:
        raise TooLarge("the storage of the space", limit)


def _lock(space: Space) -> Space | None:
    """The row of ``space``, locked until the end of the transaction; ``None`` when the
    space was deleted since the token was checked (the same answer as a token of another
    space follows)."""
    return Space.objects.select_for_update().filter(id=space.id).first()


def _page(request: Request, maximum: int) -> int:
    value = request.query_params.get("limit")
    if value is None:
        return min(DEFAULT_PAGE, maximum)
    if not _INDEX.fullmatch(value) or int(value) < 1:
        raise Rejected("limit is not a positive integer")
    return min(int(value), maximum)


class BatchesView(SpaceScopedView):
    def post(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, NOT_OF_SPACE)
        if not access.uploads_open(space):  # section 3.5: read only, before any byte
            return error(402, access.PAYMENT_REQUIRED)
        try:
            data = storage.read_body(request._request, limits.batch_wire_bytes(), "batch")
            header, end = _signed_header(data, BATCH_MAGIC, "batch")
            sealed = len(data) - end - NONCE - SIGNATURE - TAG  # the padded plaintext
            if sealed > limits.batch_bytes():
                raise TooLarge("batch", limits.batch_bytes())
            if sealed < limits.BATCH_PAD or sealed % limits.BATCH_PAD:
                raise Rejected("batch size is not the one of a padded batch")
            seq = header.get("seq")
            if not _is_int(seq) or not 1 <= seq <= BIG_MAX:
                raise Rejected("batch seq")
            if not _is_int(header.get("sv")) or header["sv"] < 0:
                raise Rejected("batch sv")
            digest = hashlib.sha256(data).hexdigest()
            with transaction.atomic():
                locked = _lock(space)
                if locked is None:
                    return error(403, NOT_OF_SPACE)
                _check_writer(locked, request, header, data, "batch")
                known = Batch.objects.filter(space=locked, device=header["device"], seq=seq)
                same = known.only("pos", "digest").first()
                if same is not None:
                    if same.digest == digest:
                        return Response({"pos": same.pos}, status=200)
                    return error(409, "Another batch has this device and seq.")
                _check_quota(locked, len(data))
                locked.pos += 1
                Batch.objects.create(
                    space=locked,
                    pos=locked.pos,
                    device=header["device"],
                    seq=seq,
                    data=data,
                    size=len(data),
                    digest=digest,
                )
                locked.save(update_fields=["pos"])
                # The other devices are woken once the batch is committed, out of this
                # request: the answer never depends on a wake-up.
                push.schedule(locked.id, header["device"])
        except IntegrityError:  # pragma: no cover -- the space row is locked first
            return error(409, "Another batch has this device and seq.")
        except Rejected as exc:
            return _refusal(exc)
        return Response({"pos": locked.pos}, status=201)

    def get(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, NOT_OF_SPACE)
        after_text = request.query_params.get("after", "0")
        if not _INDEX.fullmatch(after_text):
            return error(400, "after is not an integer.")
        try:
            limit = _page(request, limits.page_batches())
        except Rejected as exc:
            return _refusal(exc)
        after = int(after_text)
        if after < space.oldest_pos:
            return error(410, "Batches up to this position are gone: load the snapshot.")
        rows = space.batches.filter(pos__gt=after).order_by("pos").only("pos", "data")
        batches: list[dict[str, Any]] = []
        size = 0
        more = False
        for row in rows[: limit + 1].iterator(chunk_size=50):
            data = bytes(row.data)
            if len(batches) == limit or (batches and size + len(data) > limits.page_bytes()):
                more = True
                break
            batches.append({"pos": row.pos, "data": b64(data)})
            size += len(data)
        return Response({"batches": batches, "more": more})


class SnapshotView(SpaceScopedView):
    def put(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, NOT_OF_SPACE)
        if not access.uploads_open(space):  # section 3.5: read only, before any byte
            return error(402, access.PAYMENT_REQUIRED)
        upload: storage.Upload | None = None
        try:
            upload = storage.receive(request._request, limits.snapshot_bytes(), "snapshot")
            data = storage.read_all(upload, limits.snapshot_bytes())
            header, end = _signed_header(data, SNAPSHOT_MAGIC, "snapshot")
            if len(data) < end + STREAM_HEADER + STREAM_TAG + SIGNATURE:
                raise Rejected("snapshot is cut")
            covers = header.get("covers")
            if not _is_int(covers) or not 0 <= covers <= BIG_MAX:
                raise Rejected("snapshot covers")
            name = storage.new_name()
            with transaction.atomic():
                locked = _lock(space)
                if locked is None:
                    return error(403, NOT_OF_SPACE)
                _check_writer(locked, request, header, data, "snapshot")
                if covers > locked.pos:
                    raise Rejected("snapshot covers a position the relay has not given")
                same = Snapshot.objects.filter(
                    space=locked, device=header["device"], digest=upload.digest, size=upload.size
                )
                if same.exists():
                    return Response(status=200)
                Snapshot.objects.create(
                    space=locked,
                    covers=covers,
                    device=header["device"],
                    file=name,
                    size=upload.size,
                    digest=upload.digest,
                )
                # Only two snapshots are kept (retention.py): the others go now, and the
                # quota counts the space without them. A snapshot that covers less than the
                # two kept goes at once.
                retention.drop_beyond_kept(locked)
                _check_quota(locked, 0)
                upload.keep(name)
                upload = None
        except Rejected as exc:
            return _refusal(exc)
        finally:
            if upload is not None:
                upload.discard()
        return Response(status=201)

    def get(self, request: Request, s: str) -> HttpResponseBase:
        space = self.space(request, s)
        if space is None:
            return error(403, NOT_OF_SPACE)
        latest = retention.served(space)
        if latest is None:
            return error(404, "This space has no snapshot.")
        return _file(latest.file, latest.size)


def _file(name: str, size: int) -> HttpResponseBase:
    try:
        handle = storage.path_of(name).open("rb")
    except FileNotFoundError:  # removed at the same time by a deletion
        return error(404, "Not found.")
    answer = FileResponse(handle, content_type="application/octet-stream")
    answer["Content-Length"] = str(size)
    return answer


def _blob_id(text: str) -> bytes:
    return unb64(text, length=16, what="blob id")


def _blob_size_ok(size: int) -> bool:
    chunks, rest = divmod(size - limits.BLOB_HEAD, limits.BLOB_CHUNK)
    return size > limits.BLOB_HEAD and chunks >= 1 and rest == 0


class BlobView(SpaceScopedView):
    def put(self, request: Request, s: str, blob: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, NOT_OF_SPACE)
        if not access.uploads_open(space):  # section 3.5: read only, before any byte
            return error(402, access.PAYMENT_REQUIRED)
        upload: storage.Upload | None = None
        try:
            raw_id = _blob_id(blob)
            upload = storage.receive(request._request, limits.blob_bytes(), "blob", head=4)
            if upload.head != limits.BLOB_MAGIC:
                raise Rejected("blob magic")
            if not _blob_size_ok(upload.size):
                raise Rejected("blob size is not the one of whole chunks")
            name = storage.new_name()
            with transaction.atomic():
                locked = _lock(space)
                if locked is None:
                    return error(403, NOT_OF_SPACE)
                same = Blob.objects.filter(space=locked, blob_id=raw_id).first()
                if same is not None:
                    if same.digest == upload.digest and same.size == upload.size:
                        return Response(status=200)
                    return error(409, "Another blob has this id.")
                _check_quota(locked, upload.size)
                Blob.objects.create(
                    space=locked,
                    blob_id=raw_id,
                    file=name,
                    size=upload.size,
                    digest=upload.digest,
                )
                upload.keep(name)
                upload = None
        except IntegrityError:  # pragma: no cover -- the space row is locked first
            return error(409, "Another blob has this id.")
        except Rejected as exc:
            return _refusal(exc)
        finally:
            if upload is not None:
                upload.discard()
        return Response(status=201)

    def get(self, request: Request, s: str, blob: str) -> HttpResponseBase:
        space = self.space(request, s)
        if space is None:
            return error(403, NOT_OF_SPACE)
        try:
            raw_id = _blob_id(blob)
        except Rejected as exc:
            return _refusal(exc)
        row = Blob.objects.filter(space=space, blob_id=raw_id).first()
        if row is None:
            return error(404, "Unknown blob.")
        return _file(row.file, row.size)

    def delete(self, request: Request, s: str, blob: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, NOT_OF_SPACE)
        try:
            raw_id = _blob_id(blob)
        except Rejected as exc:
            return _refusal(exc)
        with transaction.atomic():
            row = Blob.objects.select_for_update().filter(space=space, blob_id=raw_id).first()
            if row is None:
                return error(404, "Unknown blob.")
            name = row.file
            row.delete()
            transaction.on_commit(lambda: storage.remove([name]))
        return Response(status=204)


class BlobsView(SpaceScopedView):
    def get(self, request: Request, s: str) -> Response:
        space = self.space(request, s)
        if space is None:
            return error(403, NOT_OF_SPACE)
        try:
            limit = _page(request, limits.page_blobs())
            after = request.query_params.get("after")
            rows = Blob.objects.filter(space=space)
            if after is not None:
                rows = rows.filter(blob_id__gt=_blob_id(after))
        except Rejected as exc:
            return _refusal(exc)
        found = list(rows.order_by("blob_id").only("blob_id", "size", "created_at")[: limit + 1])
        return Response(
            {
                "blobs": [
                    {
                        "id": b64(bytes(b.blob_id)),
                        "size": b.size,
                        "created": int(b.created_at.timestamp()),
                    }
                    for b in found[:limit]
                ],
                "more": len(found) > limit,
            }
        )
