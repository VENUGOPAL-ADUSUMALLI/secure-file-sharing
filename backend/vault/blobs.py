"""
The blob store: where ciphertext lives, and how large ciphertext gets in.

Everything in this module handles CIPHERTEXT that a client already produced.
Nothing here encrypts, decrypts or holds a key -- the only cryptographic
primitive used is SHA-256, as a checksum of bytes the server stores anyway.

Where blobs live
----------------
All reads and writes go through Django's storage API (`default_storage`), so
the same code runs against

  * the local filesystem under MEDIA_ROOT   (development, the test suite)
  * an S3 bucket                            (deployment; see settings.py)

and nothing else in the server needs to know which.

A stored blob is one of two shapes, recorded on its File row:

    blob_parts == 0    ONE object, named `storage_path`      (small files)
    blob_parts == N    N objects, `storage_path`/000000.part ... in order
                                                              (large files)

A large blob stays in the parts it arrived in.  It is never joined into one
object: joining would mean the server re-reading and re-writing the whole
file, which takes time and memory in proportion to its size.

How a large blob arrives
------------------------
A small ciphertext rides inside the upload request, base64 in JSON.  A large
one cannot, so it is sent first, on its own:

    POST   /api/blobs/                       open an upload session
    PUT    /api/blobs/<id>/parts/<n>/        send part n (raw bytes), n = 0, 1, 2, ...
                                             with its SHA-256 in X-Content-SHA256
    POST   /api/blobs/<id>/complete/         declare it finished: parts, size, SHA-256
    DELETE /api/blobs/<id>/                  abandon it

Each part is checked against its SHA-256 as it streams in, so damage in
transit is caught at once and only that part is re-sent.  "Complete" then
only confirms the count and the size; it reads nothing back.

The upload (or revocation) request that follows names the session
(`blob_upload`) instead of carrying the bytes (`blob_b64`), and the session's
parts become that file's ciphertext where they already lie.  A session belongs
to the user who opened it; nobody else can write to it or attach it to a file.

Parts are streamed to storage as they arrive and streamed back out on
download, so the server never holds more than a read buffer of any file.
"""

from __future__ import annotations

import hashlib
import io
import re
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.conf import settings
from django.core.files.base import File as DjangoFile
from django.core.files.storage import default_storage
from django.utils import timezone

from .models import BlobUpload, File, UserAccount

READ_SIZE = 256 * 1024


class BlobError(Exception):
    """A blob request that cannot be honoured.  Becomes a 4xx response."""

    def __init__(self, message: str, status: int = 400, extra: dict | None = None):
        super().__init__(message)
        self.status = status
        self.extra = extra or {}


@dataclass(frozen=True)
class StagedBlob:
    """A reference to a completed upload session, named in a request body."""

    upload_id: str


# ===========================================================================
# Plain storage access
# ===========================================================================


def new_storage_path(mechanism: str) -> str:
    """A fresh, collision-proof name for a single-object ciphertext blob."""
    return f"{mechanism}/{uuid.uuid4().hex}.bin"


def object_names(storage_path: str, parts: int = 0) -> list[str]:
    """The storage objects that make up a blob, in order."""
    if parts == 0:
        return [storage_path]
    return [f"{storage_path}/{number:06d}.part" for number in range(parts)]


def file_objects(file: File) -> list[str]:
    return object_names(file.storage_path, file.blob_parts)


def write_bytes(storage_path: str, data: bytes) -> str:
    """Store `data` under (a name derived from) `storage_path`; return the name used."""
    return default_storage.save(storage_path, DjangoFile(io.BytesIO(bytes(data))))


def open_stream(name: str):
    """Open one storage object for reading piece by piece: read(n) and close().

    On local disk this is an ordinary file.  For S3 the storage library's own
    file object would first download the WHOLE object (into memory, by
    default) before returning a byte, so there the object's body is read
    straight from S3, which streams.
    """
    bucket = getattr(default_storage, "bucket", None)
    if bucket is not None and hasattr(default_storage, "_normalize_name"):
        from storages.utils import clean_name

        key = default_storage._normalize_name(clean_name(name))
        try:
            return bucket.Object(key).get()["Body"]
        except bucket.meta.client.exceptions.NoSuchKey:
            raise FileNotFoundError(name) from None
    return default_storage.open(name, "rb")


def iterate(storage_path: str, parts: int = 0, read_size: int = READ_SIZE):
    """Yield a blob piece by piece, across all its objects, without loading it."""
    for name in object_names(storage_path, parts):
        handle = open_stream(name)
        try:
            while True:
                piece = handle.read(read_size)
                if not piece:
                    break
                yield piece
        finally:
            handle.close()


def iterate_file(file: File):
    return iterate(file.storage_path, file.blob_parts)


def read_bytes(storage_path: str, parts: int = 0) -> bytes:
    """A whole blob in memory.  Only for blobs known to be small, and for tests."""
    return b"".join(iterate(storage_path, parts))


def read_file(file: File) -> bytes:
    return read_bytes(file.storage_path, file.blob_parts)


def _delete_object(name: str) -> None:
    try:
        default_storage.delete(name)
    except FileNotFoundError:
        pass


def delete(storage_path: str, parts: int = 0) -> None:
    """Remove a blob (all its objects).  One that is already gone is not an error."""
    if not storage_path:
        return
    for name in object_names(storage_path, parts):
        _delete_object(name)


def digest_of(file: File) -> str:
    """SHA-256 of a file's ciphertext, computing and recording it if unknown."""
    if not file.blob_sha256:
        digest, size = hashlib.sha256(), 0
        for piece in iterate_file(file):
            digest.update(piece)
            size += len(piece)
        file.blob_size, file.blob_sha256 = size, digest.hexdigest()
        file.save(update_fields=["blob_size", "blob_sha256"])
    return file.blob_sha256


def inline_limit() -> int:
    return settings.VAULT_INLINE_BLOB_BYTES


def inline_b64(file: File) -> str | None:
    """The ciphertext as base64 if it is small enough to send inline, else None.

    None tells the client to stream it from /api/blobs/file/<file_id>/.
    """
    import base64

    if not file.blob_sha256:
        digest_of(file)
    if file.blob_size > inline_limit():
        return None
    return base64.b64encode(read_file(file)).decode()


# ===========================================================================
# Taking in a blob named by an upload or revocation request
# ===========================================================================


def _completed_session(blob: StagedBlob, owner: str, *, lock: bool) -> BlobUpload:
    queryset = BlobUpload.objects.select_for_update() if lock else BlobUpload.objects
    upload = queryset.filter(upload_id=blob.upload_id, owner_id=owner).first()
    # One answer for "no such session" and "somebody else's session".
    if upload is None:
        raise BlobError(f"no upload session '{blob.upload_id}' belongs to you")
    if not upload.completed:
        raise BlobError(f"upload session '{blob.upload_id}' has not been completed")
    return upload


def adopt(blob, owner: str, mechanism: str) -> tuple[str, int, int, str]:
    """Turn a request's blob into a stored blob: (storage_path, parts, size, sha256).

    `blob` is either the bytes that came inline or a StagedBlob naming an
    upload session.  An inline blob is written now, as one object.  A staged
    one is already in storage: its parts stay where they are, the session row
    is removed, and the parts are handed over -- so a session can become the
    ciphertext of exactly one file.
    """
    if isinstance(blob, StagedBlob):
        upload = _completed_session(blob, owner, lock=True)
        result = (_session_path(upload.upload_id), upload.parts, upload.size, upload.sha256)
        upload.delete()
        return result

    data = bytes(blob)
    if not data:
        raise BlobError("the uploaded ciphertext is empty")
    path = write_bytes(new_storage_path(mechanism), data)
    return path, 0, len(data), hashlib.sha256(data).hexdigest()


def digest_of_incoming(blob, owner: str) -> str:
    """SHA-256 of a blob a request refers to, WITHOUT taking it in.

    For a staged blob this is the digest its client declared on "complete".
    Each part was verified against its own digest on the way in; the whole-
    file digest is the client's statement.  It is used only to notice a client
    that re-submits the ciphertext a file already has -- a sanity check on an
    honest client, not a defence against a dishonest owner, who could always
    keep the old key anyway.
    """
    if isinstance(blob, StagedBlob):
        return _completed_session(blob, owner, lock=False).sha256
    return hashlib.sha256(bytes(blob)).hexdigest()


def attach(file: File, blob, owner: str) -> None:
    """Make `blob` the ciphertext of a NEW file row (not yet saved)."""
    file.storage_path, file.blob_parts, file.blob_size, file.blob_sha256 = adopt(
        blob, owner, file.mechanism)


def replace(file: File, blob, owner: str) -> None:
    """Swap a file's ciphertext for a re-encrypted one and delete the old blob.

    The old ciphertext is what a revoked user's old key still opens, so it
    must not survive.  It is deleted once the surrounding database transaction
    commits -- if the revocation is rolled back, the file keeps its blob.
    """
    from django.db import transaction

    old_path, old_parts = file.storage_path, file.blob_parts
    file.storage_path, file.blob_parts, file.blob_size, file.blob_sha256 = adopt(
        blob, owner, file.mechanism)
    file.save(update_fields=["storage_path", "blob_parts", "blob_size", "blob_sha256"])
    transaction.on_commit(lambda: delete(old_path, old_parts))


# ===========================================================================
# Upload sessions
# ===========================================================================

_UPLOAD_ID = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _session_path(upload_id: str) -> str:
    """Where a session's parts live -- and stay, once they are a file's blob."""
    return f"large/{upload_id}"


def _part_name(upload_id: str, number: int) -> str:
    return object_names(_session_path(upload_id), number + 1)[number]


def _session(upload_id: str, caller: str, *, lock: bool = False) -> BlobUpload:
    queryset = BlobUpload.objects.select_for_update() if lock else BlobUpload.objects
    upload = queryset.filter(upload_id=upload_id, owner_id=caller).first() \
        if _UPLOAD_ID.fullmatch(upload_id or "") else None
    if upload is None:
        # The same answer whether the session does not exist or is not yours.
        raise BlobError(f"no upload session '{upload_id}' belongs to you", status=404)
    return upload


def limits() -> dict:
    return {
        "max_part_bytes": settings.VAULT_MAX_PART_BYTES,
        "max_blob_bytes": settings.VAULT_MAX_BLOB_BYTES,
        "inline_blob_bytes": settings.VAULT_INLINE_BLOB_BYTES,
    }


def start_upload(caller: str) -> BlobUpload:
    """Open a session for `caller`.  A user may hold only a few at once."""
    owner = UserAccount.objects.get(username=caller)
    open_now = BlobUpload.objects.filter(owner=owner).count()
    if open_now >= settings.VAULT_MAX_OPEN_UPLOADS:
        raise BlobError(
            f"you already have {open_now} unfinished uploads -- finish or abandon one first",
            status=429)
    return BlobUpload.objects.create(upload_id=uuid.uuid4().hex, owner=owner)


def store_part(upload_id: str, caller: str, number: int, stream, sha256: str,
               declared_length=None) -> BlobUpload:
    """Append part `number` to a session, streaming it from the request body.

    Parts arrive in order.  A client that lost track (a retry after a dropped
    connection) is told which part is expected next, so it can resume.

    `sha256` is what the client computed for this part.  The part is hashed as
    it streams into storage; if the two differ it was damaged on the way, the
    stored copy is deleted, and the client is asked to send that part again.
    """
    if not _SHA256.fullmatch(sha256 or ""):
        raise BlobError("send the part's SHA-256 (hex) in the X-Content-SHA256 header")
    upload = _session(upload_id, caller, lock=True)
    if upload.completed:
        raise BlobError("this upload has already been completed", status=409)
    if number != upload.parts:
        raise BlobError(
            f"part {number} is out of order -- part {upload.parts} is expected next",
            status=409, extra={"next_part": upload.parts})

    part_limit = settings.VAULT_MAX_PART_BYTES
    if declared_length is not None and declared_length > part_limit:
        raise BlobError(f"a part may be at most {part_limit} bytes", status=413)

    # A half-written part left by an attempt that died is simply overwritten.
    target = _part_name(upload.upload_id, number)
    _delete_object(target)
    reader = _CappedReader(stream, part_limit)
    name = default_storage.save(target, DjangoFile(reader))

    problem = None
    if reader.count == 0:
        problem = BlobError("the part is empty")
    elif reader.exceeded:
        problem = BlobError(f"a part may be at most {part_limit} bytes", status=413)
    elif upload.size + reader.count > settings.VAULT_MAX_BLOB_BYTES:
        problem = BlobError(
            f"the file exceeds the limit of {settings.VAULT_MAX_BLOB_BYTES} bytes", status=413)
    elif reader.digest.hexdigest() != sha256:
        problem = BlobError(
            f"part {number} does not match its checksum -- it was damaged in transit; "
            f"send it again", status=422, extra={"next_part": upload.parts})
    elif name != target:
        problem = BlobError("this part could not be stored cleanly -- send it again",
                            status=409, extra={"next_part": upload.parts})
    if problem is not None:
        _delete_object(name)
        raise problem

    upload.parts += 1
    upload.size += reader.count
    upload.save(update_fields=["parts", "size"])
    return upload


def complete_upload(upload_id: str, caller: str, parts: int, size: int, sha256: str) -> BlobUpload:
    """Declare a session finished.  Reads nothing back from storage.

    Every part was already verified against its own checksum as it arrived, so
    all that is left is to confirm nothing is MISSING: the number of parts and
    the total size must be what the client says it sent.  If they are not, the
    client is told which part is expected next and can carry on from there.

    `sha256` is the client's digest of the whole ciphertext; it is recorded
    (see digest_of_incoming for what it is used for).
    """
    upload = _session(upload_id, caller, lock=True)
    if upload.completed:
        if (upload.parts, upload.size, upload.sha256) == (parts, size, sha256):
            return upload            # a repeated "complete" is harmless
        raise BlobError("this upload has already been completed", status=409)
    if upload.parts == 0:
        raise BlobError("no parts have been uploaded")
    if (upload.parts, upload.size) != (parts, size):
        raise BlobError(
            f"{upload.parts} parts ({upload.size} bytes) arrived but the client sent "
            f"{parts} parts ({size} bytes) -- part {upload.parts} is expected next",
            status=409, extra={"next_part": upload.parts})

    upload.completed, upload.sha256 = True, sha256
    upload.save(update_fields=["completed", "sha256"])
    return upload


def abort_upload(upload_id: str, caller: str) -> None:
    """Abandon a session and delete everything it stored."""
    discard(_session(upload_id, caller, lock=True))


def discard(upload: BlobUpload) -> None:
    # +1: a part that failed half-way may have been left behind.
    delete(_session_path(upload.upload_id), upload.parts + 1)
    upload.delete()


def purge_stale_uploads(older_than_hours: float | None = None) -> int:
    """Delete sessions nobody finished or attached to a file.  Returns how many."""
    hours = settings.VAULT_UPLOAD_TTL_HOURS if older_than_hours is None else older_than_hours
    cutoff = timezone.now() - timedelta(hours=hours)
    stale = list(BlobUpload.objects.filter(created_at__lt=cutoff))
    for upload in stale:
        discard(upload)
    return len(stale)


# ===========================================================================
# Stream helpers
# ===========================================================================


class _PieceReader(io.RawIOBase):
    """A read-only, forward-only stream built from `_next_piece(size)`.

    Storage backends differ in how they read what they are given -- some ask
    for a fixed number of bytes, some for "everything" -- so read() honours
    both: read(n) returns up to n bytes, read() / read(-1) returns the rest.
    """

    def readable(self):
        return True

    def _next_piece(self, size: int) -> bytes:
        raise NotImplementedError

    def read(self, size=-1):
        if size is None or size < 0:
            pieces = []
            while True:
                piece = self._next_piece(READ_SIZE)
                if not piece:
                    return b"".join(pieces)
                pieces.append(piece)
        return self._next_piece(size) if size else b""

    def readinto(self, buffer):
        piece = self._next_piece(len(buffer))
        buffer[:len(piece)] = piece
        return len(piece)


class _CappedReader(_PieceReader):
    """Reads a request body: counts and hashes it, and refuses to pass a limit."""

    def __init__(self, stream, limit: int):
        super().__init__()
        self._stream, self._limit = stream, limit
        self.count = 0
        self.exceeded = False
        self.digest = hashlib.sha256()

    def _next_piece(self, size):
        if self.exceeded or self._stream is None:
            return b""
        piece = self._stream.read(size) or b""
        self.count += len(piece)
        if self.count > self._limit:
            self.exceeded = True
            return b""
        self.digest.update(piece)
        return piece
