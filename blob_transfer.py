"""
blob_transfer.py -- move a file's CIPHERTEXT between a client and the server.

Encryption is chunked_crypto.py; this module is the plumbing around it.  It is
CLIENT code: the DEK is used here, on the user's device, and what crosses the
wire is ciphertext only.

Sending
-------
`send(transport, source, dek)` encrypts `source` chunk by chunk and delivers
the ciphertext one of two ways, returning the fields to put in the upload (or
revocation) request:

    small   {"blob_b64": "..."}       the ciphertext, inline in that request
    large   {"blob_upload": "<id>"}   it was sent ahead, in parts, to an
                                      upload session the request now names

Which one is decided by size alone (INLINE_LIMIT).  For a large file nothing
is ever held whole: at most one part (PART_SIZE) of ciphertext is in memory.
Every part travels with its SHA-256; the server checks it on arrival, and a
part that was damaged or lost on the way is sent again -- only that part.

Receiving
---------
The server's /file/ answer carries `blob_b64` for a small file and null for a
large one.  `fetch` yields the ciphertext either way -- from the answer, or
streamed from /api/blobs/file/<file_id>/ -- and `open_bytes` / `open_to_file`
decrypt it.

Re-encrypting
-------------
`reseal` is the revocation step for the mechanisms that must re-encrypt: it
pipes  download -> decrypt (old DEK) -> encrypt (new DEK) -> upload  one chunk
at a time, so the plaintext of a large file is never whole in memory and
never touches the disk.

A transport must provide, besides get / post_json:
    put_bytes(path, data, headers) -> (status, body)
    get_stream(path)       -> (status, iterator of bytes | error body)
    delete(path)           -> (status, body)
"""

from __future__ import annotations

import base64
import hashlib
from typing import Iterable, Iterator

import chunked_crypto

# Ciphertext up to this size rides inline in the JSON request.  Must not
# exceed the server's VAULT_INLINE_BLOB_BYTES.
INLINE_LIMIT = 256 * 1024

# Size of one part of an upload session.  Must not exceed the server's
# VAULT_MAX_PART_BYTES (the server says what that is when a session opens).
PART_SIZE = 4 * 1024 * 1024

CHUNK_SIZE = chunked_crypto.DEFAULT_CHUNK_SIZE

# How many times one part is retried before the upload is given up.
PART_ATTEMPTS = 3


class TransferError(Exception):
    """Moving ciphertext failed.  Carries the HTTP status and body if any."""

    def __init__(self, message: str, status: int | None = None, body=None):
        super().__init__(message)
        self.status = status
        self.body = body


def _detail(body) -> str:
    return str(body.get("detail", body)) if isinstance(body, dict) else str(body)


# ===========================================================================
# Sending
# ===========================================================================


def send_ciphertext(transport, pieces: Iterable[bytes]) -> dict:
    """Deliver an already-encrypted stream; return the request fields naming it."""
    buffer = bytearray()
    session = None            # set once the stream outgrows INLINE_LIMIT
    digest, total, number = hashlib.sha256(), 0, 0
    part_size = PART_SIZE

    def put(part: bytes) -> None:
        nonlocal number, total
        checksum = hashlib.sha256(part).hexdigest()
        for attempt in range(PART_ATTEMPTS):
            try:
                status, body = transport.put_bytes(
                    f"/api/blobs/{session}/parts/{number}/", part,
                    {"X-Content-SHA256": checksum})
            except OSError as exc:        # the connection dropped: try again
                status, body = 599, {"detail": str(exc)}
            if status < 400:
                break
            # 409 with next_part one ahead: an earlier attempt DID arrive and
            # only its answer was lost.
            if status == 409 and isinstance(body, dict) and body.get("next_part") == number + 1:
                break
            # 5xx: the server or the network hiccupped.  422: the part arrived
            # damaged (its checksum did not match).  Both are worth re-sending;
            # anything else is a refusal.
            if (status < 500 and status != 422) or attempt == PART_ATTEMPTS - 1:
                raise TransferError(
                    f"upload of part {number} failed ({status}): {_detail(body)}", status, body)
        digest.update(part)
        total += len(part)
        number += 1

    try:
        for piece in pieces:
            buffer += piece
            if session is None and len(buffer) > INLINE_LIMIT:
                status, body = transport.post_json("/api/blobs/", {})
                if status >= 400:
                    raise TransferError(
                        f"could not start an upload ({status}): {_detail(body)}", status, body)
                session = body["upload_id"]
                part_size = min(PART_SIZE, body.get("max_part_bytes", PART_SIZE))
            while session is not None and len(buffer) >= part_size:
                put(bytes(buffer[:part_size]))
                del buffer[:part_size]

        if session is None:
            return {"blob_b64": base64.b64encode(bytes(buffer)).decode()}

        if buffer:
            put(bytes(buffer))
        status, body = transport.post_json(
            f"/api/blobs/{session}/complete/",
            {"parts": number, "size": total, "sha256": digest.hexdigest()})
        if status >= 400:
            raise TransferError(
                f"the upload could not be completed ({status}): {_detail(body)}", status, body)
        return {"blob_upload": session}
    except BaseException:
        # Encryption failed, the connection died, the server said no: whatever
        # was already sent is useless, so ask the server to drop it.
        discard(transport, {"blob_upload": session} if session else {})
        raise


def send(transport, source, dek: bytes, chunk_size: int | None = None) -> dict:
    """Encrypt `source` under `dek` and deliver the ciphertext.

    `source` is bytes, a path, or an open binary file.  Returns
    {"blob_b64": ...} or {"blob_upload": ...} for the caller's request body.
    """
    return send_ciphertext(
        transport, chunked_crypto.encrypt_chunks(source, dek, chunk_size or CHUNK_SIZE))


def discard(transport, fields: dict) -> None:
    """Best effort: drop an upload session a failed request will never use."""
    upload_id = fields.get("blob_upload")
    if not upload_id:
        return
    try:
        transport.delete(f"/api/blobs/{upload_id}/")
    except Exception:
        pass     # the server purges abandoned sessions on its own


# ===========================================================================
# Receiving
# ===========================================================================


def fetch(transport, payload: dict) -> Iterator[bytes]:
    """Yield a file's ciphertext, given the server's /file/ answer for it."""
    inline = payload.get("blob_b64")
    if inline is not None:
        yield base64.b64decode(inline)
        return
    status, body = transport.get_stream(f"/api/blobs/file/{payload['file_id']}/")
    if status >= 400:
        raise TransferError(
            f"download of '{payload['file_id']}' failed ({status}): {_detail(body)}",
            status, body)
    yield from body


def open_bytes(transport, payload: dict, dek: bytes) -> bytes:
    """Download and decrypt into memory.  For files known to be small."""
    return chunked_crypto.decrypt_bytes(fetch(transport, payload), dek)


def open_to_file(transport, payload: dict, dek: bytes, destination) -> int:
    """Download and decrypt to `destination`, chunk by chunk.

    The file appears under its final name only if every chunk authenticated;
    see chunked_crypto.decrypt_to_file.  Returns the number of bytes written.
    """
    return chunked_crypto.decrypt_to_file(fetch(transport, payload), dek, destination)


# ===========================================================================
# Re-encrypting (revocation)
# ===========================================================================


def reseal(transport, payload: dict, old_dek: bytes, new_dek: bytes) -> dict:
    """Re-encrypt a stored file under `new_dek` and deliver the new ciphertext.

    download -> decrypt -> encrypt -> upload, streamed.  Returns the request
    fields naming the new ciphertext, like `send`.
    """
    return send_ciphertext(transport, chunked_crypto.reencrypt_chunks(
        fetch(transport, payload), old_dek, new_dek, CHUNK_SIZE))
