"""
chunked_crypto.py -- encrypt a file of any size in constant memory.

file_crypto.encrypt_file() seals a whole file with one AES-GCM call.  That is
fine for a small file and impossible for a large one: the plaintext, the
ciphertext and a base64 copy of it all have to sit in memory at once.

This module seals a file as a sequence of CHUNKS instead.  Each chunk is its
own AES-256-GCM ciphertext, so encrypting or decrypting needs memory for one
chunk (1 MiB by default) however large the file is.

Splitting a file into separately authenticated chunks invites three attacks a
single ciphertext does not have: dropping chunks from the end, reordering
them, and gluing chunks of one file onto another.  The construction below
(the "STREAM" construction of Hoang, Reyhanitabar, Rogaway and Vizar) rules
all three out:

    nonce of chunk i = prefix (7 random bytes) | i (4 bytes) | last? (1 byte)

  * the COUNTER i is part of the nonce, so a chunk moved to another position
    fails to authenticate;
  * the LAST flag is part of the nonce, so a stream cut short fails too: its
    final chunk was sealed as "not last" and is now being opened as "last";
  * the HEADER (format, chunk size, prefix) is authenticated with every chunk,
    so a chunk cannot be transplanted into a stream with another header.

Every file gets a fresh DEK, and every stream a fresh random prefix, so a
(key, nonce) pair is never used twice.

Format
------
    header   "SFSC" | version (1) | chunk size (4, big endian) | prefix (7)
    chunk*   AES-256-GCM(plaintext chunk) -- chunk size + 16-byte tag,
             the last one shorter (and possibly empty)

A blob that does not begin with the header is treated as the older
single-shot format (file_crypto.encrypt_file), so files stored before this
module existed still open.

This is CLIENT code.  It needs the DEK, and the DEK never leaves a client.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import Iterable, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"SFSC"
VERSION = 1
HEADER_LENGTH = len(MAGIC) + 1 + 4 + 7
TAG_LENGTH = 16

DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_CHUNK_SIZE = 64 * 1024 * 1024
MAX_CHUNKS = 2 ** 32


class ChunkedCryptoError(Exception):
    """The stream is damaged, cut short, reordered, or the key is wrong."""


# ---------------------------------------------------------------------------
# Reading a plaintext source
# ---------------------------------------------------------------------------


def read_source(source, chunk_size: int = DEFAULT_CHUNK_SIZE) -> Iterator[bytes]:
    """Yield `source` in pieces: bytes, a path, or an open binary file.

    A path or a file is read piece by piece and never loaded whole.
    """
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
        for start in range(0, len(data), chunk_size):
            yield data[start:start + chunk_size]
        return
    if isinstance(source, (str, os.PathLike)):
        with open(source, "rb") as handle:
            yield from read_source(handle, chunk_size)
        return
    if hasattr(source, "read"):
        while True:
            piece = source.read(chunk_size)
            if not piece:
                return
            yield piece
    else:
        yield from source


def _rechunk(pieces: Iterable[bytes], size: int) -> Iterator[bytes]:
    """Regroup arbitrary pieces into pieces of exactly `size` (the last shorter)."""
    buffer = bytearray()
    for piece in pieces:
        buffer += piece
        while len(buffer) >= size:
            yield bytes(buffer[:size])
            del buffer[:size]
    if buffer:
        yield bytes(buffer)


def _with_last_flag(items: Iterable[bytes]) -> Iterator[tuple[bytes, bool]]:
    """Yield (item, is_last).  An empty input yields one empty, last item."""
    iterator = iter(items)
    try:
        current = next(iterator)
    except StopIteration:
        yield b"", True
        return
    for following in iterator:
        yield current, False
        current = following
    yield current, True


def _nonce(prefix: bytes, index: int, last: bool) -> bytes:
    return prefix + struct.pack(">I", index) + (b"\x01" if last else b"\x00")


# ---------------------------------------------------------------------------
# Encrypt
# ---------------------------------------------------------------------------


def encrypt_chunks(source, dek: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> Iterator[bytes]:
    """Yield the ciphertext of `source`: the header, then one sealed chunk at a time.

    `source` is bytes, a path, an open binary file, or an iterable of bytes.
    """
    if not 0 < chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError("chunk size out of range")
    aead = AESGCM(dek)
    prefix = os.urandom(7)
    header = MAGIC + bytes([VERSION]) + struct.pack(">I", chunk_size) + prefix
    yield header

    pieces = _rechunk(read_source(source, chunk_size), chunk_size)
    for index, (chunk, last) in enumerate(_with_last_flag(pieces)):
        if index >= MAX_CHUNKS:
            raise ChunkedCryptoError("file too large for this chunk size")
        yield aead.encrypt(_nonce(prefix, index, last), chunk, header)


def encrypt_bytes(plaintext: bytes, dek: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> bytes:
    """Seal a small value in one go.  The same format as encrypt_chunks."""
    return b"".join(encrypt_chunks(plaintext, dek, chunk_size))


def ciphertext_size(plaintext_size: int, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
    """How many bytes encrypt_chunks will produce for a plaintext of this size."""
    chunks = max(1, -(-plaintext_size // chunk_size))
    return HEADER_LENGTH + plaintext_size + chunks * TAG_LENGTH


# ---------------------------------------------------------------------------
# Decrypt
# ---------------------------------------------------------------------------


def is_chunked(first_bytes: bytes) -> bool:
    return first_bytes[:len(MAGIC) + 1] == MAGIC + bytes([VERSION])


def decrypt_chunks(ciphertext: Iterable[bytes] | bytes, dek: bytes) -> Iterator[bytes]:
    """Yield the plaintext of a stream, one chunk at a time.

    `ciphertext` may arrive in pieces of any size -- network reads do not line
    up with chunk boundaries.  Raises ChunkedCryptoError the moment a chunk
    fails to authenticate.

    IMPORTANT for callers that write the output somewhere: chunks yielded
    before a failure were each authentic, but the FILE is not until the
    iterator finishes without raising.  Write to a temporary name and rename
    only on success -- see decrypt_to_file.
    """
    if isinstance(ciphertext, (bytes, bytearray, memoryview)):
        ciphertext = [bytes(ciphertext)]
    pieces = iter(ciphertext)

    head = bytearray()
    for piece in pieces:
        head += piece
        if len(head) >= HEADER_LENGTH:
            break

    if not is_chunked(bytes(head[:HEADER_LENGTH])):
        # The older single-shot format: nonce (12) | AES-GCM ciphertext.
        for piece in pieces:
            head += piece
        try:
            yield AESGCM(dek).decrypt(bytes(head[:12]), bytes(head[12:]), None)
        except (InvalidTag, ValueError):
            raise ChunkedCryptoError("the file could not be decrypted") from None
        return

    if len(head) < HEADER_LENGTH:
        raise ChunkedCryptoError("the encrypted file is cut short")
    header = bytes(head[:HEADER_LENGTH])
    chunk_size = struct.unpack(">I", header[5:9])[0]
    if not 0 < chunk_size <= MAX_CHUNK_SIZE:
        raise ChunkedCryptoError("the encrypted file has a damaged header")
    prefix = header[9:16]
    aead = AESGCM(dek)

    def rest():
        yield bytes(head[HEADER_LENGTH:])
        yield from pieces

    sealed_chunks = _rechunk(rest(), chunk_size + TAG_LENGTH)
    for index, (sealed, last) in enumerate(_with_last_flag(sealed_chunks)):
        try:
            yield aead.decrypt(_nonce(prefix, index, last), sealed, header)
        except (InvalidTag, ValueError):
            raise ChunkedCryptoError(
                "the file could not be decrypted: wrong key, or the encrypted "
                "file was damaged, cut short or rearranged") from None


def decrypt_bytes(ciphertext: Iterable[bytes] | bytes, dek: bytes) -> bytes:
    """Open a stream into memory.  For small values and for tests."""
    return b"".join(decrypt_chunks(ciphertext, dek))


def decrypt_to_file(ciphertext: Iterable[bytes] | bytes, dek: bytes, destination) -> int:
    """Decrypt to `destination`, which appears only if the WHOLE stream is authentic.

    The plaintext is written to "<destination>.part" and renamed at the end.
    If any chunk fails -- including a missing final chunk -- the partial file
    is deleted and ChunkedCryptoError is raised, so a truncated or tampered
    file can never be mistaken for the real one.  Returns the bytes written.
    """
    destination = Path(destination)
    partial = destination.with_name(destination.name + ".part")
    written = 0
    try:
        with open(partial, "wb") as handle:
            for chunk in decrypt_chunks(ciphertext, dek):
                handle.write(chunk)
                written += len(chunk)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    os.replace(partial, destination)
    return written


def reencrypt_chunks(ciphertext: Iterable[bytes] | bytes, old_dek: bytes, new_dek: bytes,
                     chunk_size: int = DEFAULT_CHUNK_SIZE) -> Iterator[bytes]:
    """Re-encrypt a stream under a new DEK, one chunk at a time.

    This is what a revocation that must re-encrypt the file does.  The
    plaintext passes through memory a chunk at a time and is never written to
    disk.  If the old stream turns out to be damaged the iterator raises, and
    the caller must discard whatever it already produced.
    """
    return encrypt_chunks(decrypt_chunks(ciphertext, old_dek), new_dek, chunk_size)


if __name__ == "__main__":
    key = AESGCM.generate_key(bit_length=256)
    message = b"This is a secret message. " * 100_000
    sealed = list(encrypt_chunks(message, key, chunk_size=64 * 1024))
    print(f"plaintext {len(message)} bytes -> {len(sealed) - 1} chunks, "
          f"{sum(map(len, sealed))} bytes of ciphertext")
    print("round trip matches:", decrypt_bytes(sealed, key) == message)
    try:
        decrypt_bytes(sealed[:-1], key)
    except ChunkedCryptoError as exc:
        print("last chunk removed ->", exc)
