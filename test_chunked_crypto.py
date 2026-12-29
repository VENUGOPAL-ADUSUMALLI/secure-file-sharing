"""
Tests for chunked_crypto.py -- large-file encryption in constant memory.

Run:  python -m unittest test_chunked_crypto
"""

import os
import tempfile
import tracemalloc
import unittest
from pathlib import Path

import chunked_crypto as cc
from file_crypto import encrypt_file, generate_dek

CHUNK = 1024  # small chunks keep the tests fast and the edge cases close


def seal(plaintext, dek, chunk_size=CHUNK):
    """Header followed by the sealed chunks, as a list."""
    return list(cc.encrypt_chunks(plaintext, dek, chunk_size))


class RoundTripTests(unittest.TestCase):
    def setUp(self):
        self.dek = generate_dek()

    def test_round_trip_at_every_boundary(self):
        for size in (0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 5 * CHUNK + 7):
            with self.subTest(size=size):
                plaintext = os.urandom(size)
                sealed = cc.encrypt_bytes(plaintext, self.dek, CHUNK)
                self.assertEqual(cc.decrypt_bytes(sealed, self.dek), plaintext)

    def test_size_is_predictable(self):
        for size in (0, 1, CHUNK, CHUNK + 1, 9 * CHUNK):
            with self.subTest(size=size):
                sealed = cc.encrypt_bytes(os.urandom(size), self.dek, CHUNK)
                self.assertEqual(len(sealed), cc.ciphertext_size(size, CHUNK))

    def test_ciphertext_does_not_contain_the_plaintext(self):
        plaintext = b"TOP-SECRET-MARKER" * 500
        sealed = cc.encrypt_bytes(plaintext, self.dek, CHUNK)
        self.assertNotIn(b"TOP-SECRET-MARKER", sealed)

    def test_same_file_encrypts_differently_each_time(self):
        plaintext = os.urandom(3 * CHUNK)
        self.assertNotEqual(cc.encrypt_bytes(plaintext, self.dek, CHUNK),
                            cc.encrypt_bytes(plaintext, self.dek, CHUNK))

    def test_ciphertext_may_arrive_in_pieces_of_any_size(self):
        plaintext = os.urandom(4 * CHUNK + 123)
        sealed = cc.encrypt_bytes(plaintext, self.dek, CHUNK)
        for piece in (1, 7, 100, CHUNK, CHUNK + 16, 5000):
            with self.subTest(piece=piece):
                pieces = [sealed[i:i + piece] for i in range(0, len(sealed), piece)]
                self.assertEqual(cc.decrypt_bytes(pieces, self.dek), plaintext)

    def test_sources_bytes_path_and_file_give_the_same_plaintext(self):
        plaintext = os.urandom(3 * CHUNK + 5)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.bin"
            path.write_bytes(plaintext)
            from_path = cc.decrypt_bytes(seal(path, self.dek), self.dek)
            with open(path, "rb") as handle:
                from_file = cc.decrypt_bytes(seal(handle, self.dek), self.dek)
        self.assertEqual(from_path, plaintext)
        self.assertEqual(from_file, plaintext)

    def test_older_single_shot_files_still_open(self):
        plaintext = b"stored before chunking existed"
        legacy = encrypt_file(plaintext, self.dek)
        self.assertEqual(cc.decrypt_bytes(legacy, self.dek), plaintext)

    def test_older_file_with_the_wrong_key_is_refused(self):
        legacy = encrypt_file(b"secret", self.dek)
        with self.assertRaises(cc.ChunkedCryptoError):
            cc.decrypt_bytes(legacy, generate_dek())


class TamperingTests(unittest.TestCase):
    """Everything an attacker holding the ciphertext could try."""

    def setUp(self):
        self.dek = generate_dek()
        self.plaintext = os.urandom(4 * CHUNK)
        self.sealed = seal(self.plaintext, self.dek)   # [header, c0, c1, c2, c3]
        self.assertEqual(len(self.sealed), 5)

    def refused(self, pieces, dek=None):
        with self.assertRaises(cc.ChunkedCryptoError):
            cc.decrypt_bytes(pieces, dek or self.dek)

    def test_wrong_key(self):
        self.refused(self.sealed, generate_dek())

    def test_flipped_bit_in_any_chunk(self):
        for index in range(1, 5):
            with self.subTest(chunk=index):
                damaged = list(self.sealed)
                chunk = bytearray(damaged[index])
                chunk[10] ^= 1
                damaged[index] = bytes(chunk)
                self.refused(damaged)

    def test_last_chunk_removed(self):
        self.refused(self.sealed[:-1])

    def test_cut_in_the_middle_of_a_chunk(self):
        whole = b"".join(self.sealed)
        self.refused(whole[:len(whole) - 100])

    def test_cut_at_a_chunk_boundary_of_a_longer_file(self):
        # Keep the header and exactly two whole chunks: every byte present is
        # authentic, yet the stream must still be refused.
        self.refused(self.sealed[:3])

    def test_header_only(self):
        self.refused(self.sealed[:1])

    def test_chunks_swapped(self):
        header, c0, c1, c2, c3 = self.sealed
        self.refused([header, c1, c0, c2, c3])

    def test_chunk_repeated(self):
        header, c0, c1, c2, c3 = self.sealed
        self.refused([header, c0, c1, c1, c2, c3])

    def test_extra_data_appended(self):
        self.refused(self.sealed + [b"\x00" * 40])

    def test_chunk_from_another_file_under_the_same_key(self):
        other = seal(os.urandom(4 * CHUNK), self.dek)
        mixed = list(self.sealed)
        mixed[2] = other[2]
        self.refused(mixed)

    def test_header_altered(self):
        header = bytearray(self.sealed[0])
        header[-1] ^= 1
        self.refused([bytes(header)] + self.sealed[1:])

    def test_empty_file_cannot_be_forged_by_truncation(self):
        # An empty file is a header plus one sealed empty chunk. Cutting a real
        # file down to its header must not look like an empty file.
        empty = seal(b"", self.dek)
        self.assertEqual(len(empty), 2)
        self.assertEqual(cc.decrypt_bytes(empty, self.dek), b"")
        self.refused(self.sealed[:1])


class FileOutputTests(unittest.TestCase):
    def setUp(self):
        self.dek = generate_dek()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.out = Path(self.directory.name) / "out.bin"

    def test_decrypt_to_file(self):
        plaintext = os.urandom(3 * CHUNK + 9)
        written = cc.decrypt_to_file(seal(plaintext, self.dek), self.dek, self.out)
        self.assertEqual(written, len(plaintext))
        self.assertEqual(self.out.read_bytes(), plaintext)
        self.assertEqual(os.listdir(self.directory.name), ["out.bin"])

    def test_a_truncated_stream_leaves_no_file_behind(self):
        sealed = seal(os.urandom(4 * CHUNK), self.dek)
        with self.assertRaises(cc.ChunkedCryptoError):
            cc.decrypt_to_file(sealed[:-1], self.dek, self.out)
        self.assertEqual(os.listdir(self.directory.name), [])

    def test_a_failed_download_does_not_destroy_an_existing_file(self):
        self.out.write_bytes(b"the copy I already had")
        sealed = seal(os.urandom(2 * CHUNK), self.dek)
        with self.assertRaises(cc.ChunkedCryptoError):
            cc.decrypt_to_file(sealed, generate_dek(), self.out)
        self.assertEqual(self.out.read_bytes(), b"the copy I already had")


class ReEncryptTests(unittest.TestCase):
    def test_reencrypt_changes_the_key_and_keeps_the_content(self):
        old, new = generate_dek(), generate_dek()
        plaintext = os.urandom(3 * CHUNK + 1)
        sealed = seal(plaintext, old)
        resealed = list(cc.reencrypt_chunks(sealed, old, new, CHUNK))
        self.assertEqual(cc.decrypt_bytes(resealed, new), plaintext)
        with self.assertRaises(cc.ChunkedCryptoError):
            cc.decrypt_bytes(resealed, old)

    def test_reencrypt_of_a_damaged_stream_fails(self):
        old, new = generate_dek(), generate_dek()
        sealed = seal(os.urandom(3 * CHUNK), old)
        with self.assertRaises(cc.ChunkedCryptoError):
            list(cc.reencrypt_chunks(sealed[:-1], old, new, CHUNK))


class MemoryTests(unittest.TestCase):
    def test_a_large_file_is_processed_in_constant_memory(self):
        """64 MiB through encrypt and decrypt while holding under 16 MiB."""
        dek = generate_dek()
        size = 64 * 1024 * 1024
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "big.bin"
            block = os.urandom(1024 * 1024)
            with open(source, "wb") as handle:
                for _ in range(size // len(block)):
                    handle.write(block)
            sealed_path = Path(directory) / "big.sealed"
            out = Path(directory) / "big.out"

            tracemalloc.start()
            with open(sealed_path, "wb") as handle:
                for piece in cc.encrypt_chunks(source, dek):
                    handle.write(piece)
            with open(sealed_path, "rb") as handle:
                cc.decrypt_to_file(cc.read_source(handle, 300_000), dek, out)
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            self.assertEqual(out.stat().st_size, size)
            self.assertEqual(sealed_path.stat().st_size, cc.ciphertext_size(size))
            with open(out, "rb") as handle:
                self.assertEqual(handle.read(len(block)), block)
        self.assertLess(peak, 16 * 1024 * 1024, f"peak memory {peak} bytes")


if __name__ == "__main__":
    unittest.main()
