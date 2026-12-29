"""
Large files: chunked encryption on the client, ciphertext in parts on the wire.

A small file's ciphertext rides inside the upload request.  A large one is
encrypted a chunk at a time (chunked_crypto.py), sent ahead in parts to an
upload session (vault/blobs.py), and named by the request that follows.  These
tests check that nothing about the security of the four mechanisms changes
when a file takes that route:

  * the server still receives ciphertext only, and still runs no crypto;
  * who may fetch a file's ciphertext is decided by the mechanism, as before;
  * revocation still replaces the ciphertext and the old one is deleted;
  * an upload session belongs to one user and becomes one file;
  * a damaged or cut-short ciphertext is refused by the reader, whole.

To keep the suite fast the size limits are shrunk: "large" here is a few
hundred kilobytes, split into 16 KiB chunks and 64 KiB parts.  One test at the
end uses the real limits and a real multi-megabyte file.
"""

import base64
import hashlib
import os
import tempfile
import unittest
from datetime import timedelta
from io import StringIO
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.test import override_settings
from django.utils import timezone

import abe_sharing
import blob_transfer
import chunked_crypto
import client_keystore
import owner_client
import pre_recipient_client
import recipient_client
from file_crypto import encrypt_file, generate_dek
from vault import blobs
from vault.models import BlobUpload, File

from .base import VaultAPITestCase

needs_charm = unittest.skipUnless(abe_sharing.AVAILABLE, abe_sharing.INSTALL_HINT)

MARKER = b"CONFIDENTIAL-PAYROLL-LINE"
SMALL_LIMITS = dict(
    VAULT_INLINE_BLOB_BYTES=8 * 1024,
    VAULT_MAX_PART_BYTES=64 * 1024,
    VAULT_MAX_BLOB_BYTES=4 * 1024 * 1024,
)


def big_content(lines=9000):
    """About 300 KiB of recognisable text: every line carries the marker."""
    return b"".join(MARKER + b"-%06d\n" % number for number in range(lines))


def _b64(raw):
    return base64.b64encode(bytes(raw)).decode()


@override_settings(**SMALL_LIMITS)
class LargeFileTestCase(VaultAPITestCase):
    USERS = ["alice", "bob", "carol", "mallory"]

    def setUp(self):
        super().setUp()
        for name, value in (("INLINE_LIMIT", 4 * 1024), ("PART_SIZE", 64 * 1024),
                            ("CHUNK_SIZE", 16 * 1024)):
            patcher = mock.patch.object(blob_transfer, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.register(*self.USERS)
        self.content = big_content()

    # -- helpers ------------------------------------------------------------

    def stored(self):
        """Every object in the blob store, as paths relative to its root."""
        root = Path(self.media_root)
        return sorted(str(path.relative_to(root)) for path in root.rglob("*") if path.is_file())

    def blob(self, file_id):
        return blobs.read_file(File.objects.get(file_id=file_id))

    def objects_of(self, file_id=None):
        """The storage objects holding a file's ciphertext."""
        file = File.objects.get(file_id=file_id) if file_id else File.objects.get()
        return sorted(blobs.file_objects(file))

    def read(self, file_id, username):
        if File.objects.get(file_id=file_id).mechanism == File.PRE:
            return pre_recipient_client.download(file_id, username, transport=self.transport)
        return recipient_client.download(file_id, username, transport=self.transport)

    def put_parts(self):
        return [(path, body) for method, path, body in self.transport.sent if method == "PUT"]

    def session(self, username="alice"):
        response = self.api(username).post("/api/blobs/", {}, format="json")
        self.assertEqual(response.status_code, 201, response.data)
        return response.data["upload_id"]

    def put(self, username, upload_id, number, data, checksum=None):
        return self.api(username).put(
            f"/api/blobs/{upload_id}/parts/{number}/", data=data,
            content_type="application/octet-stream",
            HTTP_X_CONTENT_SHA256=checksum or hashlib.sha256(data).hexdigest())

    def complete(self, username, upload_id, data, parts=None):
        parts = parts if parts is not None else -(-len(data) // 60_000)
        return self.api(username).post(
            f"/api/blobs/{upload_id}/complete/",
            {"parts": parts, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
            format="json")

    def staged(self, username="alice", data=None):
        """A completed session holding `data`; returns (upload_id, data)."""
        data = data if data is not None else os.urandom(100_000)
        upload_id = self.session(username)
        for number, start in enumerate(range(0, len(data), 60_000)):
            response = self.put(username, upload_id, number, data[start:start + 60_000])
            self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(self.complete(username, upload_id, data).status_code, 200)
        return upload_id, data

    def naive_body(self, file_id, owner, **blob_fields):
        """A naive upload request for `owner` alone, with the given blob fields."""
        wrapped = client_keystore.load_user(owner).wrap_key(generate_dek())
        return {"file_id": file_id, "wrapped_keys": {owner: _b64(wrapped)}, **blob_fields}


# ===========================================================================
# Every mechanism, end to end
# ===========================================================================


class LargeFileRoundTripTests(LargeFileTestCase):
    def check_round_trip(self, mechanism):
        response = self.upload(mechanism, "payroll.bin", "alice", ["bob", "carol"], self.content)
        self.assertEqual(response.status_code, 201, response.data)

        # The upload request named a session; it did not carry the ciphertext.
        body = self.posted(f"/api/{mechanism}/upload/")[0]
        self.assertIn("blob_upload", body)
        self.assertNotIn("blob_b64", body)
        self.assertGreater(len(self.put_parts()), 3, "the ciphertext should travel in parts")

        for reader in ("alice", "bob", "carol"):
            self.assertEqual(self.read("payroll.bin", reader), self.content, reader)
        self.assertIsNone(self.read("payroll.bin", "mallory"))

        # Nothing is left over: no session rows, no loose parts.
        self.assertEqual(BlobUpload.objects.count(), 0)
        self.assertEqual(self.stored(), self.objects_of())
        # A large blob stays in the parts it arrived in -- nothing is re-written.
        self.assertGreater(File.objects.get().blob_parts, 3)

    def test_naive(self):
        self.check_round_trip("naive")

    def test_tree(self):
        self.check_round_trip("tree")

    def test_pre(self):
        self.check_round_trip("pre")

    @needs_charm
    def test_abe(self):
        self.check_round_trip("abe")

    def test_a_small_file_still_travels_inline(self):
        self.upload("naive", "note.txt", "alice", ["bob"], b"short")
        body = self.posted("/api/naive/upload/")[0]
        self.assertIn("blob_b64", body)
        self.assertNotIn("blob_upload", body)
        self.assertEqual(self.put_parts(), [])
        self.assertEqual(File.objects.get().blob_parts, 0)      # one object
        self.assertEqual(self.read("note.txt", "bob"), b"short")

    def test_an_empty_file_round_trips(self):
        self.upload("naive", "empty.txt", "alice", ["bob"], b"")
        self.assertEqual(self.read("empty.txt", "bob"), b"")

    def test_a_file_can_be_uploaded_from_a_path_and_saved_to_a_path(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.bin"
            source.write_bytes(self.content)
            owner_client.upload("tree", "payroll.bin", "alice", source, ["bob"],
                                transport=self.transport)

            saved = Path(directory) / "saved.bin"
            written = recipient_client.download_to(
                "payroll.bin", "bob", saved, transport=self.transport)
            self.assertEqual(written, len(self.content))
            self.assertEqual(saved.read_bytes(), self.content)

            refused = Path(directory) / "refused.bin"
            self.assertIsNone(recipient_client.download_to(
                "payroll.bin", "mallory", refused, transport=self.transport))
            self.assertEqual(sorted(os.listdir(directory)), ["saved.bin", "source.bin"])

    def test_a_pre_file_can_be_saved_to_a_path(self):
        self.upload("pre", "payroll.bin", "alice", ["bob"], self.content)
        with tempfile.TemporaryDirectory() as directory:
            saved = Path(directory) / "saved.bin"
            pre_recipient_client.download_to("payroll.bin", "bob", saved, transport=self.transport)
            self.assertEqual(saved.read_bytes(), self.content)

    def test_the_file_endpoint_points_at_the_stream_instead_of_inlining(self):
        self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)
        response = self.api("bob").get("/api/naive/file/payroll.bin/")
        self.assertIsNone(response.data["blob_b64"])
        self.assertEqual(response.data["blob_size"], File.objects.get().blob_size)
        self.assertGreater(response.data["blob_size"], len(self.content))


# ===========================================================================
# The server still sees ciphertext only, and still runs no crypto
# ===========================================================================


class LargeFileConfidentialityTests(LargeFileTestCase):
    def test_no_plaintext_crosses_the_wire_or_reaches_storage(self):
        for mechanism in ("naive", "tree", "pre"):
            self.upload(mechanism, f"{mechanism}.bin", "alice", ["bob"], self.content)
            self.read(f"{mechanism}.bin", "bob")
        self.revoke("naive", "naive.bin", "bob")
        self.revoke("tree", "tree.bin", "bob")

        self.assertNotIn(MARKER.decode(), self.transport.sent_bodies_as_text())
        self.assertNotIn(MARKER.decode(), self.transport.received_bodies_as_text())
        for _, part in self.put_parts():
            self.assertNotIn(MARKER, part)
        root = Path(self.media_root)
        for name in self.stored():
            self.assertNotIn(MARKER, (root / name).read_bytes(), name)

    def test_the_parts_are_exactly_the_stored_ciphertext(self):
        self.upload("naive", "payroll.bin", "alice", [], self.content)
        sent = b"".join(part for _, part in self.put_parts())
        self.assertEqual(sent, self.blob("payroll.bin"))
        self.assertTrue(chunked_crypto.is_chunked(sent))
        file = File.objects.get()
        self.assertEqual(file.blob_size, len(sent))
        self.assertEqual(file.blob_sha256, hashlib.sha256(sent).hexdigest())

    def test_the_blob_endpoints_run_no_crypto_and_touch_no_key(self):
        data = os.urandom(150_000)
        alice = self.api("alice")
        self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)
        bob = self.api("bob")
        body = self.naive_body("staged.bin", "alice")

        with self.server_may_not_touch_keys_or_crypto():
            upload_id = alice.post("/api/blobs/", {}, format="json").data["upload_id"]
            for number, start in enumerate(range(0, len(data), 60_000)):
                part = data[start:start + 60_000]
                response = alice.put(f"/api/blobs/{upload_id}/parts/{number}/", data=part,
                                     content_type="application/octet-stream",
                                     HTTP_X_CONTENT_SHA256=hashlib.sha256(part).hexdigest())
                self.assertEqual(response.status_code, 200)
            response = alice.post(
                f"/api/blobs/{upload_id}/complete/",
                {"parts": 3, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
                format="json")
            self.assertEqual(response.status_code, 200)
            response = alice.post("/api/naive/upload/", dict(body, blob_upload=upload_id),
                                  format="json")
            self.assertEqual(response.status_code, 201, response.data)
            streamed = b"".join(bob.get("/api/blobs/file/payroll.bin/").streaming_content)

        self.assertEqual(streamed, self.blob("payroll.bin"))
        self.assertEqual(self.blob("staged.bin"), data)

    def test_the_server_code_imports_nothing_that_encrypts(self):
        self.assertServerCannotEncrypt()


# ===========================================================================
# Who may fetch the ciphertext
# ===========================================================================


class BlobDownloadAccessTests(LargeFileTestCase):
    def setUp(self):
        super().setUp()
        self.upload("naive", "naive.bin", "alice", ["bob"], self.content)
        self.upload("tree", "tree.bin", "alice", ["bob"], self.content)
        self.upload("pre", "pre.bin", "alice", ["bob"], self.content)

    def test_a_login_is_required(self):
        self.assertEqual(self.client.get("/api/blobs/file/naive.bin/").status_code, 401)

    def test_someone_the_file_was_never_shared_with_is_refused(self):
        for file_id in ("naive.bin", "tree.bin", "pre.bin"):
            response = self.api("mallory").get(f"/api/blobs/file/{file_id}/")
            self.assertEqual(response.status_code, 403, file_id)

    def test_readers_and_the_owner_get_the_ciphertext(self):
        for file_id in ("naive.bin", "tree.bin", "pre.bin"):
            for username in ("alice", "bob"):
                response = self.api(username).get(f"/api/blobs/file/{file_id}/")
                self.assertEqual(response.status_code, 200, (file_id, username))
                self.assertEqual(b"".join(response.streaming_content), self.blob(file_id))

    def test_an_unknown_file_is_not_found(self):
        self.assertEqual(self.api("alice").get("/api/blobs/file/nope.bin/").status_code, 404)

    def test_a_revoked_reader_can_no_longer_fetch_it(self):
        self.revoke("naive", "naive.bin", "bob")
        self.revoke("tree", "tree.bin", "bob")
        self.revoke("pre", "pre.bin", "bob")
        for file_id in ("naive.bin", "tree.bin", "pre.bin"):
            response = self.api("bob").get(f"/api/blobs/file/{file_id}/")
            self.assertEqual(response.status_code, 403, file_id)


# ===========================================================================
# Revocation of a large file
# ===========================================================================


class LargeFileRevocationTests(LargeFileTestCase):
    def check_re_encrypting_revocation(self, mechanism):
        self.upload(mechanism, "payroll.bin", "alice", ["bob", "carol"], self.content)
        old_objects = self.objects_of()
        old_blob = self.blob("payroll.bin")
        parts_before = len(self.put_parts())

        with self.captureOnCommitCallbacks(execute=True):
            response = self.revoke(mechanism, "payroll.bin", "bob")
        self.assertEqual(response.status_code, 200, response.data)

        # The commit named a session: the re-encrypted file travelled in parts.
        commit = self.posted(f"/api/{mechanism}/commit-revoke/")[0]
        if mechanism == "abe":          # one entry per re-encrypted file
            commit = commit["files"]["payroll.bin"]
        self.assertIn("blob_upload", commit)
        self.assertNotIn("blob_b64", commit)
        self.assertGreater(len(self.put_parts()), parts_before + 3)

        # New ciphertext, and the old one is GONE -- it is what bob's old key opens.
        self.assertFalse(set(self.objects_of()) & set(old_objects))
        self.assertNotEqual(self.blob("payroll.bin"), old_blob)
        self.assertEqual(self.stored(), self.objects_of())
        self.assertEqual(BlobUpload.objects.count(), 0)

        self.assertIsNone(self.read("payroll.bin", "bob"))
        for reader in ("alice", "carol"):
            self.assertEqual(self.read("payroll.bin", reader), self.content)
        return old_blob

    def test_naive(self):
        self.check_re_encrypting_revocation("naive")

    def test_tree(self):
        self.check_re_encrypting_revocation("tree")

    @needs_charm
    def test_abe(self):
        self.check_re_encrypting_revocation("abe")

    def test_pre_revocation_still_touches_no_ciphertext(self):
        self.upload("pre", "payroll.bin", "alice", ["bob", "carol"], self.content)
        before, parts_before = self.blob("payroll.bin"), len(self.put_parts())
        self.revoke("pre", "payroll.bin", "bob")
        self.assertEqual(self.blob("payroll.bin"), before)
        self.assertEqual(len(self.put_parts()), parts_before)
        self.assertIsNone(self.read("payroll.bin", "bob"))
        self.assertEqual(self.read("payroll.bin", "carol"), self.content)

    def test_a_revoked_reader_who_kept_the_old_dek_cannot_open_the_new_file(self):
        """bob saved the DEK while he had access; the new ciphertext ignores it."""
        self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)
        payload = self.api("bob").get("/api/naive/file/payroll.bin/").data
        kept_dek = client_keystore.load_user("bob").unwrap_key(
            base64.b64decode(payload["wrapped_key_b64"]))
        self.assertEqual(chunked_crypto.decrypt_bytes(self.blob("payroll.bin"), kept_dek),
                         self.content)

        self.revoke("naive", "payroll.bin", "bob")
        with self.assertRaises(chunked_crypto.ChunkedCryptoError):
            chunked_crypto.decrypt_bytes(self.blob("payroll.bin"), kept_dek)

    def test_committing_the_same_ciphertext_again_is_refused(self):
        self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)
        upload_id, _ = self.staged("alice", self.blob("payroll.bin"))
        wrapped = client_keystore.load_user("alice").wrap_key(generate_dek())
        response = self.api("alice").post("/api/naive/commit-revoke/", {
            "file_id": "payroll.bin", "revoked": "bob", "blob_upload": upload_id,
            "wrapped_keys": {"alice": _b64(wrapped)},
        }, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("unchanged", response.data["detail"])


# ===========================================================================
# Upload sessions
# ===========================================================================


class UploadSessionTests(LargeFileTestCase):
    def test_a_login_is_required(self):
        self.assertEqual(self.client.post("/api/blobs/", {}, format="json").status_code, 401)
        upload_id = self.session()
        response = self.client.put(f"/api/blobs/{upload_id}/parts/0/", data=b"x",
                                   content_type="application/octet-stream",
                                   HTTP_X_CONTENT_SHA256=hashlib.sha256(b"x").hexdigest())
        self.assertEqual(response.status_code, 401)

    def test_parts_must_arrive_in_order(self):
        upload_id = self.session()
        response = self.put("alice", upload_id, 1, b"second")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.data["next_part"], 0)

        self.assertEqual(self.put("alice", upload_id, 0, b"first").status_code, 200)
        response = self.put("alice", upload_id, 0, b"first again")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.data["next_part"], 1)

    def test_nobody_else_can_touch_a_session(self):
        upload_id, data = self.staged("alice")
        open_id = self.session("alice")
        self.assertEqual(self.put("mallory", open_id, 0, b"injected").status_code, 404)
        self.assertEqual(self.complete("mallory", open_id, b"x").status_code, 404)
        self.assertEqual(self.api("mallory").delete(f"/api/blobs/{open_id}/").status_code, 404)

        # ...nor make somebody else's finished upload the ciphertext of their file.
        response = self.api("mallory").post(
            "/api/naive/upload/", self.naive_body("stolen.bin", "mallory", blob_upload=upload_id),
            format="json")
        self.assertEqual(response.status_code, 400)
        self.assertFalse(File.objects.filter(file_id="stolen.bin").exists())
        self.assertEqual(BlobUpload.objects.count(), 2)

    def test_an_unfinished_session_cannot_become_a_file(self):
        upload_id = self.session()
        self.put("alice", upload_id, 0, b"only part of it")
        response = self.api("alice").post(
            "/api/naive/upload/", self.naive_body("half.bin", "alice", blob_upload=upload_id),
            format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("not been completed", response.data["detail"])

    def test_a_session_becomes_exactly_one_file(self):
        upload_id, data = self.staged()
        alice = self.api("alice")
        first = alice.post("/api/naive/upload/",
                           self.naive_body("one.bin", "alice", blob_upload=upload_id),
                           format="json")
        self.assertEqual(first.status_code, 201, first.data)
        second = alice.post("/api/naive/upload/",
                            self.naive_body("two.bin", "alice", blob_upload=upload_id),
                            format="json")
        self.assertEqual(second.status_code, 400)
        self.assertEqual(self.blob("one.bin"), data)

    def test_a_part_damaged_in_transit_is_refused_and_can_be_sent_again(self):
        upload_id = self.session()
        sent = b"what the client sent!"
        checksum = hashlib.sha256(sent).hexdigest()

        response = self.put("alice", upload_id, 0, b"what actually arrived", checksum)
        self.assertEqual(response.status_code, 422)
        self.assertIn("checksum", response.data["detail"])
        self.assertEqual(response.data["next_part"], 0)
        self.assertEqual(self.stored(), [], "a damaged part must not be kept")

        # The same part, intact this time, is accepted in its place.
        self.assertEqual(self.put("alice", upload_id, 0, sent, checksum).status_code, 200)
        self.assertEqual(self.complete("alice", upload_id, sent).status_code, 200)

    def test_a_part_without_a_checksum_is_refused(self):
        upload_id = self.session()
        response = self.api("alice").put(f"/api/blobs/{upload_id}/parts/0/", data=b"part",
                                         content_type="application/octet-stream")
        self.assertEqual(response.status_code, 400)
        self.assertIn("X-Content-SHA256", response.data["detail"])
        self.assertEqual(self.stored(), [])

    def test_a_missing_part_is_noticed_on_complete(self):
        """The client sent two parts; only one arrived."""
        upload_id = self.session()
        self.put("alice", upload_id, 0, b"12345")
        response = self.complete("alice", upload_id, b"1234567890", parts=2)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.data["next_part"], 1)

        # ...and the upload can carry on from there.
        self.assertEqual(self.put("alice", upload_id, 1, b"67890").status_code, 200)
        self.assertEqual(self.complete("alice", upload_id, b"1234567890", parts=2).status_code, 200)

    def test_completing_reads_nothing_back_from_storage(self):
        """Finishing an upload costs the same for 1 MiB or 100 GiB."""
        upload_id = self.session()
        data = os.urandom(120_000)
        self.put("alice", upload_id, 0, data[:60_000])
        self.put("alice", upload_id, 1, data[60_000:])
        with mock.patch.object(blobs, "open_stream", side_effect=AssertionError("read back")), \
                mock.patch.object(blobs.default_storage, "save",
                                  side_effect=AssertionError("re-written")):
            self.assertEqual(self.complete("alice", upload_id, data).status_code, 200)

    def test_completing_twice_is_harmless(self):
        upload_id, data = self.staged()
        self.assertEqual(self.complete("alice", upload_id, data).status_code, 200)
        self.assertEqual(self.put("alice", upload_id, 2, b"more").status_code, 409)
        self.assertEqual(self.complete("alice", upload_id, data + b"x").status_code, 409)

    def test_an_oversized_part_is_refused(self):
        upload_id = self.session()
        response = self.put("alice", upload_id, 0, b"x" * (64 * 1024 + 1))
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.stored(), [])
        self.assertEqual(self.put("alice", upload_id, 0, b"x" * (64 * 1024)).status_code, 200)

    def test_an_empty_part_is_refused(self):
        upload_id = self.session()
        self.assertEqual(self.put("alice", upload_id, 0, b"").status_code, 400)

    @override_settings(VAULT_MAX_BLOB_BYTES=100_000)
    def test_the_whole_file_has_a_size_limit(self):
        upload_id = self.session()
        self.assertEqual(self.put("alice", upload_id, 0, b"x" * 60_000).status_code, 200)
        self.assertEqual(self.put("alice", upload_id, 1, b"x" * 60_000).status_code, 413)

    @override_settings(VAULT_MAX_OPEN_UPLOADS=2)
    def test_a_user_may_hold_only_a_few_unfinished_uploads(self):
        self.session()
        self.session()
        response = self.api("alice").post("/api/blobs/", {}, format="json")
        self.assertEqual(response.status_code, 429)
        self.session("bob")     # somebody else is unaffected

    def test_abandoning_a_session_deletes_its_parts(self):
        upload_id = self.session()
        self.put("alice", upload_id, 0, b"part zero")
        self.assertEqual(len(self.stored()), 1)
        self.assertEqual(self.api("alice").delete(f"/api/blobs/{upload_id}/").status_code, 204)
        self.assertEqual(self.stored(), [])
        self.assertEqual(BlobUpload.objects.count(), 0)

    def test_a_large_ciphertext_cannot_be_sent_inline(self):
        response = self.api("alice").post(
            "/api/naive/upload/",
            self.naive_body("big.bin", "alice", blob_b64=_b64(os.urandom(9 * 1024))),
            format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("/api/blobs/", str(response.data["blob_b64"]))

    def test_a_request_must_deliver_the_ciphertext_exactly_one_way(self):
        upload_id, _ = self.staged()
        alice = self.api("alice")
        both = alice.post("/api/naive/upload/", self.naive_body(
            "both.bin", "alice", blob_upload=upload_id, blob_b64=_b64(b"ciphertext")),
            format="json")
        neither = alice.post("/api/naive/upload/", self.naive_body("neither.bin", "alice"),
                             format="json")
        self.assertEqual(both.status_code, 400)
        self.assertEqual(neither.status_code, 400)
        self.assertIn("blob_b64", neither.data)

    def test_abandoned_sessions_are_purged_and_fresh_ones_kept(self):
        stale = self.session()
        self.put("alice", stale, 0, b"never finished")
        finished_but_unused, _ = self.staged("bob")
        BlobUpload.objects.all().update(created_at=timezone.now() - timedelta(hours=30))
        fresh = self.session("carol")
        self.put("carol", fresh, 0, b"in progress")

        output = StringIO()
        call_command("purge_uploads", stdout=output)

        self.assertIn("removed 2", output.getvalue())
        self.assertEqual(list(BlobUpload.objects.values_list("upload_id", flat=True)), [fresh])
        self.assertEqual(len(self.stored()), 1)

    def test_a_refused_upload_does_not_leave_its_ciphertext_behind(self):
        """The client drops a session when the request that names it is refused."""
        self.upload("naive", "payroll.bin", "alice", [], self.content)
        response = self.upload("naive", "payroll.bin", "alice", [], self.content)
        self.assertEqual(response.status_code, 400)       # the file_id is taken
        self.assertEqual(BlobUpload.objects.count(), 0)
        self.assertEqual(self.stored(), self.objects_of())


# ===========================================================================
# A flaky network
# ===========================================================================


class FlakyNetworkTests(LargeFileTestCase):
    def test_a_part_whose_answer_was_lost_is_not_sent_twice(self):
        """The part arrived; only the server's "OK" went missing."""
        real_put, calls = self.transport.put_bytes, []

        def lose_one_answer(path, data, headers=None):
            status, body = real_put(path, data, headers)
            calls.append(path)
            if path.endswith("/parts/1/") and calls.count(path) == 1:
                return 502, {"detail": "bad gateway"}
            return status, body

        with mock.patch.object(self.transport, "put_bytes", lose_one_answer):
            response = self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(sum(path.endswith("/parts/1/") for path in calls), 2)
        self.assertEqual(self.read("payroll.bin", "bob"), self.content)

    def test_a_part_that_never_arrived_is_retried(self):
        real_put, calls = self.transport.put_bytes, []

        def drop_one_request(path, data, headers=None):
            calls.append(path)
            if path.endswith("/parts/2/") and calls.count(path) == 1:
                return 503, {"detail": "unavailable"}
            return real_put(path, data, headers)

        with mock.patch.object(self.transport, "put_bytes", drop_one_request):
            self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)
        self.assertEqual(self.read("payroll.bin", "bob"), self.content)

    def test_a_part_corrupted_on_the_way_is_sent_again(self):
        """One bit flips in transit; the server notices and the client re-sends."""
        real_put, calls = self.transport.put_bytes, []

        def corrupt_one_part(path, data, headers=None):
            calls.append(path)
            if path.endswith("/parts/1/") and calls.count(path) == 1:
                damaged = bytearray(data)
                damaged[100] ^= 1
                return real_put(path, bytes(damaged), headers)
            return real_put(path, data, headers)

        with mock.patch.object(self.transport, "put_bytes", corrupt_one_part):
            response = self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(sum(path.endswith("/parts/1/") for path in calls), 2)
        self.assertEqual(self.read("payroll.bin", "bob"), self.content)

    def test_an_upload_that_keeps_failing_is_given_up_and_cleaned_up(self):
        def always_down(path, data, headers=None):
            return 503, {"detail": "unavailable"}

        with mock.patch.object(self.transport, "put_bytes", always_down):
            response = self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)
        self.assertEqual(response.status_code, 503)
        self.assertFalse(File.objects.exists())
        self.assertEqual(BlobUpload.objects.count(), 0)
        self.assertEqual(self.stored(), [])


# ===========================================================================
# A server (or anyone with the bucket) that tampers with stored ciphertext
# ===========================================================================


class TamperedStorageTests(LargeFileTestCase):
    def setUp(self):
        super().setUp()
        self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)
        self.original = self.blob("payroll.bin")

    def save_as_bob(self, directory):
        return recipient_client.download_to(
            "payroll.bin", "bob", Path(directory) / "saved.bin", transport=self.transport)

    def store(self, ciphertext):
        """Replace the stored ciphertext, as someone with the bucket could."""
        file = File.objects.get()
        blobs.delete(file.storage_path, file.blob_parts)
        file.storage_path = blobs.write_bytes("tampered/blob.bin", ciphertext)
        file.blob_parts, file.blob_size = 0, len(ciphertext)
        file.save()

    def check_refused(self, tampered):
        self.store(tampered)
        self.assertIsNone(self.read("payroll.bin", "bob"))
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(self.save_as_bob(directory))
            self.assertEqual(os.listdir(directory), [], "no partial file may be left behind")

    def test_a_part_object_deleted_from_storage(self):
        """Whoever holds the bucket removes the last part; nothing else changes."""
        file = File.objects.get()
        last = blobs.file_objects(file)[-1]
        (Path(self.media_root) / last).unlink()
        file.blob_parts -= 1
        file.save()
        self.assertIsNone(self.read("payroll.bin", "bob"))

    def test_one_flipped_bit(self):
        damaged = bytearray(self.original)
        damaged[len(damaged) // 2] ^= 1
        self.check_refused(bytes(damaged))

    def test_cut_short_at_a_chunk_boundary(self):
        """Every remaining byte is authentic -- and the file is still refused."""
        sealed_chunk = 16 * 1024 + chunked_crypto.TAG_LENGTH
        self.check_refused(self.original[:chunked_crypto.HEADER_LENGTH + 3 * sealed_chunk])

    def test_two_chunks_swapped(self):
        sealed_chunk = 16 * 1024 + chunked_crypto.TAG_LENGTH
        head = chunked_crypto.HEADER_LENGTH
        first = self.original[head:head + sealed_chunk]
        second = self.original[head + sealed_chunk:head + 2 * sealed_chunk]
        self.check_refused(self.original[:head] + second + first
                           + self.original[head + 2 * sealed_chunk:])

    def test_the_untampered_file_is_fine(self):
        self.store(self.original)       # same bytes, stored the same way
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.save_as_bob(directory), len(self.content))


# ===========================================================================
# Files stored before chunking existed
# ===========================================================================


class OlderFormatTests(LargeFileTestCase):
    """A file encrypted with the single-shot file_crypto.encrypt_file()."""

    def setUp(self):
        super().setUp()
        dek = generate_dek()
        wrapped = {name: _b64(client_keystore.load_user(name).wrap_key(dek))
                   for name in ("alice", "bob")}
        response = self.api("alice").post("/api/naive/upload/", {
            "file_id": "old.txt", "blob_b64": _b64(encrypt_file(b"written last year", dek)),
            "wrapped_keys": wrapped}, format="json")
        self.assertEqual(response.status_code, 201, response.data)

    def test_it_still_opens(self):
        self.assertFalse(chunked_crypto.is_chunked(self.blob("old.txt")))
        self.assertEqual(self.read("old.txt", "bob"), b"written last year")

    def test_revoking_re_encrypts_it_in_the_new_format(self):
        self.revoke("naive", "old.txt", "bob")
        self.assertTrue(chunked_crypto.is_chunked(self.blob("old.txt")))
        self.assertEqual(self.read("old.txt", "alice"), b"written last year")
        self.assertIsNone(self.read("old.txt", "bob"))


# ===========================================================================
# The real limits, a real multi-megabyte file
# ===========================================================================


class RealSizeTests(VaultAPITestCase):
    def test_six_megabytes_with_the_default_limits(self):
        self.register("alice", "bob")
        block = os.urandom(64 * 1024)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "video.bin"
            with open(source, "wb") as handle:
                for _ in range(96):                 # 6 MiB
                    handle.write(block)
            expected = hashlib.sha256(source.read_bytes()).hexdigest()

            owner_client.upload("tree", "video.bin", "alice", source, ["bob"],
                                transport=self.transport)
            parts = [path for method, path, _ in self.transport.sent if method == "PUT"]
            self.assertEqual(len(parts), 2)         # 4 MiB + the rest

            saved = Path(directory) / "saved.bin"
            recipient_client.download_to("video.bin", "bob", saved, transport=self.transport)
            self.assertEqual(hashlib.sha256(saved.read_bytes()).hexdigest(), expected)

            self.revoke("tree", "video.bin", "bob")
            self.assertIsNone(recipient_client.download_to(
                "video.bin", "bob", Path(directory) / "again.bin", transport=self.transport))
            recipient_client.download_to("video.bin", "alice", saved, transport=self.transport)
            self.assertEqual(hashlib.sha256(saved.read_bytes()).hexdigest(), expected)
