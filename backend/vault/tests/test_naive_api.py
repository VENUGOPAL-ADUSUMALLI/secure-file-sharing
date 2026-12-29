"""
HTTP tests for the naive mechanism.

Mirrors the scenario in naive_revocation.py's __main__ block:
    upload "report.pdf" for Alice/Bob/Carol -> everyone reads it -> revoke Bob
    -> Alice and Carol still read it, Bob cannot.
Here every step is a real request against the DRF endpoints.

Everything goes through the client scripts: owner_client.py uploads, shares
and revokes (fetch -> local re-encrypt -> commit), recipient_client.py reads.
The server never receives plaintext and holds no private key; there is no
server-side way to decrypt a file, and no test that tries.
"""

import base64
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile

import client_keystore
from vault import services
from vault.models import File, WrappedKey

from .base import CONTENT, VaultAPITestCase


class NaiveUploadShareTests(VaultAPITestCase):

    def setUp(self):
        super().setUp()
        self.register("Alice", "Bob", "Carol")

    def test_upload_wraps_the_dek_once_per_recipient(self):
        response = self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data["mechanism"], File.NAIVE)
        self.assertEqual(response.data["recipients"], ["Alice", "Bob", "Carol"])
        # Naive means one wrapped key per person.
        self.assertEqual(WrappedKey.objects.count(), 3)

    def test_stored_blob_is_ciphertext_not_plaintext(self):
        """The server on disk must never hold anything readable."""
        response = self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

        blob = (Path(self.media_root) / response.data["storage_path"]).read_bytes()
        self.assertNotIn(b"confidential", blob)
        self.assertNotEqual(blob, CONTENT)

    def test_every_recipient_can_download(self):
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

        for username in ["Alice", "Bob", "Carol"]:
            self.assertCanRead("report.pdf", username)

    def test_non_recipient_is_denied(self):
        """Dave exists but was never shared with -> no wrapped key -> 403."""
        self.register("Dave")
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

        self.assertDenied("report.pdf", "Dave")

    def test_upload_rejects_unregistered_recipient(self):
        response = self.upload("naive", "report.pdf", "Alice", ["Alice", "Mallory"])

        self.assertEqual(response.status_code, 400)
        self.assertIn("Mallory", response.data["detail"])

    def test_duplicate_file_id_rejected(self):
        self.upload("naive", "report.pdf", "Alice", ["Alice"])
        response = self.upload("naive", "report.pdf", "Alice", ["Alice"])

        self.assertEqual(response.status_code, 400)


class NaiveRevocationTests(VaultAPITestCase):
    """The core scenario: upload -> share -> revoke -> re-check access."""

    def setUp(self):
        super().setUp()
        self.register("Alice", "Bob", "Carol")
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

    def test_full_revocation_flow(self):
        # Before: all three can read.
        for username in ["Alice", "Bob", "Carol"]:
            self.assertCanRead("report.pdf", username)

        response = self.revoke("naive", "report.pdf", "Bob")
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response.data["revoked"], "Bob")
        self.assertEqual(response.data["recipients"], ["Alice", "Carol"])

        # After: the survivors still read the SAME content...
        self.assertCanRead("report.pdf", "Alice")
        self.assertCanRead("report.pdf", "Carol")
        # ...and the revoked user is locked out.
        self.assertDenied("report.pdf", "Bob")

    def test_revocation_drops_bobs_wrapped_key_row(self):
        self.revoke("naive", "report.pdf", "Bob")

        self.assertEqual(WrappedKey.objects.count(), 2)
        self.assertFalse(WrappedKey.objects.filter(recipient_username="Bob").exists())

    def test_revocation_re_encrypts_the_blob_and_rewraps_survivors(self):
        """Naive revocation must change *everything*, not just delete a row."""
        file = File.objects.get(file_id="report.pdf")
        blob_before = (Path(self.media_root) / file.storage_path).read_bytes()
        alice_key_before = bytes(WrappedKey.objects.get(recipient_username="Alice").wrapped_key)

        self.revoke("naive", "report.pdf", "Bob")

        # A re-encrypted file is a NEW blob; the row now points at it.
        file.refresh_from_db()
        blob_after = (Path(self.media_root) / file.storage_path).read_bytes()
        alice_key_after = bytes(WrappedKey.objects.get(recipient_username="Alice").wrapped_key)

        self.assertNotEqual(blob_before, blob_after, "file should be re-encrypted under a new DEK")
        self.assertNotEqual(alice_key_before, alice_key_after, "survivor's key should be re-wrapped")

    def test_revoke_reports_elapsed_time_measured_on_the_client(self):
        self.revoke("naive", "report.pdf", "Bob")

        # naive_revoke() now runs inside owner_client.py, so the timing it
        # returns is measured on the owner's machine, not by the server.
        self.assertGreater(self.last_revoke_result["elapsed_ms"], 0)

    def test_revoking_someone_without_access_is_rejected(self):
        """Caught client-side, before anything is sent."""
        self.register("Dave")
        error = self.revoke_expecting_error("naive", "report.pdf", "Dave")

        self.assertIn("does not currently have access", str(error))

    def test_revoking_twice_is_rejected(self):
        self.assertEqual(self.revoke("naive", "report.pdf", "Bob").status_code, 200)
        error = self.revoke_expecting_error("naive", "report.pdf", "Bob")

        self.assertIn("does not currently have access", str(error))

    def test_wrong_mechanism_endpoint_is_rejected(self):
        error = self.revoke_expecting_error("tree", "report.pdf", "Bob")

        self.assertIn("/api/naive/", str(error))

    def test_only_the_owner_can_revoke(self):
        """Carol is a recipient, not the owner: the fetch withholds the
        recipient list, so she cannot compute a revocation."""
        error = self.revoke_expecting_error("naive", "report.pdf", "Bob", owner="Carol")

        self.assertIn("not the owner", str(error))


class NaiveEndToEndEncryptionTests(VaultAPITestCase):
    """Prove the primary revocation path never puts plaintext on the wire."""

    def setUp(self):
        super().setUp()
        self.register("Alice", "Bob", "Carol")
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

    def test_server_never_receives_plaintext(self):
        self.revoke("naive", "report.pdf", "Bob")

        # Everything owner_client.py sent, flattened to one string.
        wire = self.transport.sent_bodies_as_text()

        # Neither the raw plaintext nor its base64 encoding appears anywhere.
        self.assertNotIn(CONTENT.decode(), wire)
        self.assertNotIn("confidential", wire)
        self.assertNotIn(base64.b64encode(CONTENT).decode(), wire)

    def test_commit_body_carries_only_ciphertext_and_wrapped_keys(self):
        self.revoke("naive", "report.pdf", "Bob")

        commits = [body for method, path, body in self.transport.sent
                   if method == "POST" and "commit-revoke" in path]
        self.assertEqual(len(commits), 1)

        # An exact field whitelist: there is no channel for plaintext.
        self.assertEqual(
            set(commits[0]),
            {"file_id", "revoked", "blob_b64", "wrapped_keys"},
        )
        self.assertNotIn(CONTENT, base64.b64decode(commits[0]["blob_b64"]))

    def test_fetch_gives_the_owner_no_other_users_key_material(self):
        response = self.api("Alice").get("/api/naive/file/report.pdf/")

        self.assertEqual(response.status_code, 200)
        own = base64.b64decode(response.data["wrapped_key_b64"])
        # Exactly one wrapped key, and it is Alice's own.
        self.assertEqual(own, bytes(WrappedKey.objects.get(recipient_username="Alice").wrapped_key))
        self.assertNotIn("wrapped_keys", response.data)
        # Recipient usernames only -- no keys.
        self.assertEqual(response.data["recipients"], ["Alice", "Bob", "Carol"])

    def test_fetch_denies_a_non_recipient(self):
        self.register("Dave")
        response = self.api("Dave").get("/api/naive/file/report.pdf/")

        self.assertEqual(response.status_code, 403)

    def test_non_owner_recipient_gets_only_their_own_key(self):
        response = self.api("Carol").get("/api/naive/file/report.pdf/")

        self.assertEqual(response.status_code, 200)
        self.assertIn("wrapped_key_b64", response.data)
        # The recipient list is owner-only.
        self.assertNotIn("recipients", response.data)


class NaiveCommitValidationTests(VaultAPITestCase):
    """The commit endpoint stores what it is given -- but sanity-checks it."""

    def setUp(self):
        super().setUp()
        self.register("Alice", "Bob", "Carol", "Dave")
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

    def commit(self, as_user="Alice", **overrides):
        body = {
            "file_id": "report.pdf",
            "revoked": "Bob",
            "blob_b64": base64.b64encode(b"pretend new ciphertext").decode(),
            "wrapped_keys": {
                "Alice": base64.b64encode(b"x").decode(),
                "Carol": base64.b64encode(b"y").decode(),
            },
        }
        body.update(overrides)
        return self.api(as_user).post("/api/naive/commit-revoke/", body, format="json")

    def test_rejects_a_commit_that_smuggles_in_an_extra_recipient(self):
        response = self.commit(wrapped_keys={
            "Alice": base64.b64encode(b"x").decode(),
            "Carol": base64.b64encode(b"y").decode(),
            "Dave": base64.b64encode(b"z").decode(),
        })

        self.assertEqual(response.status_code, 400)
        self.assertIn("do not match the expected set", response.data["detail"])

    def test_rejects_a_commit_from_someone_who_is_not_the_owner(self):
        response = self.commit(as_user="Carol")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])

    def test_rejects_a_commit_whose_ciphertext_did_not_change(self):
        file = File.objects.get(file_id="report.pdf")
        unchanged = (Path(self.media_root) / file.storage_path).read_bytes()

        response = self.commit(blob_b64=base64.b64encode(unchanged).decode())

        self.assertEqual(response.status_code, 400)
        self.assertIn("unchanged", response.data["detail"])

    def test_rejects_revoking_someone_without_access(self):
        response = self.commit(revoked="Dave", wrapped_keys={
            "Alice": base64.b64encode(b"x").decode(),
            "Bob": base64.b64encode(b"y").decode(),
            "Carol": base64.b64encode(b"z").decode(),
        })

        self.assertEqual(response.status_code, 400)
        self.assertIn("does not currently have access", response.data["detail"])

    def test_there_is_no_plaintext_field_to_send(self):
        """The old content_b64 escape hatch is gone; extras are ignored."""
        response = self.commit(content_b64=base64.b64encode(CONTENT).decode())

        # Accepted, because DRF simply drops the unknown field -- the point is
        # that nothing in the service layer can ever read it.
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("content_b64", str(response.data))


class NaiveEdgeCaseTests(VaultAPITestCase):

    def test_download_unknown_file_is_rejected(self):
        import owner_client

        self.register("Alice")
        with self.assertRaises(owner_client.OwnerClientError) as caught:
            self.download("nope.pdf", "Alice")
        self.assertIn("no such file", str(caught.exception))

    def test_fetch_without_a_login_is_401(self):
        self.register("Alice")
        self.upload("naive", "report.pdf", "Alice", ["Alice"])

        response = self.client.get("/api/naive/file/report.pdf/")
        self.assertEqual(response.status_code, 401)

    def test_download_as_a_stranger_is_denied(self):
        """Mallory is not even registered: the fetch 403s before any key is
        loaded, so the client simply gets 'denied'."""
        self.register("Alice")
        self.upload("naive", "report.pdf", "Alice", ["Alice"])

        self.assertDenied("report.pdf", "Mallory")

    def test_duplicate_registration_is_rejected(self):
        self.register("Alice")
        response = self.client.post(
            "/api/users/",
            {"username": "Alice", **client_keystore.public_material("Alice")},
            format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("already registered", response.data["detail"])

    def test_files_listing_reports_current_recipients(self):
        self.register("Alice", "Bob")
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob"])
        self.revoke("naive", "report.pdf", "Bob")

        listing = self.api("Alice").get("/api/files/").data
        self.assertEqual(len(listing), 1)
        self.assertEqual(listing[0]["recipients"], ["Alice"])


class NaiveClientSideUploadTests(VaultAPITestCase):
    """Upload is encrypted by owner_client.py; the server only stores it."""

    def setUp(self):
        super().setUp()
        self.register("Alice", "Bob", "Carol")

    def test_upload_never_sends_plaintext(self):
        response = self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

        self.assertEqual(response.status_code, 201, response.data)
        self.assertNoPlaintextOnTheWire()

    def test_upload_body_carries_only_ciphertext_and_wrapped_keys(self):
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

        uploads = self.posted("/naive/upload/")
        self.assertEqual(len(uploads), 1)
        # An exact field whitelist: there is no channel for a plaintext file.
        self.assertEqual(set(uploads[0]), {"file_id", "blob_b64", "wrapped_keys"})
        self.assertEqual(sorted(uploads[0]["wrapped_keys"]), ["Alice", "Bob", "Carol"])
        self.assertNotIn(CONTENT, base64.b64decode(uploads[0]["blob_b64"]))

    def test_upload_never_sends_the_dek(self):
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])

        # Recover the real DEK out-of-band, then search the wire for it.
        own = WrappedKey.objects.get(recipient_username="Alice")
        dek = client_keystore.load_user("Alice").unwrap_key(bytes(own.wrapped_key))

        self.assertNotIn(base64.b64encode(dek).decode(), self.transport.sent_bodies_as_text())

    def test_the_upload_endpoint_loads_no_private_key_and_runs_no_crypto(self):
        """Replay a client-built body with every key loader and cipher disabled."""
        self.upload("naive", "a.pdf", "Alice", ["Alice", "Bob", "Carol"])
        body = dict(self.posted("/naive/upload/")[0], file_id="b.pdf")
        alice = self.api("Alice")

        with self.server_may_not_touch_keys_or_crypto():
            response = alice.post("/api/naive/upload/", body, format="json")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertServerCannotEncrypt()
        # What it stored is genuinely usable: Bob can read the replayed file.
        self.assertCanRead("b.pdf", "Bob")

    def test_a_plaintext_file_upload_is_rejected(self):
        """The old multipart upload -- "here is my file, encrypt it for me"."""
        response = self.api("Alice").post(
            "/api/naive/upload/",
            {"file": SimpleUploadedFile("report.pdf", CONTENT),
             "file_id": "report.pdf", "recipients": "Alice,Bob"},
            format="multipart",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("blob_b64", response.data)
        self.assertFalse(File.objects.exists())

    def test_the_owner_always_gets_a_key_even_if_not_listed(self):
        response = self.upload("naive", "report.pdf", "Alice", ["Bob"])

        self.assertEqual(response.data["recipients"], ["Alice", "Bob"])
        self.assertCanRead("report.pdf", "Alice")

    def test_an_upload_with_no_key_for_the_owner_is_rejected(self):
        self.upload("naive", "a.pdf", "Alice", ["Alice", "Bob"])
        body = dict(self.posted("/naive/upload/")[0], file_id="b.pdf")
        del body["wrapped_keys"]["Alice"]

        response = self.api("Alice").post("/api/naive/upload/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("owner", response.data["detail"])


class NaiveShareAfterUploadTests(VaultAPITestCase):
    """Adding a recipient later: one unwrap + one wrap, on the owner's machine."""

    def setUp(self):
        super().setUp()
        self.register("Alice", "Bob", "Carol", "Dave")
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob", "Carol"])
        self.file = File.objects.get(file_id="report.pdf")

    def blob(self):
        return (Path(self.media_root) / self.file.storage_path).read_bytes()

    def test_share_grants_access(self):
        self.assertDenied("report.pdf", "Dave")

        response = self.share("naive", "report.pdf", "Dave")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data["recipients"], ["Alice", "Bob", "Carol", "Dave"])
        self.assertCanRead("report.pdf", "Dave")

    def test_share_re_encrypts_nothing_and_leaves_other_keys_alone(self):
        blob_before = self.blob()
        keys_before = {r.recipient_username: bytes(r.wrapped_key)
                       for r in WrappedKey.objects.all()}

        self.share("naive", "report.pdf", "Dave")

        self.assertEqual(self.blob(), blob_before, "sharing must NOT re-encrypt the file")
        for name, wrapped in keys_before.items():
            self.assertEqual(
                bytes(WrappedKey.objects.get(recipient_username=name).wrapped_key),
                wrapped, f"{name}'s wrapped key must be untouched")
        self.assertEqual(WrappedKey.objects.count(), len(keys_before) + 1)

    def test_share_never_sends_plaintext_or_the_dek(self):
        own = WrappedKey.objects.get(recipient_username="Alice")
        dek = client_keystore.load_user("Alice").unwrap_key(bytes(own.wrapped_key))
        self.transport.sent.clear()

        self.share("naive", "report.pdf", "Dave")

        wire = self.assertNoPlaintextOnTheWire()
        self.assertNotIn(base64.b64encode(dek).decode(), wire)

    def test_share_body_is_one_wrapped_key(self):
        self.share("naive", "report.pdf", "Dave")

        shares = self.posted("/naive/share/")
        self.assertEqual(len(shares), 1)
        self.assertEqual(set(shares[0]), {"file_id", "recipient", "wrapped_key_b64"})

    def test_the_share_endpoint_loads_no_private_key_and_runs_no_crypto(self):
        """Do the owner's job by hand, then post it with the server locked down."""
        import owner_client

        own = WrappedKey.objects.get(recipient_username="Alice")
        dek = client_keystore.load_user("Alice").unwrap_key(bytes(own.wrapped_key))
        dave = owner_client.wrap_only_user("Dave", services.public_key_pem("Dave"))
        body = {
            "file_id": "report.pdf", "recipient": "Dave",
            "wrapped_key_b64": base64.b64encode(dave.wrap_key(dek)).decode(),
        }
        alice = self.api("Alice")

        with self.server_may_not_touch_keys_or_crypto():
            response = alice.post("/api/naive/share/", body, format="json")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertCanRead("report.pdf", "Dave")

    def test_only_the_owner_can_share(self):
        # The client refuses: Bob's fetch does not carry the owner-only fields.
        refused = self.share("naive", "report.pdf", "Dave", owner="Bob")
        self.assertEqual(refused.status_code, 400)
        self.assertIn("not the owner", refused.data["detail"])

        # And the server refuses on its own, whatever a client sends -- even
        # one that claims to be the owner in the request body.
        response = self.api("Bob").post("/api/naive/share/", {
            "file_id": "report.pdf", "owner": "Alice", "recipient": "Dave",
            "wrapped_key_b64": base64.b64encode(b"anything").decode(),
        }, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])
        self.assertDenied("report.pdf", "Dave")

    def test_cannot_share_twice_with_the_same_person(self):
        refused = self.share("naive", "report.pdf", "Bob")
        self.assertEqual(refused.status_code, 400)
        self.assertIn("already has access", refused.data["detail"])

        response = self.api("Alice").post("/api/naive/share/", {
            "file_id": "report.pdf", "recipient": "Bob",
            "wrapped_key_b64": base64.b64encode(b"anything").decode(),
        }, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("already has access", response.data["detail"])

    def test_sharing_with_an_unregistered_user_is_rejected(self):
        response = self.share("naive", "report.pdf", "Mallory")

        self.assertEqual(response.status_code, 400)
        self.assertIn("Mallory", response.data["detail"])

    def test_wrong_mechanism_endpoint_is_rejected(self):
        self.register("alice", "bob", "carol", "dave")
        self.upload("tree", "tree.pdf", "alice", ["alice", "bob", "carol", "dave"])

        response = self.api("alice").post("/api/naive/share/", {
            "file_id": "tree.pdf", "recipient": "Dave",
            "wrapped_key_b64": base64.b64encode(b"anything").decode(),
        }, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("tree", response.data["detail"])

    def test_someone_shared_with_later_can_still_be_revoked(self):
        self.share("naive", "report.pdf", "Dave")
        self.assertCanRead("report.pdf", "Dave")

        self.revoke("naive", "report.pdf", "Dave")

        self.assertDenied("report.pdf", "Dave")
        for name in ["Alice", "Bob", "Carol"]:
            self.assertCanRead("report.pdf", name)
