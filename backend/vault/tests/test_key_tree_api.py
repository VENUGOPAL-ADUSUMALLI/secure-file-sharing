"""
HTTP tests for the key-tree mechanism.

Mirrors the scenario in key_tree.py's __main__ block:
    upload for alice/bob/carol/dave -> everyone reads it -> revoke bob
    -> alice, carol and dave still read it, bob cannot.

Plus the cases that only matter once the code is a long-lived server: key_tree
holds its tree in module-level globals, so these tests also pin down that one
file's revocation cannot leak into another file's state.
"""

import base64
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile

from vault.models import File, TreeState, WrappedKey

from .base import CONTENT, VaultAPITestCase

TREE_MEMBERS = ["alice", "bob", "carol", "dave"]


class TreeUploadShareTests(VaultAPITestCase):

    def test_upload_wraps_the_dek_once_per_branch(self):
        response = self.upload("tree", "report.pdf", "alice", TREE_MEMBERS)

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data["mechanism"], File.TREE)
        # Two branches cover all four users -- that is the whole point.
        self.assertEqual(response.data["branches"], ["n1", "n2"])
        self.assertEqual(WrappedKey.objects.count(), 2)
        self.assertEqual(sorted(response.data["authorized"]), TREE_MEMBERS)

    def test_stored_blob_is_ciphertext_not_plaintext(self):
        response = self.upload("tree", "report.pdf", "alice", TREE_MEMBERS)

        blob = (Path(self.media_root) / response.data["storage_path"]).read_bytes()
        self.assertNotIn(b"confidential", blob)

    def test_every_tree_member_can_download(self):
        self.upload("tree", "report.pdf", "alice", TREE_MEMBERS)

        for person in TREE_MEMBERS:
            self.assertCanRead("report.pdf", person)

    def test_user_outside_the_tree_is_rejected_at_upload(self):
        response = self.upload("tree", "report.pdf", "alice", ["alice", "mallory"])

        self.assertEqual(response.status_code, 400)
        self.assertIn("mallory", response.data["detail"])

    def test_tree_member_not_shared_with_is_denied(self):
        """dave is in the tree but was not a recipient -> no path -> 403."""
        self.upload("tree", "report.pdf", "alice", ["alice", "bob", "carol"])

        self.assertCanRead("report.pdf", "alice")
        self.assertDenied("report.pdf", "dave")

    def test_each_file_gets_its_own_node_keys(self):
        """Otherwise rotating a branch for one file would break every file."""
        self.upload("tree", "a.pdf", "alice", TREE_MEMBERS)
        self.upload("tree", "b.pdf", "alice", TREE_MEMBERS)

        a, b = TreeState.objects.get(file__file_id="a.pdf"), TreeState.objects.get(file__file_id="b.pdf")
        self.assertNotEqual(a.node_keys["n1"], b.node_keys["n1"])
        self.assertNotEqual(a.node_keys["n2"], b.node_keys["n2"])

    def test_server_stores_branch_keys_only(self):
        """The owner's client generates the tree; leaf and root keys stay there.

        key_tree.py creates a key for every node but only ever uses the two
        branch keys, so those are all the client uploads.
        """
        self.upload("tree", "report.pdf", "alice", TREE_MEMBERS)

        state = TreeState.objects.get(file__file_id="report.pdf")
        self.assertEqual(set(state.node_keys), {"n1", "n2"})


class TreeRevocationTests(VaultAPITestCase):
    """The core scenario: upload -> share -> revoke bob -> re-check access."""

    def setUp(self):
        super().setUp()
        self.upload("tree", "report.pdf", "alice", TREE_MEMBERS)

    def test_full_revocation_flow(self):
        # Before: all four can read.
        for person in TREE_MEMBERS:
            self.assertCanRead("report.pdf", person)

        response = self.revoke("tree", "report.pdf", "bob")
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response.data["revoked"], "bob")
        self.assertEqual(sorted(response.data["authorized"]), ["alice", "carol", "dave"])

        # After: everyone else keeps access, bob does not.
        for person in ["alice", "carol", "dave"]:
            self.assertCanRead("report.pdf", person)
        self.assertDenied("report.pdf", "bob")

    def test_alice_keeps_access_even_though_her_branch_key_rotated(self):
        """alice shares branch n1 with bob, so her key material changes too."""
        before = TreeState.objects.get(file__file_id="report.pdf").node_keys

        self.revoke("tree", "report.pdf", "bob")

        after = TreeState.objects.get(file__file_id="report.pdf").node_keys
        self.assertNotEqual(before["n1"], after["n1"], "revoked branch must rotate")
        self.assertEqual(before["n2"], after["n2"], "untouched branch must not rotate")
        self.assertCanRead("report.pdf", "alice")

    def test_revocation_still_only_stores_two_branch_keys(self):
        """The cost signature of the tree: constant, regardless of user count."""
        self.revoke("tree", "report.pdf", "bob")

        self.assertEqual(WrappedKey.objects.filter(file__file_id="report.pdf").count(), 2)

    def test_revocation_re_encrypts_the_blob(self):
        file = File.objects.get(file_id="report.pdf")
        before = (Path(self.media_root) / file.storage_path).read_bytes()

        self.revoke("tree", "report.pdf", "bob")

        after = (Path(self.media_root) / file.storage_path).read_bytes()
        self.assertNotEqual(before, after)

    def test_revoke_reports_elapsed_time_measured_on_the_client(self):
        self.revoke("tree", "report.pdf", "bob")

        # revoke_bob() now runs inside owner_client.py on the owner's machine.
        self.assertGreater(self.last_revoke_result["elapsed_ms"], 0)

    def test_revoking_twice_is_rejected(self):
        self.assertEqual(self.revoke("tree", "report.pdf", "bob").status_code, 200)
        error = self.revoke_expecting_error("tree", "report.pdf", "bob")

        self.assertIn("does not currently have access", str(error))

    def test_revoking_a_user_other_than_bob_is_rejected(self):
        """key_tree.revoke_bob() hardcodes both the user and the branch."""
        error = self.revoke_expecting_error("tree", "report.pdf", "carol")

        self.assertIn("only supports revoking", str(error))
        # And carol must be untouched by the rejected call.
        self.assertCanRead("report.pdf", "carol")

    def test_wrong_mechanism_endpoint_is_rejected(self):
        error = self.revoke_expecting_error("naive", "report.pdf", "bob")

        self.assertIn("/api/tree/", str(error))

    def test_only_the_owner_can_revoke(self):
        """carol is a member, not the owner: she gets no branch keys back."""
        error = self.revoke_expecting_error("tree", "report.pdf", "bob", owner="carol")

        self.assertIn("not the owner", str(error))


class TreeEndToEndEncryptionTests(VaultAPITestCase):
    """Prove the primary tree revocation path never puts plaintext on the wire."""

    def setUp(self):
        super().setUp()
        self.upload("tree", "report.pdf", "alice", TREE_MEMBERS)

    def test_server_never_receives_plaintext(self):
        self.revoke("tree", "report.pdf", "bob")

        wire = self.transport.sent_bodies_as_text()
        self.assertNotIn(CONTENT.decode(), wire)
        self.assertNotIn("confidential", wire)
        self.assertNotIn(base64.b64encode(CONTENT).decode(), wire)

    def test_commit_body_carries_only_ciphertext_and_key_material(self):
        self.revoke("tree", "report.pdf", "bob")

        commits = [body for method, path, body in self.transport.sent
                   if method == "POST" and "commit-revoke" in path]
        self.assertEqual(len(commits), 1)
        self.assertEqual(
            set(commits[0]),
            {"file_id", "owner", "revoked", "blob_b64",
             "wrapped_for_branch", "branch_keys", "known_paths"},
        )
        self.assertNotIn(CONTENT, base64.b64decode(commits[0]["blob_b64"]))

    def test_owner_fetch_returns_branch_keys_but_never_leaf_keys(self):
        response = self.client.get("/api/tree/file/report.pdf/", {"as_user": "alice"})

        self.assertEqual(response.status_code, 200)
        # Group-manager material: the two branch keys and the topology.
        self.assertEqual(sorted(response.data["branch_keys"]), ["n1", "n2"])
        # Per-user leaf keys are never handed out.
        for member in TREE_MEMBERS:
            self.assertNotIn(member, response.data["branch_keys"])

    def test_member_fetch_returns_only_their_own_branch(self):
        response = self.client.get("/api/tree/file/report.pdf/", {"as_user": "carol"})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["branch"], "n2")
        self.assertIn("wrapped_key_b64", response.data)
        # Owner-only fields withheld.
        self.assertNotIn("branch_keys", response.data)
        self.assertNotIn("known_paths", response.data)

    def test_fetch_denies_someone_outside_the_tree(self):
        response = self.client.get("/api/tree/file/report.pdf/", {"as_user": "mallory"})

        self.assertEqual(response.status_code, 403)


class DownloadEndToEndEncryptionTests(VaultAPITestCase):
    """Prove the primary DOWNLOAD path decrypts locally, like the revoke path."""

    def setUp(self):
        super().setUp()
        self.register("Alice", "Bob", "Carol")
        self.upload("naive", "naive.pdf", "Alice", ["Alice", "Bob", "Carol"])
        self.upload("tree", "tree.pdf", "alice", TREE_MEMBERS)

    def test_server_never_receives_or_returns_plaintext_on_download(self):
        """Neither direction of the wire carries plaintext, for either mechanism."""
        for mechanism, file_id, reader in [("naive", "naive.pdf", "Carol"),
                                           ("tree", "tree.pdf", "carol")]:
            with self.subTest(mechanism=mechanism):
                self.transport.sent.clear()
                self.transport.received.clear()

                # recipient_client.py fetches ciphertext and decrypts in-process.
                plaintext = self.download(file_id, reader)
                self.assertEqual(plaintext, CONTENT, "the client should decrypt it")

                outbound = self.transport.sent_bodies_as_text()
                inbound = self.transport.received_bodies_as_text()

                for direction, wire in [("client -> server", outbound),
                                        ("server -> client", inbound)]:
                    self.assertNotIn(CONTENT.decode(), wire, direction)
                    self.assertNotIn("confidential", wire, direction)
                    self.assertNotIn(base64.b64encode(CONTENT).decode(), wire, direction)

                # The download path is read-only: nothing is ever sent back.
                self.assertEqual({method for method, _, _ in self.transport.sent}, {"GET"})

    def test_download_fetch_returns_only_the_readers_own_key_material(self):
        import recipient_client

        payload = recipient_client.fetch_own_access(
            "naive.pdf", "Carol", "naive", transport=self.transport)

        # One wrapped key, Carol's own. No bundle of everyone's keys.
        self.assertEqual(
            base64.b64decode(payload["wrapped_key_b64"]),
            bytes(WrappedKey.objects.get(file__file_id="naive.pdf",
                                         recipient_username="Carol").wrapped_key),
        )
        self.assertNotIn("wrapped_keys", payload)
        self.assertNotIn("recipients", payload)   # owner-only

    def test_tree_reader_gets_only_their_own_branch_key(self):
        import recipient_client

        payload = recipient_client.fetch_own_access(
            "tree.pdf", "carol", "tree", transport=self.transport)

        # carol is under n2, so that is the only branch key she receives.
        self.assertEqual(payload["branch"], "n2")
        self.assertIn("branch_key_b64", payload)
        state = TreeState.objects.get(file__file_id="tree.pdf")
        self.assertEqual(payload["branch_key_b64"], state.node_keys["n2"])
        # Never the whole tree, and never anyone's leaf key.
        self.assertNotIn("branch_keys", payload)
        self.assertNotIn("known_paths", payload)

    def test_revoked_user_cannot_decrypt_locally_either(self):
        """Revocation must hold against a client doing its own decryption."""
        self.revoke("naive", "naive.pdf", "Bob")
        self.revoke("tree", "tree.pdf", "bob")

        self.assertIsNone(self.download("naive.pdf", "Bob"))
        self.assertIsNone(self.download("tree.pdf", "bob"))


class DemoShortcutTests(VaultAPITestCase):

    def test_demo_shortcut_not_for_production(self):
        """The quarantined server-side revocation path.

        /api/<mechanism>/demo-revoke-shortcut/ makes the SERVER decrypt the
        file (using a private key it should never have held), run the original
        revoke function in its own memory, and re-encrypt.  Plaintext exists
        server-side for the duration of the call, so this endpoint is NOT part
        of the system's design -- it exists only so a revocation can be
        demonstrated with a single curl, without running owner_client.py.

        The same applies to /api/<mechanism>/demo-download-shortcut/, which
        decrypts server-side and returns the PLAINTEXT over the network.  The
        real read path is recipient_client.py, which decrypts locally.

        This is the one and only test that touches either shortcut, and it
        asserts they work AND that they advertise themselves as demos.  Every
        other test uses owner_client.py / recipient_client.py instead.
        """
        self.register("Alice", "Bob", "Carol")
        self.upload("naive", "naive.pdf", "Alice", ["Alice", "Bob", "Carol"])
        self.upload("tree", "tree.pdf", "alice", TREE_MEMBERS)

        for mechanism, file_id, revoked, survivor in [
            ("naive", "naive.pdf", "Bob", "Alice"),
            ("tree", "tree.pdf", "bob", "alice"),
        ]:
            with self.subTest(mechanism=mechanism):
                response = self.demo_shortcut_revoke(mechanism, file_id, revoked)

                self.assertEqual(response.status_code, 200, response.data)
                self.assertEqual(response.data["revoked"], revoked)
                # The response says out loud what it just did.
                self.assertIn("demo only", response.data["warning"])
                self.assertIn("plaintext in server memory", response.data["warning"])

                self.assertDenied(file_id, revoked)
                self.assertCanRead(file_id, survivor)

                # --- the download shortcut ---------------------------------
                allowed = self.demo_download_shortcut(mechanism, file_id, survivor)
                self.assertEqual(allowed.status_code, 200, allowed.data)
                # It hands back the plaintext -- which is exactly the problem.
                self.assertEqual(allowed.data["content_utf8"], CONTENT.decode())
                self.assertIn("demo only", allowed.data["warning"])
                self.assertIn("decrypted server-side", allowed.data["warning"])

                denied = self.demo_download_shortcut(mechanism, file_id, revoked)
                self.assertEqual(denied.status_code, 403)


class TreeStateIsolationTests(VaultAPITestCase):
    """key_tree.py keeps its tree in module globals; these tests prove the
    backend does not let one request's mutation leak into another's."""

    def test_revoking_bob_on_one_file_does_not_affect_another(self):
        self.upload("tree", "a.pdf", "alice", TREE_MEMBERS)
        self.upload("tree", "b.pdf", "alice", TREE_MEMBERS)

        self.revoke("tree", "a.pdf", "bob")

        self.assertDenied("a.pdf", "bob")
        self.assertCanRead("b.pdf", "bob")      # still fine
        self.assertCanRead("a.pdf", "alice")
        self.assertCanRead("b.pdf", "alice")

    def test_a_later_upload_still_includes_bob(self):
        """revoke_bob() deletes bob from known_paths -- that must not persist."""
        self.upload("tree", "a.pdf", "alice", TREE_MEMBERS)
        self.revoke("tree", "a.pdf", "bob")

        self.upload("tree", "c.pdf", "alice", TREE_MEMBERS)
        self.assertCanRead("c.pdf", "bob")

    def test_module_globals_are_restored_after_each_request(self):
        import key_tree

        keys_before = dict(key_tree.node_keys)
        paths_before = {k: list(v) for k, v in key_tree.known_paths.items()}

        self.upload("tree", "a.pdf", "alice", TREE_MEMBERS)
        self.revoke("tree", "a.pdf", "bob")
        self.download("a.pdf", "alice")

        self.assertEqual(key_tree.node_keys, keys_before)
        self.assertEqual(key_tree.known_paths, paths_before)


class MechanismComparisonTests(VaultAPITestCase):
    """Both mechanisms coexisting, driven through the same client scripts."""

    def test_naive_and_tree_files_live_side_by_side(self):
        import recipient_client

        self.register("Alice", "Bob")
        self.upload("naive", "naive.pdf", "Alice", ["Alice", "Bob"])
        self.upload("tree", "tree.pdf", "alice", TREE_MEMBERS)

        # recipient_client discovers each file's mechanism and decrypts locally.
        for file_id, reader, mechanism in [("naive.pdf", "Alice", "naive"),
                                           ("tree.pdf", "alice", "tree")]:
            payload = recipient_client.fetch_own_access(
                file_id, reader, transport=self.transport)
            self.assertEqual(payload["mechanism"], mechanism)
            self.assertCanRead(file_id, reader)

        self.revoke("naive", "naive.pdf", "Bob")
        self.revoke("tree", "tree.pdf", "bob")

        self.assertDenied("naive.pdf", "Bob")
        self.assertDenied("tree.pdf", "bob")
        self.assertCanRead("naive.pdf", "Alice")
        self.assertCanRead("tree.pdf", "alice")

    def test_naive_rewrites_a_row_per_user_while_tree_rewrites_two(self):
        """The measurable difference between the two mechanisms."""
        self.register("Alice", "Bob", "Carol")
        self.upload("naive", "naive.pdf", "Alice", ["Alice", "Bob", "Carol"])
        self.upload("tree", "tree.pdf", "alice", TREE_MEMBERS)

        self.revoke("naive", "naive.pdf", "Bob")
        self.revoke("tree", "tree.pdf", "bob")

        # naive: one wrapped key per surviving user (2).
        self.assertEqual(WrappedKey.objects.filter(file__file_id="naive.pdf").count(), 2)
        # tree: two branch keys, and it would still be two with 10,000 users.
        self.assertEqual(WrappedKey.objects.filter(file__file_id="tree.pdf").count(), 2)


class TreeClientSideUploadTests(VaultAPITestCase):
    """Upload is encrypted by owner_client.py; the server only stores it."""

    def test_upload_never_sends_plaintext(self):
        response = self.upload("tree", "report.pdf", "alice", TREE_MEMBERS)

        self.assertEqual(response.status_code, 201, response.data)
        self.assertNoPlaintextOnTheWire()

    def test_upload_body_carries_only_ciphertext_and_key_material(self):
        self.upload("tree", "report.pdf", "alice", TREE_MEMBERS)

        uploads = self.posted("/tree/upload/")
        self.assertEqual(len(uploads), 1)
        self.assertEqual(
            set(uploads[0]),
            {"file_id", "owner", "blob_b64", "wrapped_for_branch", "branch_keys", "known_paths"},
        )
        # Branch keys only -- the leaf and root keys never leave the owner.
        self.assertEqual(sorted(uploads[0]["branch_keys"]), ["n1", "n2"])
        self.assertNotIn(CONTENT, base64.b64decode(uploads[0]["blob_b64"]))

    def test_the_upload_endpoint_runs_no_crypto(self):
        self.upload("tree", "a.pdf", "alice", TREE_MEMBERS)
        body = dict(self.posted("/tree/upload/")[0], file_id="b.pdf")

        with self.server_may_not_touch_keys_or_crypto():
            response = self.client.post("/api/tree/upload/", body, format="json")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertServerCannotEncrypt()
        self.assertCanRead("b.pdf", "carol")

    def test_a_plaintext_file_upload_is_rejected(self):
        response = self.client.post(
            "/api/tree/upload/",
            {"file": SimpleUploadedFile("report.pdf", CONTENT),
             "file_id": "report.pdf", "owner": "alice", "recipients": "alice,bob"},
            format="multipart",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("blob_b64", response.data)
        self.assertFalse(File.objects.exists())

    def test_a_member_on_the_wrong_branch_is_rejected(self):
        """A client cannot move someone to a branch they do not belong to."""
        self.upload("tree", "a.pdf", "alice", TREE_MEMBERS)
        body = dict(self.posted("/tree/upload/")[0], file_id="b.pdf")
        body["known_paths"] = dict(body["known_paths"], alice=["alice", "n2", "root"])

        response = self.client.post("/api/tree/upload/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("alice", response.data["detail"])

    def test_a_tree_file_cannot_be_shared_after_upload(self):
        """key_tree.py has no join operation; the client says so plainly."""
        self.upload("tree", "report.pdf", "alice", ["alice", "bob", "carol"])

        response = self.share("tree", "report.pdf", "dave")

        self.assertEqual(response.status_code, 400)
        self.assertIn("fixes its members at upload time", response.data["detail"])
        self.assertDenied("report.pdf", "dave")
