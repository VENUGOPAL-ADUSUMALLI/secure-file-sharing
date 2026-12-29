"""
HTTP tests for the key-tree mechanism (lkh_tree.py).

The scenario is the same as for the other mechanisms -- upload, everyone reads,
revoke someone, they are locked out and nobody else is -- but this file is
mostly about the four things the old four-user prototype could not do:

  * ANY member can be revoked                         TreeRevocationTests
  * the group can be any size and can grow            TreeJoinTests, LargerGroupTests
  * revocation costs O(log n) key encryptions, and
    only a patch of that size travels to the server   TreeRevocationCostTests
  * the server stores NO usable tree key              ServerHoldsNoTreeKeyTests

As everywhere else, uploads, shares and revocations run through owner_client.py
and reads through recipient_client.py, so the shipped client code is what is
under test.  The tree's own logic is covered without HTTP in test_lkh_tree.py.
"""

import base64
from pathlib import Path

from django.core import serializers
from django.core.files.uploadedfile import SimpleUploadedFile

import client_keystore
import lkh_topology as shape
import lkh_tree
import owner_client
import recipient_client
import chunked_crypto
from file_crypto import decrypt_file, encrypt_file, generate_dek
from vault import services
from vault.models import File, TreeState, WrappedKey

from .base import CONTENT, VaultAPITestCase

# Five members: a tree of height 3 with three leaves spare.
MEMBERS = ["alice", "bob", "carol", "dave", "erin"]
OUTSIDER = "frank"


def _b64(raw):
    return base64.b64encode(bytes(raw)).decode()


class TreeAPITestCase(VaultAPITestCase):
    """Shared setup and the out-of-band helpers the security tests need."""

    def setUp(self):
        super().setUp()
        self.register(*MEMBERS, OUTSIDER)

    def state(self, file_id="report.pdf"):
        return TreeState.objects.get(file__file_id=file_id)

    def blob(self, file_id="report.pdf"):
        file = File.objects.get(file_id=file_id)
        return (Path(self.media_root) / file.storage_path).read_bytes()

    def manager(self, file_id="report.pdf", owner="alice"):
        """(tree secret, topology), recovered the way only the owner can."""
        state = self.state(file_id)
        secret = client_keystore.load_user(owner).unwrap_key(bytes(state.manager_secret))
        return secret, {"height": state.height, "members": dict(state.members),
                        "versions": dict(state.versions)}

    def every_key(self, file_id="report.pdf"):
        """Every key currently protecting the file: all node keys and the DEK."""
        secret, topology = self.manager(file_id)
        live = shape.occupied(topology["members"], topology["height"])
        keys = [lkh_tree.node_key(secret, node, topology["versions"][node]) for node in live]
        dek = decrypt_file(bytes(self.state(file_id).wrapped_dek),
                           lkh_tree.root_key(secret, topology))
        return keys + [dek, secret]

    def honest_revoke_body(self, victim, file_id="report.pdf"):
        """What owner_client.revoke_tree() would send, built by hand."""
        secret, topology = self.manager(file_id)
        dek = decrypt_file(bytes(self.state(file_id).wrapped_dek),
                           lkh_tree.root_key(secret, topology))
        plaintext = chunked_crypto.decrypt_bytes(self.blob(file_id), dek)
        new_topology, patch, _ = lkh_tree.revoke(secret, topology, victim)
        new_dek = generate_dek()
        return {
            "file_id": file_id,
            "revoked": victim,
            "blob_b64": _b64(chunked_crypto.encrypt_bytes(plaintext, new_dek)),
            "versions": patch["versions"],
            "links": {n: {c: _b64(ct) for c, ct in by.items()} for n, by in patch["links"].items()},
            "drop": patch["drop"],
            "wrapped_dek_b64": _b64(encrypt_file(new_dek, lkh_tree.root_key(secret, new_topology))),
        }

    def honest_share_body(self, newcomer, file_id="report.pdf"):
        secret, topology = self.manager(file_id)
        new_topology, patch, _, grew = lkh_tree.join(secret, topology, newcomer)
        wrapper = owner_client.wrap_only_user(newcomer, services.public_key_pem(newcomer))
        body = {
            "file_id": file_id, "recipient": newcomer,
            "height": new_topology["height"], "leaf": new_topology["members"][newcomer],
            "versions": patch["versions"],
            "links": {n: {c: _b64(ct) for c, ct in by.items()} for n, by in patch["links"].items()},
            "leaf_wrap_b64": _b64(wrapper.wrap_key(lkh_tree.leaf_key(secret, new_topology, newcomer))),
        }
        return body, grew


class TreeUploadTests(TreeAPITestCase):

    def test_upload_builds_a_tree_that_fits_the_group(self):
        response = self.upload("tree", "report.pdf", "alice", MEMBERS)

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data["mechanism"], File.TREE)
        self.assertEqual(response.data["authorized"], sorted(MEMBERS))
        self.assertEqual(response.data["tree_height"], 3)      # 5 members -> 8 leaves
        # The tree keeps its keys in TreeState; no per-user DEK copies exist.
        self.assertEqual(WrappedKey.objects.count(), 0)

    def test_stored_blob_is_ciphertext_not_plaintext(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)

        self.assertNotIn(b"confidential", self.blob())

    def test_every_member_can_read(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)

        for person in MEMBERS:
            self.assertCanRead("report.pdf", person)

    def test_a_registered_user_outside_the_tree_is_denied(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)

        self.assertDenied("report.pdf", OUTSIDER)

    def test_the_owner_is_always_a_member(self):
        response = self.upload("tree", "report.pdf", "alice", ["bob", "carol"])

        self.assertEqual(response.data["authorized"], ["alice", "bob", "carol"])
        self.assertCanRead("report.pdf", "alice")

    def test_an_owner_alone_is_a_valid_tree(self):
        response = self.upload("tree", "report.pdf", "alice", [])

        self.assertEqual(response.data["tree_height"], 0)
        self.assertCanRead("report.pdf", "alice")

    def test_upload_rejects_an_unregistered_member(self):
        response = self.upload("tree", "report.pdf", "alice", ["alice", "mallory"])

        self.assertEqual(response.status_code, 400)
        self.assertIn("mallory", response.data["detail"])

    def test_each_file_gets_its_own_tree_secret(self):
        """Otherwise revoking someone from one file would re-key every file."""
        self.upload("tree", "a.pdf", "alice", MEMBERS)
        self.upload("tree", "b.pdf", "alice", MEMBERS)

        self.assertNotEqual(self.manager("a.pdf")[0], self.manager("b.pdf")[0])
        self.assertFalse(set(self.every_key("a.pdf")) & set(self.every_key("b.pdf")))

    def test_upload_never_sends_plaintext(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)

        self.assertNoPlaintextOnTheWire()

    def test_upload_body_carries_only_ciphertext_and_tree_shape(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)

        uploads = self.posted("/tree/upload/")
        self.assertEqual(len(uploads), 1)
        self.assertEqual(
            set(uploads[0]),
            {"file_id", "blob_b64", "height", "members", "versions", "links",
             "leaf_wraps", "wrapped_dek_b64", "manager_secret_b64"},
        )
        self.assertNotIn(CONTENT, base64.b64decode(uploads[0]["blob_b64"]))

    def test_the_upload_endpoint_runs_no_crypto(self):
        self.upload("tree", "a.pdf", "alice", MEMBERS)
        body = dict(self.posted("/tree/upload/")[0], file_id="b.pdf")
        alice = self.api("alice")

        with self.server_may_not_touch_keys_or_crypto():
            response = alice.post("/api/tree/upload/", body, format="json")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertServerCannotEncrypt()
        self.assertCanRead("b.pdf", "carol")

    def test_a_plaintext_file_upload_is_rejected(self):
        response = self.api("alice").post(
            "/api/tree/upload/",
            {"file": SimpleUploadedFile("report.pdf", CONTENT),
             "file_id": "report.pdf", "recipients": "alice,bob"},
            format="multipart",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("blob_b64", response.data)
        self.assertFalse(File.objects.exists())

    def test_a_tree_with_a_missing_link_is_rejected(self):
        """The server cannot read the keys, but it can see that one is absent."""
        self.upload("tree", "a.pdf", "alice", MEMBERS)
        body = dict(self.posted("/tree/upload/")[0], file_id="b.pdf")
        body["links"] = {node: dict(by) for node, by in body["links"].items()}
        del body["links"]["1:0"]["0:1"]            # bob's first step up

        response = self.api("alice").post("/api/tree/upload/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("not complete", response.data["detail"])
        self.assertIn("bob", response.data["detail"])

    def test_a_tree_without_its_owner_is_rejected(self):
        self.upload("tree", "a.pdf", "alice", MEMBERS)
        body = dict(self.posted("/tree/upload/")[0], file_id="b.pdf")

        response = self.api("bob").post("/api/tree/upload/", dict(body), format="json")

        self.assertEqual(response.status_code, 201)     # bob is in the tree: fine
        body["file_id"] = "c.pdf"
        response = self.api(OUTSIDER).post("/api/tree/upload/", body, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("must be a member", response.data["detail"])


class ServerHoldsNoTreeKeyTests(TreeAPITestCase):
    """The old tree kept its branch keys in the database, in the clear."""

    def setUp(self):
        super().setUp()
        self.upload("tree", "report.pdf", "alice", MEMBERS)

    def stored(self):
        """Everything the server holds for this file: its rows and its blob."""
        rows = serializers.serialize("json", TreeState.objects.all())
        return rows + _b64(self.blob())

    def test_no_key_protecting_the_file_is_stored(self):
        stored = self.stored()

        for key in self.every_key():
            self.assertNotIn(_b64(key), stored)

    def test_no_key_is_stored_after_a_revocation_or_a_join_either(self):
        self.revoke("tree", "report.pdf", "bob")
        self.share("tree", "report.pdf", OUTSIDER)

        stored = self.stored()
        for key in self.every_key():
            self.assertNotIn(_b64(key), stored)

    def test_no_tree_key_ever_crosses_the_wire(self):
        keys = self.every_key()
        self.revoke("tree", "report.pdf", "bob")
        self.share("tree", "report.pdf", OUTSIDER)
        self.download("report.pdf", "carol")
        keys += self.every_key()

        sent = self.transport.sent_bodies_as_text()
        received = self.transport.received_bodies_as_text()
        for key in keys:
            self.assertNotIn(_b64(key), sent)
            self.assertNotIn(_b64(key), received)

    def test_without_a_private_key_the_stored_tree_opens_nowhere(self):
        """Every chain starts at an RSA-wrapped leaf key or the RSA-wrapped secret."""
        state = self.state()
        for name in MEMBERS:
            client_keystore.delete(name)

        self.assertTrue(all(len(base64.b64decode(w)) == 256 for w in state.leaf_wraps.values()))
        self.assertEqual(len(bytes(state.manager_secret)), 256)
        for name in MEMBERS:
            self.assertDenied("report.pdf", name)

    def test_a_member_is_sent_only_their_own_path(self):
        response = self.api("carol").get("/api/tree/file/report.pdf/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            set(response.data),
            {"file_id", "mechanism", "owner", "blob_b64", "blob_size", "height", "leaf",
             "leaf_wrap_b64", "path_links", "wrapped_dek_b64"},
        )
        state = self.state()
        self.assertEqual(response.data["leaf_wrap_b64"], state.leaf_wraps["carol"])
        self.assertEqual(len(response.data["path_links"]), state.height)   # log2(n), not n
        for other in ["alice", "bob", "dave", "erin"]:
            self.assertNotIn(state.leaf_wraps[other], str(response.data))

    def test_only_the_owner_is_sent_the_wrapped_tree_secret(self):
        owner = self.api("alice").get("/api/tree/file/report.pdf/").data
        member = self.api("bob").get("/api/tree/file/report.pdf/").data

        self.assertIn("manager_secret_b64", owner)
        self.assertNotIn("manager_secret_b64", member)
        self.assertNotIn("members", member)

    def test_the_wrapped_tree_secret_is_useless_to_anyone_but_the_owner(self):
        wrapped = bytes(self.state().manager_secret)

        with self.assertRaises(Exception):
            client_keystore.load_user("bob").unwrap_key(wrapped)

    def test_fetch_denies_someone_outside_the_tree(self):
        response = self.api(OUTSIDER).get("/api/tree/file/report.pdf/")

        self.assertEqual(response.status_code, 403)

    def test_download_never_sends_or_receives_plaintext(self):
        self.transport.sent.clear()
        self.transport.received.clear()

        self.assertEqual(self.download("report.pdf", "dave"), CONTENT)

        for wire in [self.transport.sent_bodies_as_text(),
                     self.transport.received_bodies_as_text()]:
            self.assertNotIn(CONTENT.decode(), wire)
            self.assertNotIn(_b64(CONTENT), wire)
        self.assertEqual({method for method, _, _ in self.transport.sent}, {"GET"})


class TreeRevocationTests(TreeAPITestCase):
    """The core scenario -- for ANY member, not one hardcoded name."""

    def test_any_member_can_be_revoked(self):
        for victim in ["bob", "carol", "dave", "erin"]:
            with self.subTest(victim=victim):
                file_id = f"{victim}.pdf"
                self.upload("tree", file_id, "alice", MEMBERS)

                response = self.revoke("tree", file_id, victim)

                self.assertEqual(response.status_code, 200, response.data)
                self.assertEqual(response.data["revoked"], victim)
                self.assertDenied(file_id, victim)
                for person in MEMBERS:
                    if person != victim:
                        self.assertCanRead(file_id, person)

    def test_a_revoked_member_with_everything_they_ever_had_cannot_read_the_new_file(self):
        """bob keeps his private key AND a copy of every ciphertext he was sent."""
        self.upload("tree", "report.pdf", "alice", MEMBERS)
        kept = self.api("bob").get("/api/tree/file/report.pdf/").data
        self.assertEqual(recipient_client._decrypt_tree(dict(kept), "bob"), CONTENT)

        self.revoke("tree", "report.pdf", "bob")

        state = self.state()
        # His old leaf key against the tree as it is NOW, using the new file.
        stolen = dict(kept, blob_b64=_b64(self.blob()),
                      wrapped_dek_b64=_b64(state.wrapped_dek),
                      path_links=[state.links.get(upper, {}).get(lower, kept["path_links"][i])
                                  for i, (upper, lower) in enumerate(shape.path_steps(kept["leaf"], kept["height"]))])
        self.assertIsNone(recipient_client._decrypt_tree(stolen, "bob"))
        # And his old root key against the new wrapped DEK.
        self.assertIsNone(recipient_client._decrypt_tree(
            dict(kept, blob_b64=_b64(self.blob()), wrapped_dek_b64=_b64(state.wrapped_dek)), "bob"))

    def test_revocation_re_encrypts_the_file_under_a_new_dek(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)
        blob_before, dek_before = self.blob(), bytes(self.state().wrapped_dek)

        self.revoke("tree", "report.pdf", "bob")

        self.assertNotEqual(self.blob(), blob_before)
        self.assertNotEqual(bytes(self.state().wrapped_dek), dek_before)

    def test_only_the_keys_on_the_revoked_members_path_are_replaced(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)
        before = self.state()
        path = set(shape.path(before.members["bob"], before.height))

        self.revoke("tree", "report.pdf", "bob")

        after = self.state()
        changed = {node for node in after.versions
                   if after.versions[node] != before.versions.get(node)}
        self.assertTrue(changed)
        self.assertTrue(changed <= path, f"keys off bob's path changed: {changed - path}")
        self.assertIn(shape.root(after.height), changed, "the root key must be replaced")

    def test_nobody_elses_wrapped_leaf_key_changes(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)
        before = dict(self.state().leaf_wraps)

        self.revoke("tree", "report.pdf", "bob")

        after = self.state().leaf_wraps
        self.assertNotIn("bob", after)
        for name in ["alice", "carol", "dave", "erin"]:
            self.assertEqual(after[name], before[name])

    def test_several_revocations_in_a_row(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)

        for victim in ["bob", "erin", "carol"]:
            self.revoke("tree", "report.pdf", victim)

        for name in ["bob", "erin", "carol"]:
            self.assertDenied("report.pdf", name)
        self.assertCanRead("report.pdf", "alice")
        self.assertCanRead("report.pdf", "dave")

    def test_revoking_twice_is_rejected(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)
        self.revoke("tree", "report.pdf", "bob")

        error = self.revoke_expecting_error("tree", "report.pdf", "bob")
        self.assertIn("does not currently have access", str(error))

    def test_the_owner_cannot_be_revoked(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)

        error = self.revoke_expecting_error("tree", "report.pdf", "alice")
        self.assertIn("cannot be revoked", str(error))

        body = self.honest_revoke_body("bob")
        body["revoked"] = "alice"
        response = self.api("alice").post("/api/tree/commit-revoke/", body, format="json")
        self.assertEqual(response.status_code, 400)

    def test_only_the_owner_can_revoke(self):
        self.upload("tree", "report.pdf", "alice", MEMBERS)

        error = self.revoke_expecting_error("tree", "report.pdf", "bob", owner="carol")
        self.assertIn("not the owner", str(error))

        # Even a perfectly formed commit is refused from anyone but the owner.
        response = self.api("carol").post(
            "/api/tree/commit-revoke/", self.honest_revoke_body("bob"), format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])
        self.assertCanRead("report.pdf", "bob")

    def test_wrong_mechanism_endpoint_is_rejected(self):
        self.register("Alice", "Bob")
        self.upload("naive", "naive.pdf", "Alice", ["Alice", "Bob"])

        error = self.revoke_expecting_error("tree", "naive.pdf", "Bob", owner="Alice")
        self.assertIn("naive", str(error))

    def test_revoking_on_one_file_does_not_affect_another(self):
        self.upload("tree", "a.pdf", "alice", MEMBERS)
        self.upload("tree", "b.pdf", "alice", MEMBERS)

        self.revoke("tree", "a.pdf", "bob")

        self.assertDenied("a.pdf", "bob")
        self.assertCanRead("b.pdf", "bob")


class TreeRevocationCostTests(TreeAPITestCase):
    """O(log n) key encryptions, and an O(log n) patch on the wire."""

    def setUp(self):
        super().setUp()
        self.upload("tree", "report.pdf", "alice", MEMBERS)
        self.height = self.state().height

    def test_revocation_never_sends_plaintext(self):
        self.revoke("tree", "report.pdf", "bob")

        self.assertNoPlaintextOnTheWire()

    def test_the_commit_is_a_patch_not_the_whole_tree(self):
        self.revoke("tree", "report.pdf", "bob")

        commits = self.posted("commit-revoke")
        self.assertEqual(len(commits), 1)
        self.assertEqual(
            set(commits[0]),
            {"file_id", "revoked", "blob_b64", "versions", "links", "drop", "wrapped_dek_b64"},
        )
        sent_links = sum(len(by_child) for by_child in commits[0]["links"].values())
        self.assertLessEqual(sent_links, 2 * self.height)
        self.assertLessEqual(len(commits[0]["versions"]), self.height)

    def test_the_client_reports_at_most_two_encryptions_per_level(self):
        self.revoke("tree", "report.pdf", "bob")

        # ... plus one to wrap the new DEK under the new root key.
        self.assertLessEqual(self.last_revoke_result["key_encryptions"], 2 * self.height + 1)
        self.assertGreaterEqual(self.last_revoke_result["elapsed_ms"], 0)

    def test_the_commit_endpoint_runs_no_crypto(self):
        body = self.honest_revoke_body("bob")
        alice = self.api("alice")

        with self.server_may_not_touch_keys_or_crypto():
            response = alice.post("/api/tree/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 200, response.data)
        self.assertDenied("report.pdf", "bob")
        self.assertCanRead("report.pdf", "carol")

    def test_a_commit_that_leaves_a_known_key_in_place_is_rejected(self):
        """The server cannot read keys, but it knows which ones bob knew."""
        body = self.honest_revoke_body("bob")
        root = shape.root(self.height)
        del body["versions"][root]
        body["links"].pop(root, None)

        response = self.api("alice").post("/api/tree/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("was not given a new key", response.data["detail"])
        self.assertCanRead("report.pdf", "bob")

    def test_a_commit_that_reuses_an_old_link_is_rejected(self):
        body = self.honest_revoke_body("bob")
        root = shape.root(self.height)
        child = next(iter(body["links"][root]))
        body["links"][root][child] = self.state().links[root][child]

        response = self.api("alice").post("/api/tree/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("old link", response.data["detail"])

    def test_a_commit_that_strands_a_remaining_member_is_rejected(self):
        body = self.honest_revoke_body("bob")
        body["drop"] = body["drop"] + ["1:1"]      # carol and dave's parent

        response = self.api("alice").post("/api/tree/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("not complete", response.data["detail"])

    def test_a_commit_whose_ciphertext_did_not_change_is_rejected(self):
        body = self.honest_revoke_body("bob")
        body["blob_b64"] = _b64(self.blob())

        response = self.api("alice").post("/api/tree/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("unchanged", response.data["detail"])

    def test_a_commit_that_keeps_the_old_dek_is_rejected(self):
        body = self.honest_revoke_body("bob")
        body["wrapped_dek_b64"] = _b64(self.state().wrapped_dek)

        response = self.api("alice").post("/api/tree/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("new DEK", response.data["detail"])

    def test_a_key_version_cannot_go_backwards(self):
        body = self.honest_revoke_body("bob")
        body["versions"][shape.root(self.height)] = 1

        response = self.api("alice").post("/api/tree/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only go up", response.data["detail"])


class TreeJoinTests(TreeAPITestCase):
    """Sharing after upload: the old tree's members were fixed forever."""

    def setUp(self):
        super().setUp()
        self.upload("tree", "report.pdf", "alice", MEMBERS)

    def test_share_grants_access(self):
        self.assertDenied("report.pdf", OUTSIDER)

        response = self.share("tree", "report.pdf", OUTSIDER)

        self.assertEqual(response.status_code, 201, response.data)
        self.assertIn(OUTSIDER, response.data["authorized"])
        self.assertCanRead("report.pdf", OUTSIDER)
        for person in MEMBERS:
            self.assertCanRead("report.pdf", person)

    def test_share_re_encrypts_nothing_and_replaces_no_key(self):
        before = self.state()
        blob_before = self.blob()

        self.share("tree", "report.pdf", OUTSIDER)

        after = self.state()
        self.assertEqual(self.blob(), blob_before, "joining must NOT re-encrypt the file")
        self.assertEqual(bytes(after.wrapped_dek), bytes(before.wrapped_dek))
        for node, version in before.versions.items():
            if node in shape.occupied(before.members, before.height):
                self.assertEqual(after.versions[node], version, f"{node} must not rotate")
        for name in MEMBERS:
            self.assertEqual(after.leaf_wraps[name], before.leaf_wraps[name])

    def test_share_body_is_one_leaf_and_a_few_links(self):
        self.share("tree", "report.pdf", OUTSIDER)

        shares = self.posted("/tree/share/")
        self.assertEqual(len(shares), 1)
        self.assertEqual(
            set(shares[0]),
            {"file_id", "recipient", "height", "leaf", "versions", "links", "leaf_wrap_b64"},
        )
        self.assertLessEqual(sum(len(by) for by in shares[0]["links"].values()),
                             self.state().height)

    def test_share_never_sends_plaintext(self):
        self.transport.sent.clear()

        self.share("tree", "report.pdf", OUTSIDER)

        self.assertNoPlaintextOnTheWire()

    def test_the_share_endpoint_runs_no_crypto(self):
        body, _ = self.honest_share_body(OUTSIDER)
        alice = self.api("alice")

        with self.server_may_not_touch_keys_or_crypto():
            response = alice.post("/api/tree/share/", body, format="json")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertCanRead("report.pdf", OUTSIDER)

    def test_a_full_tree_grows_and_everyone_still_reads(self):
        self.register("grace", "heidi", "ivan")
        for newcomer in [OUTSIDER, "grace", "heidi"]:      # fills the 8 leaves
            self.share("tree", "report.pdf", newcomer)
        self.assertEqual(self.state().height, 3)
        blob_before, dek_before = self.blob(), bytes(self.state().wrapped_dek)

        response = self.share("tree", "report.pdf", "ivan")   # the ninth member

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(self.state().height, 4)
        self.assertEqual(self.blob(), blob_before, "growing must not re-encrypt the file")
        self.assertNotEqual(bytes(self.state().wrapped_dek), dek_before,
                            "a new root key means the DEK is re-wrapped")
        for person in MEMBERS + [OUTSIDER, "grace", "heidi", "ivan"]:
            self.assertCanRead("report.pdf", person)

    def test_someone_who_joined_later_can_be_revoked(self):
        self.share("tree", "report.pdf", OUTSIDER)

        self.revoke("tree", "report.pdf", OUTSIDER)

        self.assertDenied("report.pdf", OUTSIDER)
        for person in MEMBERS:
            self.assertCanRead("report.pdf", person)

    def test_a_revoked_member_can_be_let_back_in(self):
        self.revoke("tree", "report.pdf", "bob")
        self.assertDenied("report.pdf", "bob")

        self.assertEqual(self.share("tree", "report.pdf", "bob").status_code, 201)

        self.assertCanRead("report.pdf", "bob")

    def test_a_reused_leaf_does_not_help_its_previous_occupant(self):
        kept = self.api("bob").get("/api/tree/file/report.pdf/").data
        self.revoke("tree", "report.pdf", "bob")

        self.share("tree", "report.pdf", OUTSIDER)

        state = self.state()
        self.assertEqual(state.members[OUTSIDER], kept["leaf"], "the newcomer took bob's leaf")
        current = dict(kept, blob_b64=_b64(self.blob()),
                       wrapped_dek_b64=_b64(state.wrapped_dek),
                       path_links=[state.links[upper][lower] for upper, lower
                                   in shape.path_steps(kept["leaf"], state.height)])
        self.assertIsNone(recipient_client._decrypt_tree(current, "bob"))

    def test_only_the_owner_can_share(self):
        refused = self.share("tree", "report.pdf", OUTSIDER, owner="bob")
        self.assertEqual(refused.status_code, 400)
        self.assertIn("not the owner", refused.data["detail"])

        body, _ = self.honest_share_body(OUTSIDER)
        response = self.api("bob").post("/api/tree/share/", body, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])
        self.assertDenied("report.pdf", OUTSIDER)

    def test_cannot_share_twice_with_the_same_person(self):
        refused = self.share("tree", "report.pdf", "bob")

        self.assertEqual(refused.status_code, 400)
        self.assertIn("already has access", refused.data["detail"])

    def test_sharing_with_an_unregistered_user_is_rejected(self):
        response = self.share("tree", "report.pdf", "mallory")

        self.assertEqual(response.status_code, 400)
        self.assertIn("mallory", response.data["detail"])

    def test_a_share_that_replaces_a_key_in_use_is_rejected(self):
        """Joining lets someone in. It must not be a way to re-key the group."""
        body, _ = self.honest_share_body(OUTSIDER)
        root = shape.root(self.state().height)
        body["versions"][root] = self.state().versions[root] + 1

        response = self.api("alice").post("/api/tree/share/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("must not replace", response.data["detail"])

    def test_a_share_onto_a_taken_leaf_is_rejected(self):
        body, _ = self.honest_share_body(OUTSIDER)
        body["leaf"] = self.state().members["bob"]

        response = self.api("alice").post("/api/tree/share/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("already taken", response.data["detail"])


class LargerGroupTests(VaultAPITestCase):
    """Twenty members: enough for the tree's shape to matter."""

    GROUP = [f"m{i}" for i in range(20)]

    def setUp(self):
        super().setUp()
        self.register(*self.GROUP)

    def test_twenty_members_one_revocation(self):
        self.upload("tree", "big.pdf", "m0", self.GROUP)
        state = TreeState.objects.get()
        self.assertEqual(state.height, 5)

        self.revoke("tree", "big.pdf", "m11")

        self.assertLessEqual(self.last_revoke_result["key_encryptions"], 2 * 5 + 1)
        self.assertDenied("big.pdf", "m11")
        for name in self.GROUP:
            if name != "m11":
                self.assertCanRead("big.pdf", name)

    def test_the_tree_sends_far_less_than_naive_for_the_same_revocation(self):
        """The measurable difference between the two mechanisms."""
        self.upload("naive", "naive.pdf", "m0", self.GROUP)
        self.upload("tree", "tree.pdf", "m0", self.GROUP)

        self.revoke("naive", "naive.pdf", "m11")
        self.revoke("tree", "tree.pdf", "m11")

        naive_commit = self.posted("/naive/commit-revoke/")[0]
        tree_commit = self.posted("/tree/commit-revoke/")[0]
        naive_keys = len(naive_commit["wrapped_keys"])
        tree_keys = sum(len(by) for by in tree_commit["links"].values())

        self.assertEqual(naive_keys, 19)          # one RSA wrap per remaining member
        self.assertLessEqual(tree_keys, 10)       # two AES encryptions per level
        self.assertDenied("naive.pdf", "m11")
        self.assertDenied("tree.pdf", "m11")

    def test_both_mechanisms_live_side_by_side(self):
        self.upload("naive", "naive.pdf", "m0", self.GROUP[:3])
        self.upload("tree", "tree.pdf", "m0", self.GROUP[:3])

        for file_id, mechanism in [("naive.pdf", "naive"), ("tree.pdf", "tree")]:
            payload = recipient_client.fetch_own_access(file_id, "m1", transport=self.transport)
            self.assertEqual(payload["mechanism"], mechanism)
            self.assertCanRead(file_id, "m1")
