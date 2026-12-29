"""
HTTP tests for the attribute-based-encryption mechanism (abe_sharing.py).

Two groups of tests:

  * The ATTRIBUTE interface, which is what ABE actually is: a file is sealed
    under a policy, users are given attributes, and revocation takes an
    attribute away.  ABEPolicyTests, ABEAttributeRevocationTests.

  * The same upload / share / revoke verbs as the other three mechanisms,
    built on one "readers" attribute per file, so all four can be driven and
    compared alike.  ABEGroupTests.

Everything runs through owner_client.py and recipient_client.py.  The whole
file is skipped where charm-crypto is not installed (see SETUP.md); the rest of
the suite does not depend on it.
"""

import base64
import unittest
from pathlib import Path

from django.core import serializers
from django.core.files.uploadedfile import SimpleUploadedFile

import abe_policy
import abe_sharing
import client_keystore
import owner_client
from vault import services
from vault.models import ABEAuthority, ABEFile, ABEGrant, File

from .base import CONTENT, VaultAPITestCase

needs_charm = unittest.skipUnless(abe_sharing.AVAILABLE, abe_sharing.INSTALL_HINT)

PEOPLE = ["alice", "bob", "carol", "dave", "erin"]
POLICY = "finance and (manager or auditor)"


def _b64(raw):
    return base64.b64encode(bytes(raw)).decode()


class ABEAPITestCase(VaultAPITestCase):

    def setUp(self):
        super().setUp()
        self.register(*PEOPLE)

    def grant(self, user, *attributes, owner="alice"):
        result = owner_client.grant_attributes(
            owner, user, list(attributes), transport=self.transport)
        self.assertEqual(result["status"], 201, result["response"])
        return result

    def upload_policy(self, file_id, policy, owner="alice", content=CONTENT):
        return owner_client.upload_abe(file_id, owner, content, policy, transport=self.transport)

    def revoke_attribute(self, user, attribute, owner="alice"):
        return owner_client.revoke_attribute(owner, user, attribute, transport=self.transport)

    def blob(self, file_id):
        file = File.objects.get(file_id=file_id)
        return (Path(self.media_root) / file.storage_path).read_bytes()

    def standard_setup(self):
        """alice: finance+manager file policy; who holds what."""
        self.grant("bob", "finance", "manager")       # satisfies
        self.grant("carol", "finance", "auditor")     # satisfies
        self.grant("dave", "finance")                 # does not
        self.grant("erin", "manager")                 # does not
        self.upload_policy("plan.pdf", POLICY)


@needs_charm
class ABEAuthorityTests(ABEAPITestCase):

    def test_the_master_key_stays_in_the_owners_keystore(self):
        self.grant("bob", "finance")

        self.assertTrue(client_keystore.has_abe_master("alice"))
        master = client_keystore.load_abe_master("alice")
        self.assertNotIn(_b64(master), self.transport.sent_bodies_as_text())
        stored = serializers.serialize("json", ABEAuthority.objects.all())
        self.assertNotIn(_b64(master), stored)

    def test_the_authority_request_carries_public_parameters_only(self):
        self.grant("bob", "finance")

        bodies = self.posted("/abe/authority/")
        self.assertEqual(len(bodies), 1)
        self.assertEqual(set(bodies[0]), {"public_params_b64"})

    def test_an_authority_is_created_once_and_reused(self):
        self.grant("bob", "finance")
        self.grant("carol", "finance")

        self.assertEqual(ABEAuthority.objects.count(), 1)
        self.assertEqual(len(self.posted("/abe/authority/")), 1)

    def test_each_owner_is_their_own_authority(self):
        """No third party holds a key that opens everyone's files."""
        self.grant("carol", "finance", owner="alice")
        self.grant("carol", "finance", owner="bob")

        self.assertEqual(ABEAuthority.objects.count(), 2)
        self.assertNotEqual(client_keystore.load_abe_master("alice"),
                            client_keystore.load_abe_master("bob"))

    def test_a_device_without_the_master_key_cannot_act_as_the_authority(self):
        self.grant("bob", "finance")
        client_keystore._abe_path("alice").unlink()

        with self.assertRaises(owner_client.OwnerClientError):
            self.grant("carol", "finance")


@needs_charm
class ABEPolicyTests(ABEAPITestCase):
    """A file is shared with a RULE, not a list of people."""

    def test_only_users_who_satisfy_the_policy_can_read(self):
        self.standard_setup()

        self.assertCanRead("plan.pdf", "bob")
        self.assertCanRead("plan.pdf", "carol")
        self.assertDenied("plan.pdf", "dave")      # finance only
        self.assertDenied("plan.pdf", "erin")      # manager only
        self.assertCanRead("plan.pdf", "alice")    # the owner is the authority

    def test_the_upload_names_no_recipients(self):
        self.standard_setup()

        uploads = self.posted("/abe/upload/")
        self.assertEqual(len(uploads), 1)
        self.assertEqual(set(uploads[0]), {"file_id", "blob_b64", "policy", "sealed_dek_b64"})
        self.assertNotIn(CONTENT, base64.b64decode(uploads[0]["blob_b64"]))

    def test_upload_never_sends_plaintext_or_the_dek(self):
        self.standard_setup()

        self.assertNoPlaintextOnTheWire()
        # Recover the DEK the way a reader would, then search the wire for it.
        payload = self.api("bob").get("/api/abe/file/plan.pdf/").data
        key = abe_sharing.open_sealed(client_keystore.load_user("bob").unwrap_key,
                                      base64.b64decode(payload["key_wrap_b64"]))
        dek = abe_sharing.open_dek(base64.b64decode(payload["public_params_b64"]), key,
                                   base64.b64decode(payload["sealed_dek_b64"]))
        self.assertIsNotNone(dek)
        self.assertNotIn(_b64(dek), self.transport.sent_bodies_as_text())

    def test_someone_given_the_attributes_later_can_read_without_touching_the_file(self):
        """The thing ABE does that the other three cannot."""
        self.standard_setup()
        blob_before = self.blob("plan.pdf")
        sealed_before = bytes(ABEFile.objects.get().sealed_dek)
        self.assertDenied("plan.pdf", "dave")

        self.grant("dave", "manager")              # dave is now finance AND manager

        self.assertCanRead("plan.pdf", "dave")
        self.assertEqual(self.blob("plan.pdf"), blob_before)
        self.assertEqual(bytes(ABEFile.objects.get().sealed_dek), sealed_before)

    def test_one_grant_opens_every_file_with_that_policy(self):
        self.grant("bob", "finance")
        for index in range(3):
            self.upload_policy(f"q{index}.pdf", "finance")
        self.transport.sent.clear()

        self.grant("carol", "finance")

        # One request for three files -- not one share per file.
        self.assertEqual(len(self.posted("/abe/grant/")), 1)
        for index in range(3):
            self.assertCanRead(f"q{index}.pdf", "carol")

    def test_the_file_lists_whoever_currently_satisfies_the_policy(self):
        self.standard_setup()

        listing = {f["file_id"]: f for f in self.api("alice").get("/api/files/").data}
        self.assertEqual(listing["plan.pdf"]["policy"], POLICY)
        self.assertEqual(listing["plan.pdf"]["recipients"], ["bob", "carol"])

    def test_the_server_stores_no_abe_key_it_could_use(self):
        self.standard_setup()

        stored = (serializers.serialize("json", ABEGrant.objects.all())
                  + serializers.serialize("json", ABEFile.objects.all()))
        for user in ["bob", "carol"]:
            payload = self.api(user).get("/api/abe/file/plan.pdf/").data
            key = abe_sharing.open_sealed(client_keystore.load_user(user).unwrap_key,
                                          base64.b64decode(payload["key_wrap_b64"]))
            self.assertNotIn(_b64(key)[:120], stored, f"{user}'s ABE key is stored unsealed")

    def test_a_users_sealed_key_is_useless_to_another_user(self):
        self.standard_setup()
        payload = self.api("bob").get("/api/abe/file/plan.pdf/").data

        with self.assertRaises(Exception):
            abe_sharing.open_sealed(client_keystore.load_user("dave").unwrap_key,
                                    base64.b64decode(payload["key_wrap_b64"]))

    def test_the_fetch_denies_a_user_who_does_not_satisfy_the_policy(self):
        self.standard_setup()

        self.assertEqual(self.api("dave").get("/api/abe/file/plan.pdf/").status_code, 403)

    def test_the_upload_and_grant_endpoints_run_no_crypto(self):
        self.standard_setup()
        upload = dict(self.posted("/abe/upload/")[0], file_id="again.pdf")
        grant = dict(self.posted("/abe/grant/")[-1], new_attributes={})
        alice = self.api("alice")

        with self.server_may_not_touch_keys_or_crypto():
            first = alice.post("/api/abe/upload/", upload, format="json")
            second = alice.post("/api/abe/grant/", grant, format="json")

        self.assertEqual(first.status_code, 201, first.data)
        self.assertEqual(second.status_code, 201, second.data)
        self.assertFalse(hasattr(services, "abe_sharing"), "the server must not import the ABE scheme")
        self.assertCanRead("again.pdf", "bob")

    def test_a_policy_with_an_unknown_attribute_is_rejected(self):
        self.grant("bob", "finance")

        with self.assertRaises(owner_client.OwnerClientError) as caught:
            self.upload_policy("x.pdf", "finance and intern")
        self.assertIn("intern", str(caught.exception))

        # ...and by the server, whatever a client sends.
        self.upload_policy("ok.pdf", "finance")
        body = dict(self.posted("/abe/upload/")[0], file_id="x.pdf", policy="finance and intern")
        response = self.api("alice").post("/api/abe/upload/", body, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("intern", response.data["detail"])

    def test_a_malformed_policy_is_rejected_by_the_server(self):
        self.grant("bob", "finance")
        self.upload_policy("ok.pdf", "finance")
        body = dict(self.posted("/abe/upload/")[0], file_id="x.pdf", policy="finance and (")

        response = self.api("alice").post("/api/abe/upload/", body, format="json")

        self.assertEqual(response.status_code, 400)

    def test_a_plaintext_file_upload_is_rejected(self):
        self.grant("bob", "finance")

        response = self.api("alice").post(
            "/api/abe/upload/",
            {"file": SimpleUploadedFile("x.pdf", CONTENT), "file_id": "x.pdf", "policy": "finance"},
            format="multipart")

        self.assertEqual(response.status_code, 400)
        self.assertIn("blob_b64", response.data)

    def test_only_the_authority_can_grant_in_its_domain(self):
        """bob cannot hand out alice's attributes: he has no master key of hers,
        and a grant he posts lands in HIS domain, not hers."""
        self.standard_setup()

        self.grant("dave", "manager", owner="bob")

        self.assertDenied("plan.pdf", "dave")
        self.assertEqual(ABEGrant.objects.get(owner_username="alice",
                                              recipient_username="dave").attributes, ["finance"])

    def test_a_grant_cannot_silently_take_an_attribute_away(self):
        self.standard_setup()
        body = dict(self.posted("/abe/grant/")[0], new_attributes={})   # bob: finance + manager
        body["attributes"] = ["finance"]

        response = self.api("alice").post("/api/abe/grant/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("revocation", response.data["detail"])


@needs_charm
class ABEAttributeRevocationTests(ABEAPITestCase):
    """Take an attribute away: bump its version, reissue, re-encrypt."""

    def setUp(self):
        super().setUp()
        self.standard_setup()

    def test_the_revoked_user_loses_access_and_the_others_keep_it(self):
        self.assertCanRead("plan.pdf", "carol")

        self.revoke_attribute("carol", "finance")

        self.assertDenied("plan.pdf", "carol")
        self.assertCanRead("plan.pdf", "bob")
        self.assertCanRead("plan.pdf", "alice")

    def test_the_revoked_users_old_key_does_not_open_the_new_file(self):
        """carol keeps her private key, her old ABE key and the new ciphertext."""
        before = self.api("carol").get("/api/abe/file/plan.pdf/").data
        old_key = abe_sharing.open_sealed(client_keystore.load_user("carol").unwrap_key,
                                          base64.b64decode(before["key_wrap_b64"]))
        public = base64.b64decode(before["public_params_b64"])
        self.assertIsNotNone(abe_sharing.open_dek(public, old_key,
                                                  base64.b64decode(before["sealed_dek_b64"])))

        self.revoke_attribute("carol", "finance")

        new_sealed = bytes(ABEFile.objects.get().sealed_dek)
        self.assertIsNone(abe_sharing.open_dek(public, old_key, new_sealed))

    def test_the_attributes_version_goes_up_by_one(self):
        before = ABEAuthority.objects.get().attributes

        self.revoke_attribute("carol", "finance")

        after = ABEAuthority.objects.get().attributes
        self.assertEqual(after["finance"]["version"], before["finance"]["version"] + 1)
        self.assertEqual(after["manager"], before["manager"])
        self.assertEqual(after["auditor"], before["auditor"])

    def test_every_other_holder_is_issued_a_new_key(self):
        """This is the cost: linear in the holders of the attribute."""
        keys_before = {g.recipient_username: bytes(g.wrapped_key) for g in ABEGrant.objects.all()}

        result = self.revoke_attribute("carol", "finance")

        keys_after = {g.recipient_username: bytes(g.wrapped_key) for g in ABEGrant.objects.all()}
        # finance was held by bob, carol and dave. bob and dave get new keys;
        # carol keeps "auditor", so she gets a new key without finance.
        self.assertEqual(result["keys_reissued"], 3)
        for user in ["bob", "dave", "carol"]:
            self.assertNotEqual(keys_after[user], keys_before[user])
        # erin never held finance: her key is untouched.
        self.assertEqual(keys_after["erin"], keys_before["erin"])
        self.assertEqual(ABEGrant.objects.get(recipient_username="carol").attributes, ["auditor"])

    def test_a_user_left_with_no_attributes_has_no_grant(self):
        self.revoke_attribute("dave", "finance")

        self.assertFalse(ABEGrant.objects.filter(recipient_username="dave").exists())

    def test_every_file_using_the_attribute_is_re_encrypted_and_no_other(self):
        self.upload_policy("budget.pdf", "finance")
        self.upload_policy("roster.pdf", "manager")
        blobs = {name: self.blob(name) for name in ["plan.pdf", "budget.pdf", "roster.pdf"]}

        result = self.revoke_attribute("carol", "finance")

        self.assertEqual(result["files_re_encrypted"], 2)
        self.assertNotEqual(self.blob("plan.pdf"), blobs["plan.pdf"])
        self.assertNotEqual(self.blob("budget.pdf"), blobs["budget.pdf"])
        self.assertEqual(self.blob("roster.pdf"), blobs["roster.pdf"], "does not use 'finance'")
        self.assertCanRead("budget.pdf", "dave")
        self.assertCanRead("roster.pdf", "erin")

    def test_the_keys_are_reissued_once_however_many_files_there_are(self):
        """Per ATTRIBUTE, not per file -- unlike revoking from N naive files."""
        for index in range(4):
            self.upload_policy(f"extra{index}.pdf", "finance")

        result = self.revoke_attribute("carol", "finance")

        self.assertEqual(result["keys_reissued"], 3)
        self.assertEqual(result["files_re_encrypted"], 5)
        self.assertEqual(len(self.posted("/abe/commit-revoke/")), 1)

    def test_revocation_never_sends_plaintext(self):
        self.revoke_attribute("carol", "finance")

        self.assertNoPlaintextOnTheWire()
        commit = self.posted("/abe/commit-revoke/")[0]
        self.assertEqual(set(commit), {"recipient", "attribute", "grants", "files"})

    def test_a_revoked_attribute_can_be_granted_again(self):
        self.revoke_attribute("carol", "finance")
        self.assertDenied("plan.pdf", "carol")

        self.grant("carol", "finance")

        self.assertCanRead("plan.pdf", "carol")

    def test_revoking_an_attribute_someone_does_not_hold_is_refused(self):
        with self.assertRaises(owner_client.OwnerClientError) as caught:
            self.revoke_attribute("erin", "finance")

        self.assertIn("does not currently hold", str(caught.exception))

    def test_only_the_authority_can_revoke_in_its_domain(self):
        with self.assertRaises(owner_client.OwnerClientError):
            self.revoke_attribute("carol", "finance", owner="bob")   # bob has no such domain

        self.assertCanRead("plan.pdf", "carol")

    def honest_commit(self, user="carol", attribute="finance"):
        """Run the revocation client-side only, capturing what it would send."""
        captured = {}
        real = self.transport.post_json

        def intercept(path, payload):
            if path == "/api/abe/commit-revoke/":
                captured["body"] = payload
                return 200, {}
            return real(path, payload)

        self.transport.post_json = intercept
        try:
            self.revoke_attribute(user, attribute)
        finally:
            self.transport.post_json = real
        return captured["body"]

    def test_a_commit_that_skips_a_holder_is_rejected(self):
        body = self.honest_commit()
        del body["grants"]["dave"]

        response = self.api("alice").post("/api/abe/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("must cover exactly", response.data["detail"])
        self.assertCanRead("plan.pdf", "carol")

    def test_a_commit_that_skips_a_file_is_rejected(self):
        body = self.honest_commit()
        body["files"] = {}

        response = self.api("alice").post("/api/abe/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("used by", response.data["detail"])

    def test_a_commit_that_reuses_an_old_key_is_rejected(self):
        body = self.honest_commit()
        body["grants"]["bob"] = _b64(ABEGrant.objects.get(recipient_username="bob").wrapped_key)

        response = self.api("alice").post("/api/abe/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("not issued a new key", response.data["detail"])

    def test_a_commit_that_does_not_re_encrypt_a_file_is_rejected(self):
        body = self.honest_commit()
        body["files"]["plan.pdf"]["blob_b64"] = _b64(self.blob("plan.pdf"))

        response = self.api("alice").post("/api/abe/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("unchanged", response.data["detail"])

    def test_the_commit_endpoint_runs_no_crypto(self):
        body = self.honest_commit()
        alice = self.api("alice")

        with self.server_may_not_touch_keys_or_crypto():
            response = alice.post("/api/abe/commit-revoke/", body, format="json")

        self.assertEqual(response.status_code, 200, response.data)
        self.assertDenied("plan.pdf", "carol")
        self.assertCanRead("plan.pdf", "bob")


@needs_charm
class ABEGroupTests(ABEAPITestCase):
    """The same upload / share / revoke verbs as the other three mechanisms."""

    def test_upload_share_revoke_behave_like_the_other_mechanisms(self):
        response = self.upload("abe", "report.pdf", "alice", ["bob", "carol"])
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data["recipients"], ["alice", "bob", "carol"])
        for person in ["alice", "bob", "carol"]:
            self.assertCanRead("report.pdf", person)
        self.assertDenied("report.pdf", "dave")

        self.assertEqual(self.share("abe", "report.pdf", "dave").status_code, 201)
        self.assertCanRead("report.pdf", "dave")

        self.revoke("abe", "report.pdf", "bob")
        self.assertDenied("report.pdf", "bob")
        for person in ["alice", "carol", "dave"]:
            self.assertCanRead("report.pdf", person)

    def test_sharing_does_not_touch_the_file(self):
        self.upload("abe", "report.pdf", "alice", ["bob"])
        blob_before = self.blob("report.pdf")

        self.share("abe", "report.pdf", "carol")

        self.assertEqual(self.blob("report.pdf"), blob_before)

    def test_revocation_reissues_one_key_per_remaining_reader(self):
        """For a per-file group ABE costs what naive costs: one key per reader."""
        self.upload("abe", "report.pdf", "alice", ["bob", "carol", "dave", "erin"])

        self.revoke("abe", "report.pdf", "bob")

        # alice, carol, dave, erin still hold the reader attribute.
        self.assertEqual(self.last_revoke_result["keys_reissued"], 4)
        self.assertEqual(self.last_revoke_result["files_re_encrypted"], 1)

    def test_two_files_get_separate_reader_groups(self):
        self.upload("abe", "a.pdf", "alice", ["bob"])
        self.upload("abe", "b.pdf", "alice", ["bob", "carol"])

        self.revoke("abe", "a.pdf", "bob")

        self.assertDenied("a.pdf", "bob")
        self.assertCanRead("b.pdf", "bob")

    def test_the_owner_cannot_be_revoked(self):
        self.upload("abe", "report.pdf", "alice", ["bob"])

        error = self.revoke_expecting_error("abe", "report.pdf", "alice")
        self.assertIn("cannot be revoked", str(error))

    def test_cannot_share_twice_with_the_same_person(self):
        self.upload("abe", "report.pdf", "alice", ["bob"])

        refused = self.share("abe", "report.pdf", "bob")

        self.assertEqual(refused.status_code, 400)
        self.assertIn("already has access", refused.data["detail"])

    def test_the_generic_verbs_refuse_a_file_with_a_real_policy(self):
        self.grant("bob", "finance", "manager")
        self.upload_policy("plan.pdf", "finance and manager")

        error = self.revoke_expecting_error("abe", "plan.pdf", "bob")

        self.assertIn("revoke_attribute", str(error))

    def test_abe_files_live_beside_the_other_mechanisms(self):
        self.upload("naive", "naive.pdf", "alice", ["bob"])
        self.upload("tree", "tree.pdf", "alice", ["bob"])
        self.upload("pre", "pre.pdf", "alice", ["bob"])
        self.upload("abe", "abe.pdf", "alice", ["bob"])

        listing = {f["file_id"]: f["mechanism"] for f in self.api("alice").get("/api/files/").data}

        self.assertEqual(listing, {"naive.pdf": "naive", "tree.pdf": "tree",
                                   "pre.pdf": "pre", "abe.pdf": "abe"})
        for file_id in ["naive.pdf", "tree.pdf", "abe.pdf"]:
            self.assertCanRead(file_id, "bob")


class ABEWithoutCharmTests(VaultAPITestCase):
    """What happens on a machine where charm-crypto is not installed."""

    def test_the_client_says_what_is_missing(self):
        from unittest import mock

        self.register("alice", "bob")
        with mock.patch.object(abe_sharing, "AVAILABLE", False):
            response = self.upload("abe", "report.pdf", "alice", ["bob"])

        self.assertEqual(response.status_code, 400)
        self.assertIn("charm-crypto", response.data["detail"])

    def test_the_server_never_imports_the_abe_scheme(self):
        self.assertFalse(hasattr(services, "abe_sharing"))
        self.assertTrue(abe_policy.satisfies("a or b", ["b"]))     # the part it does use
