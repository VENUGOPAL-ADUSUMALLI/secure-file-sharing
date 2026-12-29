"""
HTTP tests for THRESHOLD proxy re-encryption: T-of-N proxies.

With a single proxy, PRE revocation is only as good as that proxy's honesty: if
it keeps a revoked reader's kfrag, the reader keeps their access.  Splitting
each delegation across N proxies, any T of which suffice, changes the claim to

        a revocation holds as long as FEWER THAN T proxies misbehave

and these tests pin that down from both sides: T-1 dishonest proxies cannot
keep a revoked reader alive, and T dishonest proxies can.

The "dishonest proxy" is settings.PRE_DISHONEST_PROXIES -- a fault-injection
switch that makes a proxy acknowledge a revocation while keeping the kfrag.

A note on what is simulated: all the proxies here run in one process and one
database.  Each has its own endpoints and reads only its own fragments, so the
PROTOCOL is exercised faithfully, but nothing here demonstrates that the
proxies are operated independently.  Whether the threshold means anything in a
real deployment depends on exactly that.
"""

import base64
from pathlib import Path
from unittest import mock

import umbral_pre
from django.test import override_settings

import client_keystore
import owner_client
import pre_recipient_client
import pre_sharing
import chunked_crypto
from vault import services
from vault.models import File, PREFile, PREGrant

from .base import CONTENT, VaultAPITestCase

READERS = ["bob", "carol"]


def _b64(raw):
    return base64.b64encode(bytes(raw)).decode()


class ThresholdTestCase(VaultAPITestCase):
    """A 2-of-3 file shared with bob and carol."""

    THRESHOLD, SHARES = 2, 3

    def setUp(self):
        super().setUp()
        self.register("alice", "dave", *READERS)

    def upload_split(self, file_id="report.pdf", recipients=READERS, threshold=None, shares=None):
        result = owner_client.upload(
            "pre", file_id, "alice", CONTENT, recipients,
            threshold=threshold or self.THRESHOLD, shares=shares or self.SHARES,
            transport=self.transport)
        self.assertEqual(result["status"], 201, result["response"])
        return result

    def read(self, username, file_id="report.pdf"):
        return pre_recipient_client.download(file_id, username, transport=self.transport)

    def revoke_everywhere(self, username, file_id="report.pdf"):
        return owner_client.revoke(file_id, "alice", username, transport=self.transport)

    def proxies_holding(self, username, file_id="report.pdf"):
        return sorted(PREGrant.objects.filter(file__file_id=file_id, recipient_username=username)
                      .values_list("proxy_id", flat=True))

    def cached_decrypt(self, username, cached, cfrags):
        """Decrypt from ciphertext the reader saved earlier plus these cfrags.

        This is the strongest position a revoked reader can be in: they kept
        the file, the capsule, the encrypted DEK and their own secret key, and
        need only enough proxies willing to re-encrypt for them.
        """
        capsule = pre_sharing.capsule_from_bytes(base64.b64decode(cached["capsule_b64"]))
        owner_pk = pre_sharing.public_key_from_bytes(base64.b64decode(cached["owner_public_key_b64"]))
        try:
            dek = pre_sharing.recipient_decrypt(
                capsule, cfrags, base64.b64decode(cached["dek_ciphertext_b64"]),
                client_keystore.load_umbral_secret_key(username), owner_pk)
            return chunked_crypto.decrypt_bytes(base64.b64decode(cached["blob_b64"]), dek)
        except Exception:
            return None

    def cfrags_obtainable(self, username, file_id="report.pdf"):
        """Every cfrag any proxy will still hand this user."""
        api = self.api(username)
        found = []
        for proxy_id in range(self.SHARES):
            response = api.get(f"/api/pre/proxy/{proxy_id}/cfrag/{file_id}/")
            if response.status_code == 200:
                found.append(pre_sharing.cfrag_from_bytes(base64.b64decode(response.data["cfrag_b64"])))
        return found


class SplitAcrossProxiesTests(ThresholdTestCase):

    def test_each_proxy_holds_exactly_one_fragment_per_reader(self):
        self.upload_split()

        for reader in READERS:
            self.assertEqual(self.proxies_holding(reader), [0, 1, 2])
        self.assertEqual(PREGrant.objects.count(), len(READERS) * self.SHARES)

    def test_the_fragments_are_all_different(self):
        self.upload_split()

        fragments = [bytes(g.kfrag) for g in PREGrant.objects.filter(recipient_username="bob")]
        self.assertEqual(len(set(fragments)), self.SHARES)

    def test_each_fragment_went_to_its_own_proxy_endpoint(self):
        self.upload_split(recipients=["bob"])

        for proxy_id in range(self.SHARES):
            sent = self.posted(f"/pre/proxy/{proxy_id}/kfrag/")
            self.assertEqual(len(sent), 1)
            self.assertEqual(set(sent[0]), {"file_id", "recipient", "kfrag_b64"})
        self.assertEqual(self.posted("/pre/share/"), [], "the single-proxy endpoint is not used")

    def test_the_file_records_its_split(self):
        response = self.upload_split()["response"]

        self.assertEqual((response["threshold"], response["shares"]), (2, 3))
        state = PREFile.objects.get()
        self.assertEqual((state.threshold, state.shares), (2, 3))

    def test_readers_can_read(self):
        self.upload_split()

        for reader in READERS:
            self.assertEqual(self.read(reader), CONTENT)
        self.assertEqual(self.read("alice"), CONTENT)       # the owner opens the capsule directly
        self.assertIsNone(self.read("dave"))                # never shared with

    def test_the_storage_fetch_carries_no_cfrag_for_a_split_file(self):
        """Storage and proxies are separate roles once there is more than one."""
        self.upload_split()

        payload = self.api("bob").get("/api/pre/file/report.pdf/").data

        self.assertNotIn("cfrag_b64", payload)
        self.assertEqual((payload["threshold"], payload["shares"]), (2, 3))

    def test_a_reader_asks_only_as_many_proxies_as_needed(self):
        self.upload_split()
        self.transport.sent.clear()

        self.read("bob")

        asked = [path for method, path, _ in self.transport.sent if "/cfrag/" in path]
        self.assertEqual(len(asked), self.THRESHOLD)

    def test_one_cfrag_is_not_enough(self):
        """Below the threshold there is nothing to decrypt with -- not a weaker key."""
        self.upload_split()
        cached = self.api("bob").get("/api/pre/file/report.pdf/").data
        cfrags = self.cfrags_obtainable("bob")
        self.assertEqual(len(cfrags), 3)

        self.assertIsNone(self.cached_decrypt("bob", cached, cfrags[:1]))
        self.assertEqual(self.cached_decrypt("bob", cached, cfrags[:2]), CONTENT)
        self.assertEqual(self.cached_decrypt("bob", cached, cfrags[1:]), CONTENT)

    def test_reading_survives_a_proxy_being_unavailable(self):
        """The same split that guards revocation also tolerates N - T outages."""
        self.upload_split()
        PREGrant.objects.filter(recipient_username="bob", proxy_id=0).delete()   # proxy 0 is down

        self.assertEqual(self.read("bob"), CONTENT)

        PREGrant.objects.filter(recipient_username="bob", proxy_id=1).delete()   # and proxy 1
        self.assertIsNone(self.read("bob"))

    def test_a_cfrag_for_one_reader_is_useless_to_another(self):
        self.upload_split()
        cached = self.api("carol").get("/api/pre/file/report.pdf/").data

        self.assertIsNone(self.cached_decrypt("carol", cached, self.cfrags_obtainable("bob")))

    def test_a_proxy_refuses_someone_it_holds_no_fragment_for(self):
        self.upload_split()

        response = self.api("dave").get("/api/pre/proxy/0/cfrag/report.pdf/")

        self.assertEqual(response.status_code, 403)

    def test_sharing_later_splits_the_same_way(self):
        self.upload_split(recipients=["bob"])
        blob_before = (Path(self.media_root) / File.objects.get().storage_path).read_bytes()

        result = owner_client.share("report.pdf", "alice", "dave", transport=self.transport)

        self.assertEqual((result["threshold"], result["shares"]), (2, 3))
        self.assertEqual(self.proxies_holding("dave"), [0, 1, 2])
        self.assertEqual(self.read("dave"), CONTENT)
        self.assertEqual(
            (Path(self.media_root) / File.objects.get().storage_path).read_bytes(), blob_before)

    def test_no_proxy_step_uses_a_private_key(self):
        self.upload_split()
        bob = self.api("bob")

        with self.server_may_not_touch_keys_or_crypto_except_reencrypt():
            responses = [bob.get(f"/api/pre/proxy/{n}/cfrag/report.pdf/") for n in range(3)]

        self.assertEqual([r.status_code for r in responses], [200, 200, 200])

    def server_may_not_touch_keys_or_crypto_except_reencrypt(self):
        """The usual lockdown, minus the one operation a proxy exists to perform."""
        import contextlib

        @contextlib.contextmanager
        def lockdown():
            with mock.patch.object(client_keystore, "load_umbral_secret_key",
                                   side_effect=AssertionError("a proxy loaded a SECRET key")), \
                 mock.patch.object(client_keystore, "load_user",
                                   side_effect=AssertionError("a proxy loaded a PRIVATE key")), \
                 mock.patch.object(umbral_pre, "decrypt_reencrypted",
                                   side_effect=AssertionError("a proxy decrypted")), \
                 mock.patch.object(umbral_pre, "decrypt_original",
                                   side_effect=AssertionError("a proxy decrypted")):
                yield
        return lockdown()


class ThresholdRevocationTests(ThresholdTestCase):

    def setUp(self):
        super().setUp()
        self.upload_split()
        # What bob could have kept from when he had access.
        self.bobs_cache = self.api("bob").get("/api/pre/file/report.pdf/").data

    def test_honest_proxies_all_delete_and_the_reader_is_locked_out(self):
        result = self.revoke_everywhere("bob")

        self.assertEqual(result["proxies_acknowledged"], [0, 1, 2])
        self.assertEqual(self.proxies_holding("bob"), [])
        self.assertIsNone(self.read("bob"))
        self.assertEqual(self.read("carol"), CONTENT)

    def test_revocation_is_one_request_per_proxy_and_no_cryptography(self):
        self.transport.sent.clear()

        result = self.revoke_everywhere("bob")

        for proxy_id in range(self.SHARES):
            self.assertEqual(self.posted(f"/pre/proxy/{proxy_id}/revoke/"),
                             [{"file_id": "report.pdf", "revoke": "bob"}])
        self.assertEqual(result["crypto_operations"], 0)

    def test_the_proxies_run_no_crypto_to_revoke(self):
        alice = self.api("alice")
        body = {"file_id": "report.pdf", "revoke": "bob"}

        with self.server_may_not_touch_keys_or_crypto():
            statuses = [alice.post(f"/api/pre/proxy/{n}/revoke/", body, format="json").status_code
                        for n in range(self.SHARES)]

        self.assertEqual(statuses, [200, 200, 200])
        self.assertIsNone(self.read("bob"))

    def test_revocation_changes_nothing_but_the_revoked_readers_fragments(self):
        file = File.objects.get()
        blob_before = (Path(self.media_root) / file.storage_path).read_bytes()
        state_before = PREFile.objects.get()
        carol_before = {g.proxy_id: bytes(g.kfrag)
                        for g in PREGrant.objects.filter(recipient_username="carol")}

        self.revoke_everywhere("bob")

        state_after = PREFile.objects.get()
        self.assertEqual((Path(self.media_root) / file.storage_path).read_bytes(), blob_before)
        self.assertEqual(bytes(state_after.capsule), bytes(state_before.capsule))
        self.assertEqual(bytes(state_after.dek_ciphertext), bytes(state_before.dek_ciphertext))
        self.assertEqual({g.proxy_id: bytes(g.kfrag)
                          for g in PREGrant.objects.filter(recipient_username="carol")},
                         carol_before)

    # --- the claim itself: holds below the threshold, fails at it -----------

    @override_settings(PRE_DISHONEST_PROXIES=[0])
    def test_one_dishonest_proxy_cannot_keep_a_revoked_reader_alive(self):
        """T - 1 = 1 proxy keeps bob's fragment. It is not enough."""
        result = self.revoke_everywhere("bob")

        # The dishonest proxy lied: it acknowledged, and kept the kfrag.
        self.assertEqual(result["proxies_acknowledged"], [0, 1, 2])
        self.assertEqual(self.proxies_holding("bob"), [0])

        cfrags = self.cfrags_obtainable("bob")
        self.assertEqual(len(cfrags), 1)
        self.assertIsNone(self.read("bob"))
        # Even with every ciphertext he ever saw, one cfrag recovers nothing.
        self.assertIsNone(self.cached_decrypt("bob", self.bobs_cache, cfrags))
        self.assertEqual(self.read("carol"), CONTENT)

    @override_settings(PRE_DISHONEST_PROXIES=[0, 2])
    def test_as_many_dishonest_proxies_as_the_threshold_defeat_the_revocation(self):
        """T = 2 proxies keep bob's fragments. The revocation does not hold.

        This is the limit of the guarantee, stated as a test: a threshold moves
        the trust assumption from "the proxy is honest" to "fewer than T
        proxies collude" -- it does not remove it.
        """
        self.revoke_everywhere("bob")

        self.assertEqual(self.proxies_holding("bob"), [0, 2])
        cfrags = self.cfrags_obtainable("bob")
        self.assertEqual(len(cfrags), 2)
        self.assertEqual(self.cached_decrypt("bob", self.bobs_cache, cfrags), CONTENT)

    @override_settings(PRE_DISHONEST_PROXIES=[0])
    def test_a_single_proxy_file_is_defeated_by_that_one_proxy(self):
        """The baseline the threshold improves on: 1-of-1."""
        owner_client.upload("pre", "single.pdf", "alice", CONTENT, ["bob"],
                            transport=self.transport)
        cached = self.api("bob").get("/api/pre/file/single.pdf/").data

        owner_client.revoke("single.pdf", "alice", "bob", transport=self.transport)

        still_served = self.api("bob").get("/api/pre/file/single.pdf/")
        self.assertEqual(still_served.status_code, 200, "the lone proxy kept the kfrag")
        cfrag = pre_sharing.cfrag_from_bytes(base64.b64decode(still_served.data["cfrag_b64"]))
        self.assertEqual(self.cached_decrypt("bob", cached, [cfrag]), CONTENT)

    @override_settings(PRE_DISHONEST_PROXIES=[1])
    def test_a_dishonest_proxy_does_not_learn_the_dek(self):
        """Keeping a kfrag lets a proxy re-encrypt. It never lets it decrypt."""
        self.revoke_everywhere("bob")
        kept = PREGrant.objects.get(recipient_username="bob", proxy_id=1)
        state = PREFile.objects.get()

        # The proxy has the capsule, the encrypted DEK and its kfrag -- and no
        # recipient secret key, without which a cfrag opens nothing.
        cfrag = pre_sharing.server_reencrypt(
            pre_sharing.capsule_from_bytes(bytes(state.capsule)),
            pre_sharing.kfrag_from_bytes(bytes(kept.kfrag)))
        with self.assertRaises(Exception):
            umbral_pre.decrypt_reencrypted(
                umbral_pre.SecretKey.random(),
                pre_sharing.public_key_from_bytes(bytes(state.owner_public_key)),
                pre_sharing.capsule_from_bytes(bytes(state.capsule)),
                [cfrag.skip_verification() if hasattr(cfrag, "skip_verification") else cfrag],
                bytes(state.dek_ciphertext))

    def test_a_revoked_reader_can_be_shared_with_again(self):
        self.revoke_everywhere("bob")
        self.assertIsNone(self.read("bob"))

        owner_client.share("report.pdf", "alice", "bob", transport=self.transport)

        self.assertEqual(self.read("bob"), CONTENT)

    def test_only_the_owner_can_revoke_at_a_proxy(self):
        response = self.api("carol").post("/api/pre/proxy/0/revoke/",
                                          {"file_id": "report.pdf", "revoke": "bob"}, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])
        self.assertEqual(self.proxies_holding("bob"), [0, 1, 2])

        with self.assertRaises(owner_client.OwnerClientError) as caught:
            owner_client.revoke("report.pdf", "carol", "bob", "pre", transport=self.transport)
        self.assertIn("only the owner", str(caught.exception))


class SplitValidationTests(ThresholdTestCase):

    def kfrag_body(self, recipient="dave", threshold=2, shares=3, index=0):
        secret = client_keystore.load_umbral_secret_key("alice")
        kfrags = pre_sharing.create_kfrags(
            secret, secret.public_key(), services.load_umbral_public_key(recipient),
            threshold, shares)
        return {"file_id": "report.pdf", "recipient": recipient,
                "kfrag_b64": _b64(pre_sharing.kfrag_to_bytes(kfrags[index]))}

    def test_a_threshold_above_the_number_of_shares_is_refused(self):
        with self.assertRaises(owner_client.OwnerClientError):
            owner_client.upload("pre", "x.pdf", "alice", CONTENT, [], threshold=4, shares=3,
                                transport=self.transport)

        # ...and by the server, whatever a client sends.
        self.upload_split("ok.pdf", recipients=[])
        body = dict(self.posted("/pre/upload/")[0], file_id="x.pdf", threshold=4, shares=3)
        response = self.api("alice").post("/api/pre/upload/", body, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("threshold", response.data["detail"])

    def test_more_shares_than_there_are_proxies_is_refused(self):
        self.upload_split("ok.pdf", recipients=[])
        body = dict(self.posted("/pre/upload/")[0], file_id="x.pdf", threshold=2, shares=99)

        response = self.api("alice").post("/api/pre/upload/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("proxies", response.data["detail"])

    def test_a_fragment_for_a_proxy_outside_the_split_is_refused(self):
        self.upload_split(recipients=[])

        response = self.api("alice").post("/api/pre/proxy/3/kfrag/", self.kfrag_body(), format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("no proxy 3", response.data["detail"])

    def test_the_same_fragment_cannot_be_given_to_two_proxies(self):
        """N copies of one fragment would be a 1-of-1 pretending to be T-of-N."""
        self.upload_split(recipients=[])
        body = self.kfrag_body()
        alice = self.api("alice")
        self.assertEqual(alice.post("/api/pre/proxy/0/kfrag/", body, format="json").status_code, 201)

        response = alice.post("/api/pre/proxy/1/kfrag/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("different one", response.data["detail"])

    def test_a_proxy_refuses_a_second_fragment_for_the_same_reader(self):
        self.upload_split(recipients=[])
        alice = self.api("alice")
        alice.post("/api/pre/proxy/0/kfrag/", self.kfrag_body(index=0), format="json")

        response = alice.post("/api/pre/proxy/0/kfrag/", self.kfrag_body(index=1), format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("already has access", response.data["detail"])

    def test_only_the_owner_can_hand_a_proxy_a_fragment(self):
        self.upload_split(recipients=[])

        response = self.api("dave").post("/api/pre/proxy/0/kfrag/", self.kfrag_body(), format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])

    def test_a_forged_fragment_is_refused_by_a_proxy(self):
        self.upload_split(recipients=[])
        secret = client_keystore.load_umbral_secret_key("dave")           # not the owner
        kfrag = pre_sharing.create_kfrags(
            secret, secret.public_key(), services.load_umbral_public_key("dave"), 2, 3)[0]

        response = self.api("alice").post("/api/pre/proxy/0/kfrag/", {
            "file_id": "report.pdf", "recipient": "dave",
            "kfrag_b64": _b64(pre_sharing.kfrag_to_bytes(kfrag))}, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("does not verify", response.data["detail"])

    def test_a_reader_with_too_few_fragments_is_not_listed_as_a_reader(self):
        """Half-shared is not shared: below T fragments nobody can read."""
        self.upload_split(recipients=[])
        self.api("alice").post("/api/pre/proxy/0/kfrag/", self.kfrag_body(), format="json")

        listing = self.api("alice").get("/api/files/").data[0]

        self.assertEqual(listing["recipients"], [])
        self.assertEqual(listing["grants"], 1)
        self.assertIsNone(self.read("dave"))

    def test_the_single_proxy_endpoints_refuse_nothing_they_used_to_accept(self):
        """1-of-1 is unchanged: one kfrag, one endpoint, cfrag with the file."""
        result = owner_client.upload("pre", "single.pdf", "alice", CONTENT, ["bob"],
                                     transport=self.transport)

        self.assertEqual((result["threshold"], result["shares"]), (1, 1))
        self.assertEqual(len(self.posted("/pre/share/")), 1)
        self.assertIn("cfrag_b64", self.api("bob").get("/api/pre/file/single.pdf/").data)
        self.assertEqual(self.read("bob", "single.pdf"), CONTENT)


class OtherSplitsTests(ThresholdTestCase):
    """The claim for other choices of T and N."""

    def check(self, threshold, shares):
        file_id = f"{threshold}of{shares}.pdf"
        self.upload_split(file_id, ["bob"], threshold, shares)
        cached = self.api("bob").get(f"/api/pre/file/{file_id}/").data

        def outcome(dishonest):
            """Can a revoked bob still read, with these proxies keeping his kfrag?"""
            PREGrant.objects.filter(file__file_id=file_id).delete()
            owner_client.share(file_id, "alice", "bob", transport=self.transport)
            with override_settings(PRE_DISHONEST_PROXIES=dishonest):
                owner_client.revoke(file_id, "alice", "bob", transport=self.transport)
            api = self.api("bob")
            cfrags = []
            for proxy_id in range(shares):
                response = api.get(f"/api/pre/proxy/{proxy_id}/cfrag/{file_id}/")
                if response.status_code == 200:
                    cfrags.append(pre_sharing.cfrag_from_bytes(
                        base64.b64decode(response.data["cfrag_b64"])))
            return self.cached_decrypt("bob", cached, cfrags)

        self.assertIsNone(outcome(list(range(threshold - 1))),
                          f"{threshold - 1} dishonest proxies must not defeat a {threshold}-of-{shares}")
        self.assertEqual(outcome(list(range(threshold))), CONTENT,
                         f"{threshold} dishonest proxies do defeat a {threshold}-of-{shares}")

    def test_three_of_five(self):
        self.check(3, 5)

    def test_two_of_two(self):
        self.check(2, 2)

    def test_five_of_five(self):
        self.check(5, 5)
