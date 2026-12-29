"""
HTTP tests for the proxy re-encryption mechanism.

Mirrors the scenario in pre_sharing.py's __main__ demo, driven through real
requests: upload -> share with three people -> everyone reads -> revoke bob ->
bob denied, carol and dave completely unaffected.

As with the other two mechanisms, downloads go through the client script
(pre_recipient_client.py), so the server never returns plaintext. The tests
that carry the most weight here are:

  * test_revoke_performs_zero_crypto_operations   -- the O(1) claim, enforced
  * test_revoke_changes_nothing_except_one_row    -- byte-for-byte
  * test_server_never_receives_or_returns_plaintext_or_dek
"""

import base64
from pathlib import Path
from unittest import mock

import umbral_pre
from django.core.files.uploadedfile import SimpleUploadedFile

import client_keystore
import file_crypto
import pre_sharing
from vault import services
from vault.models import File, PREFile, PREGrant

from .base import CONTENT, VaultAPITestCase

RECIPIENTS = ["bob", "carol", "dave"]


class PREAPITestCase(VaultAPITestCase):
    """Shared setup: an owner, three recipients, one PRE file."""

    def setUp(self):
        super().setUp()
        self.register("alice", *RECIPIENTS)

    def pre_download(self, file_id, username):
        """THE PRIMARY READ PATH for PRE: pre_recipient_client.py, local decrypt."""
        import pre_recipient_client

        return pre_recipient_client.download(file_id, username, transport=self.transport)

    def share(self, file_id, recipient, owner="alice"):
        """Share through owner_client.share_pre(): the kfrag is minted locally."""
        return super().share("pre", file_id, recipient, owner=owner)

    def pre_revoke(self, file_id, username, owner="alice"):
        """One request, sent as `owner`. The body names only who loses access."""
        return self.api(owner).post(
            "/api/pre/revoke/",
            {"file_id": file_id, "revoke": username},
            format="json",
        )

    def assertPRECanRead(self, file_id, username):
        self.assertEqual(self.pre_download(file_id, username), CONTENT,
                         f"{username} should be able to read {file_id}")

    def assertPREDenied(self, file_id, username):
        self.assertIsNone(self.pre_download(file_id, username),
                          f"{username} should be denied {file_id}")


class PREUploadTests(PREAPITestCase):

    def test_upload_seals_the_dek_in_exactly_one_capsule(self):
        response = self.upload("pre", "report.pdf", "alice", [])

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data["mechanism"], File.PRE)
        # One capsule for the file, regardless of how many people get access.
        self.assertEqual(PREFile.objects.count(), 1)
        # No wrapped keys at all -- that is the naive mechanism's shape.
        self.assertEqual(response.data["recipients"], [])
        self.assertEqual(response.data["grants"], 0)

    def test_stored_blob_is_ciphertext_and_the_capsule_hides_the_dek(self):
        response = self.upload("pre", "report.pdf", "alice", [])

        blob = (Path(self.media_root) / response.data["storage_path"]).read_bytes()
        self.assertNotIn(b"confidential", blob)

        state = PREFile.objects.get()
        self.assertNotIn(b"confidential", bytes(state.dek_ciphertext))
        self.assertNotIn(b"confidential", bytes(state.capsule))

    def test_owner_can_read_their_own_file_without_any_kfrag(self):
        self.upload("pre", "report.pdf", "alice", [])

        self.assertEqual(PREGrant.objects.count(), 0)
        self.assertPRECanRead("report.pdf", "alice")

    def test_upload_can_share_immediately_as_a_convenience(self):
        response = self.upload("pre", "report.pdf", "alice", RECIPIENTS)

        self.assertEqual(response.data["recipients"], sorted(RECIPIENTS))
        self.assertEqual(PREGrant.objects.count(), 3)


class PRESharingTests(PREAPITestCase):

    def setUp(self):
        super().setUp()
        self.upload("pre", "report.pdf", "alice", [])

    def test_sharing_stores_one_kfrag_and_grants_access(self):
        response = self.share("report.pdf", "bob")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(PREGrant.objects.filter(recipient_username="bob").count(), 1)
        self.assertPRECanRead("report.pdf", "bob")

    def test_unshared_user_is_denied(self):
        self.share("report.pdf", "bob")

        self.assertPREDenied("report.pdf", "carol")

    def test_everyone_shared_with_can_read(self):
        for name in RECIPIENTS:
            self.share("report.pdf", name)
        for name in RECIPIENTS:
            self.assertPRECanRead("report.pdf", name)

    def test_sharing_re_encrypts_nothing(self):
        """Adding a recipient is purely additive -- the key part of PRE."""
        file = File.objects.get(file_id="report.pdf")
        blob_before = (Path(self.media_root) / file.storage_path).read_bytes()
        state_before = PREFile.objects.get()
        capsule_before = bytes(state_before.capsule)
        dek_ct_before = bytes(state_before.dek_ciphertext)

        for name in RECIPIENTS:
            self.share("report.pdf", name)

        state_after = PREFile.objects.get()
        self.assertEqual((Path(self.media_root) / file.storage_path).read_bytes(), blob_before)
        self.assertEqual(bytes(state_after.capsule), capsule_before)
        self.assertEqual(bytes(state_after.dek_ciphertext), dek_ct_before)

    def test_cannot_share_twice_with_the_same_person(self):
        self.assertEqual(self.share("report.pdf", "bob").status_code, 201)
        response = self.share("report.pdf", "bob")

        self.assertEqual(response.status_code, 400)
        self.assertIn("already has access", response.data["detail"])

    def test_only_the_owner_can_share(self):
        response = self.share("report.pdf", "carol", owner="bob")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])

    def test_sharing_with_an_unregistered_user_is_rejected(self):
        response = self.share("report.pdf", "mallory")

        self.assertEqual(response.status_code, 400)
        self.assertIn("mallory", response.data["detail"])

    def test_wrong_mechanism_endpoint_is_rejected(self):
        self.upload("naive", "naive.pdf", "alice", ["alice"])
        response = self.share("naive.pdf", "bob")

        self.assertEqual(response.status_code, 400)
        self.assertIn("naive", response.data["detail"])


class PRERevocationTests(PREAPITestCase):
    """The reason this mechanism exists."""

    def setUp(self):
        super().setUp()
        self.upload("pre", "report.pdf", "alice", RECIPIENTS)
        self.file = File.objects.get(file_id="report.pdf")

    def test_full_revocation_flow(self):
        for name in RECIPIENTS:
            self.assertPRECanRead("report.pdf", name)

        response = self.pre_revoke("report.pdf", "bob")
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response.data["revoked"], "bob")
        self.assertEqual(response.data["recipients"], ["carol", "dave"])

        self.assertPREDenied("report.pdf", "bob")
        self.assertPRECanRead("report.pdf", "carol")
        self.assertPRECanRead("report.pdf", "dave")
        self.assertPRECanRead("report.pdf", "alice")

    def test_revocation_deletes_exactly_one_row(self):
        self.assertEqual(PREGrant.objects.count(), 3)
        self.pre_revoke("report.pdf", "bob")

        self.assertEqual(PREGrant.objects.count(), 2)
        self.assertFalse(PREGrant.objects.filter(recipient_username="bob").exists())

    def test_revoke_changes_nothing_except_one_row(self):
        """Byte-for-byte: no re-encryption, no new DEK, no rewrapping."""
        blob_before = (Path(self.media_root) / self.file.storage_path).read_bytes()
        state_before = PREFile.objects.get()
        capsule_before = bytes(state_before.capsule)
        dek_ct_before = bytes(state_before.dek_ciphertext)
        others_before = {
            g.recipient_username: bytes(g.kfrag)
            for g in PREGrant.objects.exclude(recipient_username="bob")
        }

        self.pre_revoke("report.pdf", "bob")

        self.assertEqual((Path(self.media_root) / self.file.storage_path).read_bytes(),
                         blob_before, "the file must NOT be re-encrypted")
        state_after = PREFile.objects.get()
        self.assertEqual(bytes(state_after.capsule), capsule_before, "capsule must not change")
        self.assertEqual(bytes(state_after.dek_ciphertext), dek_ct_before, "DEK must not change")
        for name, kfrag in others_before.items():
            self.assertEqual(bytes(PREGrant.objects.get(recipient_username=name).kfrag),
                             kfrag, f"{name}'s kfrag must be untouched")

    def test_revoke_performs_zero_crypto_operations(self):
        """The O(1) claim, enforced rather than asserted in prose.

        Every cryptographic entry point the backend could reach is patched to
        raise. If the revoke endpoint is secretly re-encrypting or re-wrapping
        anything, one of them fires and this test fails.
        """
        targets = [
            (umbral_pre, "encrypt"), (umbral_pre, "generate_kfrags"),
            (umbral_pre, "reencrypt"), (umbral_pre, "decrypt_reencrypted"),
            (umbral_pre, "decrypt_original"),
            (pre_sharing, "encrypt_dek_for_owner"), (pre_sharing, "create_kfrags"),
            (pre_sharing, "server_reencrypt"), (pre_sharing, "recipient_decrypt"),
            (file_crypto, "generate_dek"), (file_crypto, "encrypt_file"),
            (file_crypto, "decrypt_file"),
        ]

        patchers, spies = [], []
        try:
            for module, name in targets:
                label = f"{module.__name__}.{name}"
                patcher = mock.patch.object(
                    module, name, side_effect=AssertionError(f"revoke called {label}"))
                spies.append((label, patcher.start()))
                patchers.append(patcher)

            response = self.pre_revoke("report.pdf", "bob")
        finally:
            for patcher in reversed(patchers):
                patcher.stop()

        self.assertEqual(response.status_code, 200, response.data)
        for label, spy in spies:
            self.assertEqual(spy.call_count, 0, f"revoke() called {label}")

        # It really revoked, and the API says so explicitly.
        self.assertEqual(response.data["crypto_operations"], 0)
        self.assertPREDenied("report.pdf", "bob")

    def test_revoke_cost_does_not_grow_with_group_size(self):
        """One deleted row whether there are 3 recipients or 30."""
        extra = [f"user{i}" for i in range(12)]
        self.register(*extra)
        for name in extra:
            self.share("report.pdf", name)
        self.assertEqual(PREGrant.objects.count(), 15)

        before = PREGrant.objects.count()
        self.pre_revoke("report.pdf", "bob")

        self.assertEqual(PREGrant.objects.count(), before - 1)
        self.assertPREDenied("report.pdf", "bob")
        self.assertPRECanRead("report.pdf", "user0")

    def test_revoking_someone_without_access_is_rejected(self):
        self.register("eve")
        response = self.pre_revoke("report.pdf", "eve")

        self.assertEqual(response.status_code, 400)
        self.assertIn("does not currently have access", response.data["detail"])

    def test_revoking_twice_is_rejected(self):
        self.assertEqual(self.pre_revoke("report.pdf", "bob").status_code, 200)
        self.assertEqual(self.pre_revoke("report.pdf", "bob").status_code, 400)

    def test_only_the_owner_can_revoke(self):
        response = self.pre_revoke("report.pdf", "carol", owner="bob")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])
        self.assertPRECanRead("report.pdf", "carol")

    def test_revoking_one_person_does_not_affect_another_file(self):
        self.upload("pre", "other.pdf", "alice", RECIPIENTS)

        self.pre_revoke("report.pdf", "bob")

        self.assertPREDenied("report.pdf", "bob")
        self.assertPRECanRead("other.pdf", "bob")

    def test_re_sharing_after_revocation_restores_access(self):
        self.pre_revoke("report.pdf", "bob")
        self.assertPREDenied("report.pdf", "bob")

        self.assertEqual(self.share("report.pdf", "bob").status_code, 201)
        self.assertPRECanRead("report.pdf", "bob")


class PREEndToEndEncryptionTests(PREAPITestCase):
    """The proxy must never see a private key, the DEK, or the plaintext."""

    def setUp(self):
        super().setUp()
        self.upload("pre", "report.pdf", "alice", RECIPIENTS)

    def test_server_never_receives_or_returns_plaintext_or_dek(self):
        self.transport.sent.clear()
        self.transport.received.clear()

        plaintext = self.pre_download("report.pdf", "carol")
        self.assertEqual(plaintext, CONTENT, "the client should decrypt it")

        outbound = self.transport.sent_bodies_as_text()
        inbound = self.transport.received_bodies_as_text()

        # Recover the real DEK out-of-band so we can search the wire for it.
        state = PREFile.objects.get()
        dek = pre_sharing.owner_decrypt(
            pre_sharing.capsule_from_bytes(bytes(state.capsule)),
            bytes(state.dek_ciphertext),
            client_keystore.load_umbral_secret_key("alice"),
        )

        for direction, wire in [("client -> server", outbound),
                                ("server -> client", inbound)]:
            self.assertNotIn(CONTENT.decode(), wire, direction)
            self.assertNotIn("confidential", wire, direction)
            self.assertNotIn(base64.b64encode(CONTENT).decode(), wire, direction)
            self.assertNotIn(base64.b64encode(dek).decode(), wire, direction)

        # Read-only: nothing is ever sent back.
        self.assertEqual({method for method, _, _ in self.transport.sent}, {"GET"})

    def test_the_proxy_step_uses_no_private_key(self):
        """Lock down every key loader and cipher, then run the fetch anyway.

        The one thing left unpatched is the proxy re-encryption itself, which
        is the operation under test.
        """
        carol = self.api("carol")   # logged in before the lockdown

        with mock.patch.object(
                client_keystore, "load_umbral_secret_key",
                side_effect=AssertionError("the proxy step loaded a SECRET key!")), \
             mock.patch.object(
                client_keystore, "load_user",
                side_effect=AssertionError("the proxy step loaded a PRIVATE key!")):
            response = carol.get("/api/pre/file/report.pdf/")

        # The server produced a cfrag without touching a single private key.
        self.assertEqual(response.status_code, 200, response.data)
        self.assertIn("cfrag_b64", response.data)

    def test_fetch_returns_only_this_users_cfrag(self):
        import pre_recipient_client

        payload = pre_recipient_client.fetch_own_access(
            "report.pdf", "carol", transport=self.transport)

        self.assertIn("cfrag_b64", payload)
        # No kfrags, no other recipients' material, no recipient list.
        self.assertNotIn("kfrag_b64", payload)
        self.assertNotIn("recipients", payload)
        self.assertNotIn("grants", payload)

    def test_a_revoked_user_gets_403_from_the_fetch(self):
        self.pre_revoke("report.pdf", "bob")

        response = self.api("bob").get("/api/pre/file/report.pdf/")
        self.assertEqual(response.status_code, 403)

    def test_a_cfrag_minted_for_one_user_is_useless_to_another(self):
        carol = self.api("carol").get("/api/pre/file/report.pdf/").data

        capsule = pre_sharing.capsule_from_bytes(base64.b64decode(carol["capsule_b64"]))
        owner_pk = pre_sharing.public_key_from_bytes(
            base64.b64decode(carol["owner_public_key_b64"]))
        cfrag = pre_sharing.cfrag_from_bytes(base64.b64decode(carol["cfrag_b64"]))

        with self.assertRaises(Exception):
            pre_sharing.recipient_decrypt(
                capsule, [cfrag], base64.b64decode(carol["dek_ciphertext_b64"]),
                client_keystore.load_umbral_secret_key("dave"), owner_pk)


class PREMechanismComparisonTests(PREAPITestCase):
    """All three mechanisms side by side."""

    def test_revocation_write_amplification_differs_by_mechanism(self):
        self.register("Alice", "Bob", "Carol")
        self.upload("naive", "naive.pdf", "Alice", ["Alice", "Bob", "Carol"])
        self.upload("pre", "pre.pdf", "alice", RECIPIENTS)

        naive_file = File.objects.get(file_id="naive.pdf")
        pre_file = File.objects.get(file_id="pre.pdf")
        naive_blob = (Path(self.media_root) / naive_file.storage_path).read_bytes()
        pre_blob = (Path(self.media_root) / pre_file.storage_path).read_bytes()

        self.revoke("naive", "naive.pdf", "Bob")
        self.pre_revoke("pre.pdf", "bob")
        naive_file.refresh_from_db()
        pre_file.refresh_from_db()

        # naive: the whole file had to be re-encrypted under a new DEK.
        self.assertNotEqual((Path(self.media_root) / naive_file.storage_path).read_bytes(),
                            naive_blob, "naive revocation re-encrypts the file")
        # PRE: not a single byte of the file changed.
        self.assertEqual((Path(self.media_root) / pre_file.storage_path).read_bytes(),
                         pre_blob, "PRE revocation must not touch the file")


def _b64(raw):
    return base64.b64encode(bytes(raw)).decode()


class PREClientSideUploadTests(PREAPITestCase):
    """Upload is encrypted and sealed by owner_client.py; the server stores it."""

    def recover_dek(self):
        """The real DEK, opened out-of-band with the owner's secret key."""
        state = PREFile.objects.get()
        return pre_sharing.owner_decrypt(
            pre_sharing.capsule_from_bytes(bytes(state.capsule)),
            bytes(state.dek_ciphertext),
            client_keystore.load_umbral_secret_key("alice"),
        )

    def test_upload_never_sends_plaintext_or_the_dek(self):
        response = self.upload("pre", "report.pdf", "alice", RECIPIENTS)

        self.assertEqual(response.status_code, 201, response.data)
        wire = self.assertNoPlaintextOnTheWire()
        self.assertNotIn(_b64(self.recover_dek()), wire)

    def test_upload_body_carries_only_ciphertext_and_the_sealed_dek(self):
        self.upload("pre", "report.pdf", "alice", [])

        uploads = self.posted("/pre/upload/")
        self.assertEqual(len(uploads), 1)
        self.assertEqual(
            set(uploads[0]),
            {"file_id", "blob_b64", "capsule_b64",
             "dek_ciphertext_b64", "owner_public_key_b64"},
        )
        self.assertNotIn(CONTENT, base64.b64decode(uploads[0]["blob_b64"]))

    def test_once_logged_in_an_upload_needs_no_secret_key_even_on_the_client(self):
        """Sealing a DEK for yourself uses only the PUBLIC half of your key.

        Logging in signs a challenge with the secret key; the upload itself
        does not touch it.
        """
        self.transport.act_as("alice")

        with mock.patch.object(
                client_keystore, "load_umbral_secret_key",
                side_effect=AssertionError("an upload loaded a SECRET key!")), \
             mock.patch.object(
                client_keystore, "load_user",
                side_effect=AssertionError("an upload loaded a PRIVATE key!")):
            response = self.upload("pre", "report.pdf", "alice", [])

        self.assertEqual(response.status_code, 201, response.data)

    def test_the_upload_endpoint_loads_no_secret_key_and_runs_no_crypto(self):
        self.upload("pre", "a.pdf", "alice", [])
        body = dict(self.posted("/pre/upload/")[0], file_id="b.pdf")
        alice = self.api("alice")

        with self.server_may_not_touch_keys_or_crypto():
            response = alice.post("/api/pre/upload/", body, format="json")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertServerCannotEncrypt()
        # What it stored is genuinely usable: share it, then read it.
        self.assertEqual(self.share("b.pdf", "bob").status_code, 201)
        self.assertPRECanRead("b.pdf", "bob")

    def test_a_plaintext_file_upload_is_rejected(self):
        response = self.api("alice").post(
            "/api/pre/upload/",
            {"file": SimpleUploadedFile("report.pdf", CONTENT),
             "file_id": "report.pdf"},
            format="multipart",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("blob_b64", response.data)
        self.assertFalse(File.objects.exists())

    def test_an_upload_under_someone_elses_public_key_is_rejected(self):
        """Otherwise bob could plant a file "owned by alice" that only bob opens."""
        self.upload("pre", "a.pdf", "alice", [])
        body = dict(self.posted("/pre/upload/")[0], file_id="b.pdf")
        body["owner_public_key_b64"] = services.umbral_public_key_b64("bob")

        response = self.api("alice").post("/api/pre/upload/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("not the one registered", response.data["detail"])

    def test_an_upload_with_a_garbage_capsule_is_rejected(self):
        self.upload("pre", "a.pdf", "alice", [])
        body = dict(self.posted("/pre/upload/")[0], file_id="b.pdf",
                    capsule_b64=_b64(b"not a capsule"))

        response = self.api("alice").post("/api/pre/upload/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("capsule", response.data["detail"])


class PREClientSideShareTests(PREAPITestCase):
    """The kfrag is minted on the owner's machine; the server verifies and stores."""

    def setUp(self):
        super().setUp()
        self.upload("pre", "report.pdf", "alice", [])

    def kfrag_body(self, owner, recipient, minted_by=None, minted_for=None):
        """A share request whose kfrag was minted by/for whoever we say."""
        sk = client_keystore.load_umbral_secret_key(minted_by or owner)
        pk = services.load_umbral_public_key(minted_for or recipient)
        kfrag = pre_sharing.create_kfrags(sk, sk.public_key(), pk)[0]
        return {"file_id": "report.pdf", "recipient": recipient,
                "kfrag_b64": _b64(pre_sharing.kfrag_to_bytes(kfrag))}

    def test_share_body_is_one_kfrag(self):
        self.share("report.pdf", "bob")

        shares = self.posted("/pre/share/")
        self.assertEqual(len(shares), 1)
        self.assertEqual(set(shares[0]), {"file_id", "recipient", "kfrag_b64"})

    def test_share_never_sends_a_secret_key_or_the_dek(self):
        self.transport.sent.clear()

        self.share("report.pdf", "bob")

        wire = self.assertNoPlaintextOnTheWire()
        secret = pre_sharing.secret_key_to_bytes(client_keystore.load_umbral_secret_key("alice"))
        self.assertNotIn(_b64(secret), wire)

    def test_the_share_endpoint_loads_no_secret_key_and_mints_nothing(self):
        """The owner's job is done by hand; the server may only verify and store."""
        body = self.kfrag_body("alice", "bob")
        alice = self.api("alice")

        with self.server_may_not_touch_keys_or_crypto():
            response = alice.post("/api/pre/share/", body, format="json")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertPRECanRead("report.pdf", "bob")

    def test_a_kfrag_minted_for_someone_else_is_rejected(self):
        body = self.kfrag_body("alice", "bob", minted_for="carol")

        response = self.api("alice").post("/api/pre/share/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("does not verify", response.data["detail"])
        self.assertPREDenied("report.pdf", "bob")

    def test_a_non_owner_cannot_share_even_with_a_valid_looking_kfrag(self):
        """dave, logged in as himself, cannot grant himself access."""
        body = self.kfrag_body("alice", "dave", minted_by="dave")

        response = self.api("dave").post("/api/pre/share/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])
        self.assertPREDenied("report.pdf", "dave")

    def test_a_kfrag_minted_by_someone_else_is_rejected(self):
        """Even sent from the owner's session, a kfrag dave signed is refused."""
        body = self.kfrag_body("alice", "dave", minted_by="dave")

        response = self.api("alice").post("/api/pre/share/", body, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("does not verify", response.data["detail"])
        self.assertPREDenied("report.pdf", "dave")

    def test_a_garbage_kfrag_is_rejected(self):
        response = self.api("alice").post("/api/pre/share/", {
            "file_id": "report.pdf", "recipient": "bob",
            "kfrag_b64": _b64(b"not a kfrag"),
        }, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertFalse(PREGrant.objects.exists())

    def test_owner_client_revoke_reaches_the_kfrag_delete(self):
        """owner_client.revoke() handles a PRE file: one request, no crypto."""
        import owner_client

        self.share("report.pdf", "bob")
        self.transport.sent.clear()

        result = owner_client.revoke("report.pdf", "alice", "bob", transport=self.transport)

        self.assertEqual(result["mechanism"], "pre")
        self.assertEqual(self.posted("/pre/revoke/"),
                         [{"file_id": "report.pdf", "revoke": "bob"}])
        self.assertPREDenied("report.pdf", "bob")
