"""
Unit tests for pre_sharing.py -- the proxy re-encryption mechanism.

Mirrors the scenario in pre_sharing.py's __main__ demo, at the module level
(no Django, no HTTP): share with three people -> everyone reads -> revoke bob
-> bob denied, carol and dave unaffected.

The tests that matter most here are the ones pinning down the two claims that
make PRE worth having:

  * test_revoke_performs_zero_cryptographic_operations
  * test_proxy_never_receives_a_private_key_or_the_dek

Run with:   python -m unittest test_pre_sharing -v
"""

import inspect
import unittest
from unittest import mock

import umbral_pre

import pre_sharing as pre
from file_crypto import decrypt_file, encrypt_file, generate_dek

CONTENT = b"Quarterly financial report - confidential."


class PREBaseTestCase(unittest.TestCase):
    """A file encrypted with a DEK, whose DEK is sealed under the owner's key."""

    def setUp(self):
        self.dek = generate_dek()
        self.blob = encrypt_file(CONTENT, self.dek)

        self.owner_sk, self.owner_pk = pre.generate_owner_keypair()
        self.capsule, self.dek_ciphertext = pre.encrypt_dek_for_owner(self.dek, self.owner_pk)

        # Three recipients, each with their own Umbral keypair.
        self.people = {}
        for name in ["bob", "carol", "dave"]:
            self.people[name] = pre.generate_recipient_keypair()

        # The server's store: recipient -> kfrag. This is the only thing
        # revocation ever touches.
        self.grants = {}

    def share_with(self, name):
        _, pk = self.people[name]
        self.grants[name] = pre.create_kfrags(self.owner_sk, self.owner_pk, pk)[0]

    def read_as(self, name):
        """The full recipient flow; returns plaintext or None if denied."""
        sk, pk = self.people[name]
        kfrag = self.grants.get(name)
        if kfrag is None:
            return None
        cfrag = pre.server_reencrypt(self.capsule, kfrag, verifying_pk=self.owner_pk,
                                     delegating_pk=self.owner_pk, receiving_pk=pk)
        dek = pre.recipient_decrypt(self.capsule, [cfrag], self.dek_ciphertext, sk, self.owner_pk)
        return decrypt_file(self.blob, dek)


class KeypairTests(PREBaseTestCase):

    def test_keypairs_are_distinct(self):
        sk1, pk1 = pre.generate_owner_keypair()
        sk2, pk2 = pre.generate_recipient_keypair()
        self.assertNotEqual(pre.public_key_to_bytes(pk1), pre.public_key_to_bytes(pk2))

    def test_owner_can_open_their_own_capsule_without_any_proxy(self):
        recovered = pre.owner_decrypt(self.capsule, self.dek_ciphertext, self.owner_sk)
        self.assertEqual(recovered, self.dek)

    def test_a_stranger_cannot_open_the_capsule(self):
        stranger_sk, _ = pre.generate_recipient_keypair()
        with self.assertRaises(Exception):
            pre.owner_decrypt(self.capsule, self.dek_ciphertext, stranger_sk)


class SharingTests(PREBaseTestCase):

    def test_shared_recipient_recovers_the_dek_and_reads_the_file(self):
        self.share_with("bob")
        self.assertEqual(self.read_as("bob"), CONTENT)

    def test_unshared_recipient_is_denied(self):
        self.share_with("bob")
        self.assertIsNone(self.read_as("carol"))

    def test_everyone_shared_with_can_read(self):
        for name in ["bob", "carol", "dave"]:
            self.share_with(name)
        for name in ["bob", "carol", "dave"]:
            self.assertEqual(self.read_as(name), CONTENT, name)

    def test_a_kfrag_alone_does_not_reveal_the_dek(self):
        """A kfrag is a transformation key, not a decryption key."""
        self.share_with("bob")
        kfrag_bytes = pre.kfrag_to_bytes(self.grants["bob"])
        self.assertNotIn(self.dek, kfrag_bytes)
        self.assertNotIn(self.dek, pre.capsule_to_bytes(self.capsule))
        self.assertNotIn(self.dek, self.dek_ciphertext)

    def test_a_cfrag_for_one_recipient_is_useless_to_another(self):
        self.share_with("bob")
        self.share_with("carol")
        bob_sk, bob_pk = self.people["bob"]
        carol_sk, _ = self.people["carol"]

        cfrag_for_bob = pre.server_reencrypt(self.capsule, self.grants["bob"],
                                             verifying_pk=self.owner_pk,
                                             delegating_pk=self.owner_pk, receiving_pk=bob_pk)
        with self.assertRaises(Exception):
            pre.recipient_decrypt(self.capsule, [cfrag_for_bob], self.dek_ciphertext,
                                  carol_sk, self.owner_pk)

    def test_cfrag_verification_rejects_a_kfrag_for_the_wrong_recipient(self):
        self.share_with("bob")
        _, carol_pk = self.people["carol"]
        with self.assertRaises(pre.VerificationError):
            # The proxy is told this kfrag is for carol; the signature says bob.
            pre.server_reencrypt(self.capsule, pre.kfrag_from_bytes(
                pre.kfrag_to_bytes(self.grants["bob"])),
                verifying_pk=self.owner_pk, delegating_pk=self.owner_pk,
                receiving_pk=carol_pk)


class RevocationTests(PREBaseTestCase):
    """The point of the whole mechanism."""

    def setUp(self):
        super().setUp()
        for name in ["bob", "carol", "dave"]:
            self.share_with(name)

    def test_full_revocation_flow(self):
        for name in ["bob", "carol", "dave"]:
            self.assertEqual(self.read_as(name), CONTENT)

        self.assertTrue(pre.revoke(self.grants, "bob"))

        self.assertIsNone(self.read_as("bob"))
        self.assertEqual(self.read_as("carol"), CONTENT)
        self.assertEqual(self.read_as("dave"), CONTENT)

    def test_revocation_touches_nothing_belonging_to_other_recipients(self):
        before = {name: pre.kfrag_to_bytes(kf) for name, kf in self.grants.items()}
        blob_before = self.blob
        capsule_before = pre.capsule_to_bytes(self.capsule)
        dek_ct_before = self.dek_ciphertext

        pre.revoke(self.grants, "bob")

        # Everyone else's kfrag is byte-for-byte identical.
        for name in ["carol", "dave"]:
            self.assertEqual(pre.kfrag_to_bytes(self.grants[name]), before[name], name)
        # And so are the file, the capsule and the encrypted DEK.
        self.assertIs(self.blob, blob_before)
        self.assertEqual(pre.capsule_to_bytes(self.capsule), capsule_before)
        self.assertEqual(self.dek_ciphertext, dek_ct_before)

    def test_revoking_someone_without_access_returns_false(self):
        self.assertFalse(pre.revoke(self.grants, "mallory"))

    def test_revoking_twice_returns_false_the_second_time(self):
        self.assertTrue(pre.revoke(self.grants, "bob"))
        self.assertFalse(pre.revoke(self.grants, "bob"))

    def test_revoke_performs_zero_cryptographic_operations(self):
        """The efficiency claim, enforced rather than asserted in prose.

        Every cryptographic entry point the mechanism could possibly use is
        patched to explode. If revoke() is secretly re-encrypting or re-wrapping
        anything, one of these fires.
        """
        targets = [
            (umbral_pre, "encrypt"),
            (umbral_pre, "generate_kfrags"),
            (umbral_pre, "reencrypt"),
            (umbral_pre, "decrypt_reencrypted"),
            (umbral_pre, "decrypt_original"),
            (pre, "encrypt_dek_for_owner"),
            (pre, "create_kfrags"),
            (pre, "server_reencrypt"),
            (pre, "recipient_decrypt"),
        ]
        import file_crypto
        targets += [(file_crypto, "generate_dek"),
                    (file_crypto, "encrypt_file"),
                    (file_crypto, "decrypt_file")]

        spies = []
        with mock.patch.object(umbral_pre.SecretKey, "random",
                               side_effect=AssertionError("revoke generated a key!")):
            stack = []
            try:
                for module, name in targets:
                    patcher = mock.patch.object(
                        module, name,
                        side_effect=AssertionError(f"revoke() called {module.__name__}.{name}"))
                    spies.append((f"{module.__name__}.{name}", patcher.start()))
                    stack.append(patcher)

                self.assertTrue(pre.revoke(self.grants, "bob"))
            finally:
                for patcher in reversed(stack):
                    patcher.stop()

        for label, spy in spies:
            self.assertEqual(spy.call_count, 0, f"revoke() called {label}")

        # And it really did revoke.
        self.assertNotIn("bob", self.grants)
        self.assertIsNone(self.read_as("bob"))

    def test_revoke_is_a_single_dict_deletion(self):
        """O(1): the cost does not depend on how many people remain."""
        source = inspect.getsource(pre.revoke)
        body = source.split('"""')[-1]
        self.assertIn("pop", body)
        for forbidden in ["encrypt", "decrypt", "reencrypt", "generate_dek", "kfrag("]:
            self.assertNotIn(forbidden, body, f"revoke() body mentions {forbidden}")


class ProxyTrustTests(PREBaseTestCase):
    """Pin down exactly what the proxy can and cannot see."""

    def test_proxy_never_receives_a_private_key_or_the_dek(self):
        signature = inspect.signature(pre.server_reencrypt)
        params = list(signature.parameters)

        # Positional inputs are the capsule and the kfrag -- nothing else.
        self.assertEqual(params[:2], ["capsule", "kfrag"])
        # Every remaining parameter is a PUBLIC key, by name.
        for name in params[2:]:
            self.assertTrue(name.endswith("_pk"), f"unexpected proxy parameter {name!r}")
        # No parameter can carry a secret or a plaintext.
        for name in params:
            for forbidden in ["sk", "secret", "priv", "dek", "plaintext"]:
                self.assertNotIn(forbidden, name.lower())

    def test_proxy_cannot_decrypt_what_it_re_encrypts(self):
        """The proxy holds capsule + kfrag + cfrag and still cannot get the DEK."""
        self.share_with("bob")
        _, bob_pk = self.people["bob"]
        cfrag = pre.server_reencrypt(self.capsule, self.grants["bob"],
                                     verifying_pk=self.owner_pk,
                                     delegating_pk=self.owner_pk, receiving_pk=bob_pk)

        # Everything the server has, serialized. The DEK is in none of it.
        proxy_view = (pre.capsule_to_bytes(self.capsule)
                      + pre.kfrag_to_bytes(self.grants["bob"])
                      + pre.cfrag_to_bytes(cfrag)
                      + self.dek_ciphertext)
        self.assertNotIn(self.dek, proxy_view)

        # And it cannot run the recipient's step: it has no recipient secret key.
        stranger_sk, _ = pre.generate_recipient_keypair()
        with self.assertRaises(Exception):
            pre.recipient_decrypt(self.capsule, [cfrag], self.dek_ciphertext,
                                  stranger_sk, self.owner_pk)


if __name__ == "__main__":
    unittest.main(verbosity=2)
