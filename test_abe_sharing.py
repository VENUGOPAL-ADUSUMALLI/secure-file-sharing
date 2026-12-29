"""
Unit tests for abe_sharing.py and abe_policy.py -- ABE on its own.

No Django, no HTTP.  The policy tests always run; the cryptographic ones are
skipped where charm-crypto is not installed (see SETUP.md).

Run with:  python -m unittest test_abe_sharing -v
"""

import unittest

import abe_policy
import abe_sharing
from file_crypto import decrypt_file, encrypt_file, generate_dek

needs_charm = unittest.skipUnless(abe_sharing.AVAILABLE, abe_sharing.INSTALL_HINT)

TABLE = {
    "finance": {"id": 1, "version": 1},
    "manager": {"id": 2, "version": 1},
    "auditor": {"id": 3, "version": 1},
}
POLICY = "finance and (manager or auditor)"


class PolicyTests(unittest.TestCase):
    """Pure bookkeeping -- runs everywhere, charm or not."""

    def test_names_are_compiled_to_versioned_tokens(self):
        self.assertEqual(abe_policy.compile_policy(POLICY, TABLE), "A1V1 and (A2V1 or A3V1)")

    def test_a_new_version_changes_the_token(self):
        bumped = dict(TABLE, finance={"id": 1, "version": 2})

        self.assertEqual(abe_policy.compile_policy("finance", bumped), "A1V2")

    def test_attributes_in_lists_each_name_once(self):
        self.assertEqual(abe_policy.attributes_in("a and (b or a) and c"), ["a", "b", "c"])

    def test_satisfies_is_plain_boolean_logic(self):
        self.assertTrue(abe_policy.satisfies(POLICY, ["finance", "auditor"]))
        self.assertTrue(abe_policy.satisfies(POLICY, ["finance", "manager", "auditor"]))
        self.assertFalse(abe_policy.satisfies(POLICY, ["finance"]))
        self.assertFalse(abe_policy.satisfies(POLICY, ["manager", "auditor"]))
        self.assertFalse(abe_policy.satisfies(POLICY, []))

    def test_an_unknown_attribute_is_refused(self):
        with self.assertRaises(abe_policy.PolicyError):
            abe_policy.compile_policy("finance and intern", TABLE)

    def test_malformed_policies_are_refused(self):
        for bad in ["", "finance and", "(finance", "finance manager", "and", "a; b", "a & b"]:
            with self.subTest(policy=bad):
                with self.assertRaises(abe_policy.PolicyError):
                    abe_policy.compile_policy(bad, {"finance": TABLE["finance"],
                                                    "manager": TABLE["manager"],
                                                    "a": TABLE["auditor"], "b": TABLE["auditor"]})

    def test_and_or_are_not_attribute_names(self):
        self.assertFalse(abe_policy.valid_name("and"))
        self.assertFalse(abe_policy.valid_name("2fast"))
        self.assertTrue(abe_policy.valid_name("readers.report-2.pdf"))


@needs_charm
class ABETests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.public, cls.master = abe_sharing.setup()

    def key(self, names, table=TABLE):
        return abe_sharing.issue_user_key(
            self.public, self.master, abe_policy.tokens_for(names, table))

    def seal(self, dek, policy=POLICY, table=TABLE):
        return abe_sharing.seal_dek(self.public, dek, abe_policy.compile_policy(policy, table))

    def test_a_satisfying_key_opens_the_dek(self):
        dek = generate_dek()
        sealed = self.seal(dek)

        self.assertEqual(abe_sharing.open_dek(self.public, self.key(["finance", "manager"]), sealed), dek)
        self.assertEqual(abe_sharing.open_dek(self.public, self.key(["finance", "auditor"]), sealed), dek)

    def test_a_key_that_does_not_satisfy_the_policy_opens_nothing(self):
        sealed = self.seal(generate_dek())

        for held in [["finance"], ["manager"], ["manager", "auditor"]]:
            with self.subTest(held=held):
                self.assertIsNone(abe_sharing.open_dek(self.public, self.key(held), sealed))

    def test_the_full_round_trip_decrypts_the_file(self):
        content = b"Quarterly financial report - confidential."
        dek = generate_dek()
        blob, sealed = encrypt_file(content, dek), self.seal(dek)

        recovered = abe_sharing.open_dek(self.public, self.key(["finance", "manager"]), sealed)

        self.assertEqual(decrypt_file(blob, recovered), content)

    def test_one_ciphertext_serves_someone_given_the_attributes_later(self):
        """Sharing costs nothing per file: the newcomer just needs a key."""
        sealed = self.seal(generate_dek())             # sealed BEFORE the key exists

        late_key = self.key(["finance", "manager"])

        self.assertIsNotNone(abe_sharing.open_dek(self.public, late_key, sealed))

    def test_sealing_needs_only_the_public_parameters(self):
        sealed = abe_sharing.seal_dek(self.public, generate_dek(),
                                      abe_policy.compile_policy("finance", TABLE))

        self.assertIsNotNone(abe_sharing.open_dek(self.public, self.key(["finance"]), sealed))

    def test_two_users_cannot_pool_their_attributes(self):
        """alice has finance, bob has manager; neither satisfies the AND, and
        neither key opens the DEK.  (Keys are bound to their holder, so there
        is no way to merge them either.)"""
        sealed = self.seal(generate_dek(), "finance and manager")

        self.assertIsNone(abe_sharing.open_dek(self.public, self.key(["finance"]), sealed))
        self.assertIsNone(abe_sharing.open_dek(self.public, self.key(["manager"]), sealed))

    def test_every_key_is_different_even_for_the_same_attributes(self):
        self.assertNotEqual(self.key(["finance"]), self.key(["finance"]))

    def test_a_key_from_another_authority_opens_nothing(self):
        other_public, other_master = abe_sharing.setup()
        foreign = abe_sharing.issue_user_key(
            other_public, other_master, abe_policy.tokens_for(["finance", "manager"], TABLE))
        sealed = self.seal(generate_dek())

        self.assertIsNone(abe_sharing.open_dek(self.public, foreign, sealed))

    def test_the_sealed_dek_does_not_contain_the_dek(self):
        dek = generate_dek()

        self.assertNotIn(dek, self.seal(dek))

    def test_revocation_by_version_locks_out_the_old_key(self):
        """The heart of ABE revocation here: bump the version, re-seal."""
        old_key = self.key(["finance", "manager"])
        new_table = dict(TABLE, finance={"id": 1, "version": 2})

        new_dek = generate_dek()
        resealed = self.seal(new_dek, table=new_table)

        self.assertIsNone(abe_sharing.open_dek(self.public, old_key, resealed),
                          "a key for finance v1 must not open a file sealed for finance v2")
        reissued = self.key(["finance", "manager"], new_table)
        self.assertEqual(abe_sharing.open_dek(self.public, reissued, resealed), new_dek)

    def test_a_reissued_key_does_not_open_what_was_sealed_before(self):
        """...which is why affected files are re-encrypted, not just re-keyed."""
        sealed_v1 = self.seal(generate_dek())
        new_table = dict(TABLE, finance={"id": 1, "version": 2})

        self.assertIsNone(abe_sharing.open_dek(
            self.public, self.key(["finance", "manager"], new_table), sealed_v1))

    def test_bumping_one_attribute_leaves_the_others_alone(self):
        key = self.key(["manager"])
        new_table = dict(TABLE, finance={"id": 1, "version": 2})

        sealed = self.seal(generate_dek(), "manager", new_table)

        self.assertIsNotNone(abe_sharing.open_dek(self.public, key, sealed))

    def test_the_ciphertext_grows_with_the_policy_not_the_audience(self):
        dek = generate_dek()

        one = len(self.seal(dek, "finance"))
        three = len(self.seal(dek, "finance and manager and auditor"))

        self.assertGreater(three, one)

    def test_garbage_does_not_crash_open(self):
        self.assertIsNone(abe_sharing.open_dek(self.public, self.key(["finance"]), b"\x00" * 40))


@needs_charm
class SealForTests(unittest.TestCase):
    """Delivering an attribute key to its user, under their RSA public key."""

    def test_only_the_intended_user_can_open_it(self):
        from users import User

        alice, bob = User("alice"), User("bob")
        public, master = abe_sharing.setup()
        key = abe_sharing.issue_user_key(public, master, ["A1V1"])

        sealed = abe_sharing.seal_for(alice.wrap_key, key)

        self.assertEqual(abe_sharing.open_sealed(alice.unwrap_key, sealed), key)
        self.assertNotIn(key[:32], sealed)
        with self.assertRaises(Exception):
            abe_sharing.open_sealed(bob.unwrap_key, sealed)


if __name__ == "__main__":
    unittest.main()
