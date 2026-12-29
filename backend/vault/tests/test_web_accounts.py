"""
What the web app adds to the API: an account whose private keys are stored on
the server ENCRYPTED IN THE BROWSER under the user's password.

  * POST /api/users/ may carry a `key_bundle`;
  * GET  /api/users/<name>/key-bundle/   hands it back (open: needed before login);
  * PUT  /api/account/                   replaces it (password change);
  * POST /api/auth/logout/               discards a token, or all of them.

The server never opens a bundle.  These tests check that it stores exactly
what it was given, refuses anything that is not an encrypted bundle, and lets
only the owner replace one.
"""

import base64

import owner_client
from rest_framework.test import APIClient
from vault.models import AuthToken, UserAccount

from .base import VaultAPITestCase


def bundle(marker=b"ciphertext", iterations=600_000):
    b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    return {"v": 1, "kdf": "PBKDF2-SHA256", "iterations": iterations,
            "salt_b64": b64(b"s" * 16), "iv_b64": b64(b"i" * 12), "ciphertext_b64": b64(marker)}


class KeyBundleTests(VaultAPITestCase):
    def setUp(self):
        super().setUp()
        self.register("alice", "bob")

    def put(self, username, value):
        return self.api(username).put("/api/account/", {"key_bundle": value}, format="json")

    def test_a_stored_bundle_is_returned_unchanged_and_without_login(self):
        self.assertEqual(self.put("alice", bundle()).status_code, 200)
        response = self.client.get("/api/users/alice/key-bundle/")   # anonymous
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["key_bundle"], bundle())

    def test_a_user_without_a_bundle_answers_404(self):
        self.assertEqual(self.client.get("/api/users/bob/key-bundle/").status_code, 404)
        self.assertEqual(self.client.get("/api/users/nobody/key-bundle/").status_code, 404)

    def test_replacing_a_bundle_needs_a_login_and_changes_only_the_callers(self):
        self.assertEqual(
            self.client.put("/api/account/", {"key_bundle": bundle()}, format="json").status_code, 401)
        self.put("alice", bundle(b"alice-1"))
        self.put("bob", bundle(b"bob-1"))
        self.put("alice", bundle(b"alice-2"))
        self.assertEqual(self.client.get("/api/users/alice/key-bundle/").data["key_bundle"],
                         bundle(b"alice-2"))
        self.assertEqual(self.client.get("/api/users/bob/key-bundle/").data["key_bundle"],
                         bundle(b"bob-1"))

    def test_things_that_are_not_an_encrypted_bundle_are_refused(self):
        weak = bundle(iterations=1000)
        extra = dict(bundle(), rsa_private_key_pem="x")
        missing = {k: v for k, v in bundle().items() if k != "iv_b64"}
        not_b64 = dict(bundle(), salt_b64="not base64!")
        in_the_clear = dict(bundle(), kdf="-----BEGIN PRIVATE KEY-----")
        for bad in (weak, extra, missing, not_b64, in_the_clear, "a string", ["a", "list"]):
            with self.subTest(bad=bad):
                self.assertEqual(self.put("alice", bad).status_code, 400)
        self.assertEqual(UserAccount.objects.get(username="alice").key_bundle, "")

    def test_registration_can_carry_a_bundle_and_a_bad_one_registers_nobody(self):
        keys = self.client.get("/api/users/alice/public-key/").data
        body = {"public_key_pem": keys["public_key_pem"],
                "umbral_public_key_b64": keys["umbral_public_key_b64"]}

        bad = self.client.post("/api/users/", dict(body, username="carol",
                                                   key_bundle=bundle(iterations=5)), format="json")
        self.assertEqual(bad.status_code, 400)
        self.assertFalse(UserAccount.objects.filter(username="carol").exists())

        good = self.client.post("/api/users/", dict(body, username="carol",
                                                    key_bundle=bundle(b"carol")), format="json")
        self.assertEqual(good.status_code, 201)
        self.assertNotIn("key_bundle", good.data)
        self.assertEqual(self.client.get("/api/users/carol/key-bundle/").data["key_bundle"],
                         bundle(b"carol"))


class AccountAndLogoutTests(VaultAPITestCase):
    def setUp(self):
        super().setUp()
        self.register("alice", "bob")

    def test_account_reports_the_caller(self):
        response = self.api("alice").get("/api/account/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["username"], "alice")
        self.assertFalse(response.data["has_key_bundle"])
        self.assertEqual(self.client.get("/api/account/").status_code, 401)

    def test_logout_discards_that_token_only(self):
        first = self.api("alice")
        # A second, separate login -- as from another browser.
        second = APIClient()
        second.credentials(
            HTTP_AUTHORIZATION=f"Token {owner_client.login(self.transport, 'alice')}")
        self.assertEqual(first.post("/api/auth/logout/", {}, format="json").status_code, 204)
        self.assertEqual(first.get("/api/account/").status_code, 401)
        self.assertEqual(second.get("/api/account/").status_code, 200)

    def test_logout_everywhere_discards_all_of_the_callers_tokens_and_nobody_elses(self):
        alice, bob = self.api("alice"), self.api("bob")
        self.assertEqual(
            alice.post("/api/auth/logout/", {"everywhere": True}, format="json").status_code, 204)
        self.assertFalse(AuthToken.objects.filter(user_id="alice").exists())
        self.assertEqual(alice.get("/api/account/").status_code, 401)
        self.assertEqual(bob.get("/api/account/").status_code, 200)


class FileSizeTests(VaultAPITestCase):
    def test_file_metadata_reports_the_ciphertext_size(self):
        self.register("alice", "bob")
        self.upload("naive", "a.txt", "alice", ["bob"])
        data = self.api("alice").get("/api/files/a.txt/").data
        self.assertGreater(data["size"], 0)
