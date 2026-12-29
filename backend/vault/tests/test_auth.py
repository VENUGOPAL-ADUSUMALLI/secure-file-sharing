"""
Tests for the two things this phase is about:

  1. KEYS LEFT THE SERVER.  Users' private keys are generated and kept on the
     client (client_keystore.py); the server is told public keys only, so its
     database holds nothing that can unwrap a DEK for a naive or PRE file.

  2. IDENTITY IS PROVEN, NOT CLAIMED.  A caller logs in by signing a challenge
     with their own secret key, and every protected endpoint takes "who is
     calling" from the resulting token -- never from a name in the request.
"""

import base64
import json
import os
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.apps import apps
from django.core import serializers
from django.utils import timezone
from rest_framework.test import APIClient

import auth_protocol
import client_keystore
import owner_client
import pre_sharing
from vault import auth, services
from vault.models import AuthToken, LoginChallenge, PREGrant, UserAccount, WrappedKey

from .base import CONTENT, VaultAPITestCase

TREE_MEMBERS = ["alice", "bob", "carol", "dave"]


def _b64(raw):
    return base64.b64encode(bytes(raw)).decode()


class KeysLiveOnTheClientTests(VaultAPITestCase):
    """Registration sends public keys; the database never holds a private one."""

    def database_dump(self):
        """Every row of every vault table, as one string (binary fields base64)."""
        return "".join(
            serializers.serialize("json", model.objects.all())
            for model in apps.get_app_config("vault").get_models()
        )

    def test_registration_sends_public_keys_only(self):
        self.register("Alice")

        bodies = self.posted("/api/users/")
        self.assertEqual(len(bodies), 1)
        self.assertEqual(set(bodies[0]), {"username", "public_key_pem", "umbral_public_key_b64"})
        self.assertIn("BEGIN PUBLIC KEY", bodies[0]["public_key_pem"])
        self.assertNotIn("PRIVATE", self.transport.sent_bodies_as_text())

    def test_the_private_keys_are_in_the_client_keystore(self):
        self.register("Alice")

        key_file = Path(self.keystore) / "Alice.json"
        self.assertTrue(key_file.is_file())
        self.assertIn("PRIVATE KEY", key_file.read_text())

    def test_a_new_key_file_is_readable_by_its_owner_only(self):
        # Created directly, so this exercises client_keystore.create() itself
        # rather than the test suite's reuse of already-generated identities.
        client_keystore.create("Fresh")

        key_file = client_keystore.path_for("Fresh")
        self.assertEqual(key_file.stat().st_mode & 0o777, 0o600)

    def test_a_device_refuses_to_overwrite_an_existing_key(self):
        client_keystore.create("Fresh")
        before = client_keystore.path_for("Fresh").read_text()

        with self.assertRaises(client_keystore.KeystoreError):
            client_keystore.create("Fresh")
        self.assertEqual(client_keystore.path_for("Fresh").read_text(), before)

    def test_a_username_cannot_escape_the_keystore_directory(self):
        path = client_keystore.path_for("../../etc/passwd")

        self.assertEqual(path.parent, Path(self.keystore))

    def test_the_user_table_has_no_private_key_column(self):
        columns = {field.name for field in UserAccount._meta.get_fields()}

        self.assertNotIn("private_key_pem", columns)
        self.assertNotIn("umbral_secret_key", columns)
        self.assertIn("public_key_pem", columns)

    def test_the_database_holds_no_private_key_after_real_use(self):
        """Register, upload, share and revoke under every mechanism, then search
        every table for every user's private key material."""
        self.register("Alice", "Bob", "Carol", *TREE_MEMBERS)
        self.upload("naive", "naive.pdf", "Alice", ["Alice", "Bob"])
        self.share("naive", "naive.pdf", "Carol")
        self.revoke("naive", "naive.pdf", "Bob")
        self.upload("tree", "tree.pdf", "alice", TREE_MEMBERS)
        self.revoke("tree", "tree.pdf", "bob")
        self.upload("pre", "pre.pdf", "alice", ["bob", "carol"])

        dump = self.database_dump()

        self.assertNotIn("PRIVATE KEY", dump)
        for username in ["Alice", "Bob", "Carol", *TREE_MEMBERS]:
            secret = pre_sharing.secret_key_to_bytes(
                client_keystore.load_umbral_secret_key(username))
            self.assertNotIn(_b64(secret), dump, f"{username}'s Umbral secret key is in the DB")

            rsa = client_keystore.load_user(username).private_key
            d = rsa.private_numbers().d
            raw = d.to_bytes((d.bit_length() + 7) // 8, "big")
            self.assertNotIn(_b64(raw)[:64], dump, f"{username}'s RSA private exponent is in the DB")

    def test_the_server_cannot_read_a_file_it_stores(self):
        """With no private key on the server, the only place a naive DEK can be
        unwrapped is a device that holds a recipient's key."""
        self.register("Alice", "Bob")
        self.upload("naive", "report.pdf", "Alice", ["Alice", "Bob"])
        self.assertServerCannotEncrypt()

        # Take away the keystore -- i.e. look at the system as the server sees it.
        for name in ["Alice", "Bob"]:
            client_keystore.delete(name)

        self.assertIsNone(self.download("report.pdf", "Bob"))
        wrapped = bytes(WrappedKey.objects.get(recipient_username="Bob").wrapped_key)
        self.assertNotIn(CONTENT, wrapped)

    def test_registering_a_private_key_by_mistake_is_refused(self):
        self.register("Alice")
        private_pem = json.loads(
            (Path(self.keystore) / "Alice.json").read_text())["rsa_private_key_pem"]

        response = self.client.post("/api/users/", {
            "username": "Mallory",
            "public_key_pem": private_pem,
            "umbral_public_key_b64": client_keystore.public_material("Alice")["umbral_public_key_b64"],
        }, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("PRIVATE", response.data["detail"])
        self.assertFalse(UserAccount.objects.filter(username="Mallory").exists())

    def test_registration_rejects_garbage_keys(self):
        self.register("Alice")
        good = client_keystore.public_material("Alice")

        bad_rsa = self.client.post("/api/users/", {
            "username": "X", "public_key_pem": "not a key",
            "umbral_public_key_b64": good["umbral_public_key_b64"]}, format="json")
        bad_umbral = self.client.post("/api/users/", {
            "username": "X", "public_key_pem": good["public_key_pem"],
            "umbral_public_key_b64": _b64(b"nope")}, format="json")

        self.assertEqual(bad_rsa.status_code, 400)
        self.assertEqual(bad_umbral.status_code, 400)
        self.assertFalse(UserAccount.objects.filter(username="X").exists())

    def test_a_refused_registration_leaves_no_orphan_key_behind(self):
        self.register("Alice")
        other_device = Path(self.keystore) / "other"
        other_device.mkdir()

        # A second device tries to take the same name.
        with mock.patch.dict(os.environ, {client_keystore.KEYSTORE_ENV: str(other_device)}):
            with self.assertRaises(owner_client.OwnerClientError):
                owner_client.register("Alice", transport=self.transport)
            self.assertFalse(client_keystore.exists("Alice"))

    def test_the_key_directory_serves_what_was_registered(self):
        self.register("Alice")

        response = self.client.get("/api/users/Alice/public-key/")

        self.assertEqual(response.status_code, 200)
        public = client_keystore.public_material("Alice")
        self.assertEqual(response.data["public_key_pem"], public["public_key_pem"])
        self.assertEqual(response.data["umbral_public_key_b64"], public["umbral_public_key_b64"])


class LoginTests(VaultAPITestCase):
    """challenge -> signature made with your own key -> token."""

    def setUp(self):
        super().setUp()
        self.register("Alice", "Bob")

    def challenge(self, username):
        return self.client.post("/api/auth/challenge/", {"username": username}, format="json")

    def redeem(self, username, nonce, signed_by=None, signed_as=None):
        secret = client_keystore.load_umbral_secret_key(signed_by or username)
        signature = auth_protocol.sign_login(secret, signed_as or username, nonce)
        return self.client.post("/api/auth/token/", {
            "username": username, "nonce": nonce, "signature_b64": _b64(signature),
        }, format="json")

    def test_a_correct_signature_earns_a_token(self):
        nonce = self.challenge("Alice").data["nonce"]

        response = self.redeem("Alice", nonce)

        self.assertEqual(response.status_code, 200, response.data)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {response.data['token']}")
        self.assertEqual(client.get("/api/files/").status_code, 200)

    def test_login_never_sends_a_secret_key(self):
        self.transport.act_as("Alice")

        wire = self.transport.sent_bodies_as_text()
        secret = pre_sharing.secret_key_to_bytes(client_keystore.load_umbral_secret_key("Alice"))
        self.assertNotIn(_b64(secret), wire)
        self.assertNotIn("PRIVATE", wire)
        self.assertEqual(
            [set(body) for _, _, body in self.transport.auth_sent],
            [{"username"}, {"username", "nonce", "signature_b64"}])

    def test_the_server_verifies_a_login_without_any_private_key(self):
        nonce = self.challenge("Alice").data["nonce"]
        secret = client_keystore.load_umbral_secret_key("Alice")
        body = {"username": "Alice", "nonce": nonce,
                "signature_b64": _b64(auth_protocol.sign_login(secret, "Alice", nonce))}

        with self.server_may_not_touch_keys_or_crypto():
            response = self.client.post("/api/auth/token/", body, format="json")

        self.assertEqual(response.status_code, 200, response.data)

    def test_signing_with_someone_elses_key_is_rejected(self):
        """Bob cannot log in as Alice: he does not hold her key."""
        nonce = self.challenge("Alice").data["nonce"]

        response = self.redeem("Alice", nonce, signed_by="Bob")

        self.assertEqual(response.status_code, 401)
        self.assertIn("does not prove", response.data["detail"])

    def test_a_signature_for_another_name_is_rejected(self):
        """Bob's valid signature over his own name does not log him in as Alice."""
        nonce = self.challenge("Alice").data["nonce"]

        response = self.redeem("Alice", nonce, signed_by="Bob", signed_as="Bob")

        self.assertEqual(response.status_code, 401)

    def test_a_garbage_signature_is_rejected(self):
        nonce = self.challenge("Alice").data["nonce"]

        response = self.client.post("/api/auth/token/", {
            "username": "Alice", "nonce": nonce, "signature_b64": _b64(b"x" * 64),
        }, format="json")

        self.assertEqual(response.status_code, 401)

    def test_a_nonce_can_be_answered_only_once(self):
        nonce = self.challenge("Alice").data["nonce"]
        self.assertEqual(self.redeem("Alice", nonce).status_code, 200)

        replay = self.redeem("Alice", nonce)

        self.assertEqual(replay.status_code, 401)
        self.assertIn("no such login challenge", replay.data["detail"])

    def test_a_failed_attempt_also_burns_the_nonce(self):
        nonce = self.challenge("Alice").data["nonce"]
        self.assertEqual(self.redeem("Alice", nonce, signed_by="Bob").status_code, 401)

        self.assertEqual(self.redeem("Alice", nonce).status_code, 401)

    def test_a_nonce_issued_to_one_user_is_useless_to_another(self):
        nonce = self.challenge("Alice").data["nonce"]

        response = self.redeem("Bob", nonce)

        self.assertEqual(response.status_code, 401)

    def test_an_expired_challenge_is_rejected(self):
        nonce = self.challenge("Alice").data["nonce"]
        LoginChallenge.objects.update(
            created_at=timezone.now() - auth.CHALLENGE_LIFETIME - timedelta(seconds=1))

        response = self.redeem("Alice", nonce)

        self.assertEqual(response.status_code, 401)
        self.assertIn("expired", response.data["detail"])

    def test_an_unknown_user_gets_no_challenge(self):
        response = self.challenge("Mallory")

        self.assertEqual(response.status_code, 401)

    def test_a_device_without_the_key_cannot_log_in(self):
        client_keystore.delete("Alice")

        with self.assertRaises(owner_client.ClientAuthError):
            self.transport.act_as("Alice")

    def test_an_expired_token_stops_working(self):
        alice = self.api("Alice")
        self.assertEqual(alice.get("/api/files/").status_code, 200)

        AuthToken.objects.update(created_at=timezone.now() - auth.TOKEN_LIFETIME - timedelta(seconds=1))

        self.assertEqual(alice.get("/api/files/").status_code, 401)
        self.assertFalse(AuthToken.objects.exists())

    def test_the_token_is_stored_only_as_a_hash(self):
        token = self.transport.token_for("Alice")

        stored = serializers.serialize("json", AuthToken.objects.all())
        self.assertNotIn(token, stored)

    def test_a_made_up_token_is_rejected(self):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + "0" * 64)

        self.assertEqual(client.get("/api/files/").status_code, 401)

    def test_a_malformed_authorization_header_is_rejected(self):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Bearer something")

        self.assertEqual(client.get("/api/files/").status_code, 401)


class EveryEndpointRequiresLoginTests(VaultAPITestCase):

    PROTECTED = [
        ("get", "/api/files/"),
        ("post", "/api/naive/upload/"), ("post", "/api/naive/share/"),
        ("get", "/api/naive/file/report.pdf/"), ("post", "/api/naive/commit-revoke/"),
        ("post", "/api/tree/upload/"), ("get", "/api/tree/file/report.pdf/"),
        ("post", "/api/tree/commit-revoke/"),
        ("post", "/api/pre/upload/"), ("post", "/api/pre/share/"),
        ("post", "/api/pre/revoke/"), ("get", "/api/pre/file/report.pdf/"),
    ]

    def test_protected_endpoints_answer_401_without_a_token(self):
        for method, path in self.PROTECTED:
            with self.subTest(method=method, path=path):
                response = getattr(self.client, method)(path, {}, format="json") \
                    if method == "post" else self.client.get(path)
                self.assertEqual(response.status_code, 401)

    def test_the_open_endpoints_need_no_token(self):
        self.register("Alice")   # POST /api/users/ worked without a token

        self.assertEqual(self.client.get("/api/users/").status_code, 200)
        self.assertEqual(self.client.get("/api/users/Alice/public-key/").status_code, 200)
        self.assertEqual(
            self.client.post("/api/auth/challenge/", {"username": "Alice"}, format="json").status_code,
            200)

    def test_the_server_side_decrypt_shortcuts_no_longer_exist(self):
        self.register("Alice")
        alice = self.api("Alice")

        for path in ["/api/naive/demo-download-shortcut/report.pdf/",
                     "/api/tree/demo-download-shortcut/report.pdf/",
                     "/api/pre/demo-download-shortcut/report.pdf/"]:
            self.assertEqual(alice.get(path).status_code, 404, path)
        for path in ["/api/naive/demo-revoke-shortcut/", "/api/tree/demo-revoke-shortcut/"]:
            self.assertEqual(alice.post(path, {}, format="json").status_code, 404, path)


class IdentityCannotBeClaimedTests(VaultAPITestCase):
    """A name in a request means nothing. Only the token says who is calling.

    Each test is something that WORKED before this phase: any caller could
    write `owner=alice` or `?as_user=bob` and be believed.
    """

    def setUp(self):
        super().setUp()
        self.register("Alice", "Bob", "Carol", "Mallory", *TREE_MEMBERS)
        self.upload("naive", "naive.pdf", "Alice", ["Alice", "Bob"])
        self.upload("tree", "tree.pdf", "alice", ["alice", "bob", "carol"])
        self.upload("pre", "pre.pdf", "alice", ["bob"])

    def test_as_user_in_the_query_string_is_ignored(self):
        """Mallory asks for Bob's view of the file and gets her own: nothing."""
        response = self.api("Mallory").get("/api/naive/file/naive.pdf/", {"as_user": "Bob"})

        self.assertEqual(response.status_code, 403)
        self.assertIn("Mallory", response.data["detail"])

    def test_a_reader_gets_their_own_key_whatever_name_they_pass(self):
        own = self.api("Bob").get("/api/naive/file/naive.pdf/").data["wrapped_key_b64"]

        spoofed = self.api("Bob").get("/api/naive/file/naive.pdf/", {"as_user": "Alice"}).data

        self.assertEqual(spoofed["wrapped_key_b64"], own)
        self.assertNotIn("recipients", spoofed)   # owner-only field

    def test_mallory_cannot_fetch_a_pre_cfrag_as_someone_else(self):
        response = self.api("Mallory").get("/api/pre/file/pre.pdf/", {"as_user": "bob"})

        self.assertEqual(response.status_code, 403)

    def test_mallory_cannot_get_a_tree_members_keys(self):
        self.register("mallory")
        response = self.api("mallory").get("/api/tree/file/tree.pdf/", {"as_user": "carol"})

        self.assertEqual(response.status_code, 403)

    def test_claiming_to_be_the_owner_does_not_let_mallory_share_a_pre_file(self):
        """Before: POST /api/pre/share/ {owner: alice, recipient: mallory} worked,
        because the server minted the kfrag itself with alice's stored key."""
        secret = client_keystore.load_umbral_secret_key("Mallory")
        kfrag = pre_sharing.create_kfrags(
            secret, secret.public_key(), services.load_umbral_public_key("Mallory"))[0]

        response = self.api("Mallory").post("/api/pre/share/", {
            "file_id": "pre.pdf", "owner": "alice", "recipient": "Mallory",
            "kfrag_b64": _b64(pre_sharing.kfrag_to_bytes(kfrag)),
        }, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])
        self.assertFalse(PREGrant.objects.filter(recipient_username="Mallory").exists())

    def test_claiming_to_be_the_owner_does_not_let_mallory_revoke(self):
        response = self.api("Mallory").post("/api/pre/revoke/", {
            "file_id": "pre.pdf", "owner": "alice", "revoke": "bob",
        }, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])
        self.assertTrue(PREGrant.objects.filter(recipient_username="bob").exists())

    def test_claiming_to_be_the_owner_does_not_let_mallory_add_herself_to_a_naive_file(self):
        response = self.api("Mallory").post("/api/naive/share/", {
            "file_id": "naive.pdf", "owner": "Alice", "recipient": "Mallory",
            "wrapped_key_b64": _b64(b"anything"),
        }, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])

    def test_claiming_to_be_the_owner_does_not_let_mallory_commit_a_revocation(self):
        response = self.api("Mallory").post("/api/naive/commit-revoke/", {
            "file_id": "naive.pdf", "owner": "Alice", "revoked": "Bob",
            "blob_b64": _b64(b"replacement ciphertext"),
            "wrapped_keys": {"Alice": _b64(b"x")},
        }, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertIn("only the owner", response.data["detail"])
        self.assertCanRead("naive.pdf", "Bob")

    def test_an_upload_belongs_to_whoever_is_logged_in(self):
        """Mallory cannot plant a file that claims Alice uploaded it."""
        self.upload("naive", "a.pdf", "Mallory", ["Mallory"])
        body = dict(self.posted("/naive/upload/")[-1], file_id="planted.pdf", owner="Alice")

        response = self.api("Mallory").post("/api/naive/upload/", body, format="json")

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data["owner"], "Mallory")

    def test_the_client_cannot_act_for_a_user_whose_key_it_lacks(self):
        """owner_client on a device without Alice's key cannot revoke as Alice."""
        client_keystore.delete("Alice")
        fresh = type(self.transport)(self.client)   # a transport with no cached login

        with self.assertRaises(owner_client.ClientAuthError):
            owner_client.revoke("naive.pdf", "Alice", "Bob", "naive", transport=fresh)
        self.assertCanRead("naive.pdf", "Bob")
