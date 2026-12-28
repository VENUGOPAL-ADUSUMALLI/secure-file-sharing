"""Shared test scaffolding."""

import shutil
import tempfile
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from vault import services

# The demo content used by naive_revocation.py and key_tree.py themselves.
CONTENT = b"Quarterly financial report - confidential."


class RecordingTransport:
    """owner_client transport backed by DRF's APIClient instead of real sockets.

    owner_client.py is written against a tiny .get()/.post_json() interface so
    the SAME client code can run against a live server or against the test
    client.  Every outbound request is recorded in self.sent, which is what
    lets test_server_never_receives_plaintext inspect the actual wire bytes.
    """

    def __init__(self, client):
        self.client = client
        self.sent = []       # list of (method, path, body-or-params)
        self.received = []   # list of (method, path, status, response-body)

    def get(self, path, params=None):
        self.sent.append(("GET", path, params or {}))
        response = self.client.get(path, params or {})
        body = self._body(response)
        self.received.append(("GET", path, response.status_code, body))
        return response.status_code, body

    def post_json(self, path, payload):
        self.sent.append(("POST", path, payload))
        response = self.client.post(path, payload, format="json")
        body = self._body(response)
        self.received.append(("POST", path, response.status_code, body))
        return response.status_code, body

    @staticmethod
    def _body(response):
        return response.data if hasattr(response, "data") else {}

    def sent_bodies_as_text(self):
        """Everything this client ever sent, flattened to one JSON string."""
        import json

        return json.dumps(self.sent, default=str)

    def received_bodies_as_text(self):
        """Everything the server ever sent back, flattened to one JSON string."""
        import json

        return json.dumps(self.received, default=str)


class VaultAPITestCase(TestCase):
    """Base case: a fresh APIClient and a throwaway MEDIA_ROOT per test.

    Ciphertext blobs are real files on disk, so each test gets its own temp
    directory that is deleted afterwards -- otherwise a test run would litter
    backend/media/ and tests could observe each other's blobs.
    """

    def setUp(self):
        self.client = APIClient()

        self.media_root = tempfile.mkdtemp(prefix="vault-test-")
        self.addCleanup(shutil.rmtree, self.media_root, ignore_errors=True)

        override = override_settings(MEDIA_ROOT=self.media_root)
        override.enable()
        self.addCleanup(override.disable)

        # owner_client talks to the server through this; it records every
        # request body so tests can prove what did (and did not) cross the wire.
        self.transport = RecordingTransport(self.client)
        self.last_revoke_result = None

        # services caches rehydrated User objects in a module-level dict. The
        # DB is rolled back between tests but that dict is not, so clear it.
        services.clear_user_cache()
        self.addCleanup(services.clear_user_cache)

    # -- helpers ------------------------------------------------------------

    def register(self, *usernames):
        """POST /api/users/ for each name, asserting each one is created."""
        for username in usernames:
            response = self.client.post("/api/users/", {"username": username}, format="json")
            self.assertEqual(response.status_code, 201, response.data)

    def upload(self, mechanism, file_id, owner, recipients, content=CONTENT):
        """THE PRIMARY UPLOAD PATH: owner_client.py, encrypting locally.

        The file is encrypted and its DEK wrapped (or sealed) in-process by the
        shipped client code, and only ciphertext and wrapped keys are POSTed to
        /api/<mechanism>/upload/.  Every request the client makes is recorded on
        self.transport.sent, so the "server never receives plaintext" tests
        cover uploads too.

        Returns something that reads like a DRF response.  A refusal -- by the
        server, or by the client before anything was sent -- comes back as a
        4xx with the reason in data["detail"].
        """
        import owner_client

        try:
            result = owner_client.upload(
                mechanism, file_id, owner, content, recipients, transport=self.transport)
        except owner_client.OwnerClientError as exc:
            return self._refusal(exc)
        return SimpleNamespace(status_code=result["status"], data=result["response"])

    def share(self, mechanism, file_id, recipient, owner=None):
        """THE PRIMARY SHARE PATH: owner_client.py, computing the new key locally.

        naive: unwrap the owner's DEK, wrap it for one more public key.
        pre:   mint a kfrag with the owner's own Umbral secret key.
        Same response shape as upload().
        """
        import owner_client

        owner = owner or self.owner_of(file_id)
        try:
            result = owner_client.share(
                file_id, owner, recipient, mechanism, transport=self.transport)
        except owner_client.OwnerClientError as exc:
            return self._refusal(exc)
        return SimpleNamespace(status_code=result["status"], data=result["response"])

    @staticmethod
    def _refusal(exc):
        """Turn an OwnerClientError into a response-like 4xx."""
        data = dict(exc.body) if isinstance(exc.body, dict) else {}
        data.setdefault("detail", str(exc))
        return SimpleNamespace(status_code=exc.status or 400, data=data)

    def posted(self, path_fragment):
        """Every JSON body the client POSTed to a path containing `path_fragment`."""
        return [body for method, path, body in self.transport.sent
                if method == "POST" and path_fragment in path]

    def revoke(self, mechanism, file_id, username, owner=None):
        """THE PRIMARY REVOCATION PATH: owner_client.py's two-step flow.

        Runs fetch -> local decrypt/re-encrypt/re-wrap -> commit, exactly as a
        real owner's app would.  The server never receives plaintext.  Returns
        the commit endpoint's response; the full client result (including the
        locally measured elapsed time) is left on self.last_revoke_result, and
        every request body the client sent is recorded on self.transport.sent.
        """
        import owner_client

        owner = owner or self.owner_of(file_id)
        self.last_revoke_result = owner_client.revoke(
            file_id, owner, username, mechanism, transport=self.transport
        )
        # Wrap the commit result so it reads like any other DRF response.
        return SimpleNamespace(
            status_code=self.last_revoke_result["status"],
            data=self.last_revoke_result["response"],
        )

    def revoke_expecting_error(self, mechanism, file_id, username, owner=None):
        """Run the client flow and return the OwnerClientError it raises."""
        import owner_client

        owner = owner or self.owner_of(file_id)
        with self.assertRaises(owner_client.OwnerClientError) as caught:
            owner_client.revoke(file_id, owner, username, mechanism, transport=self.transport)
        return caught.exception

    def demo_shortcut_revoke(self, mechanism, file_id, username):
        """The server-side DEMO shortcut. Deliberately used by exactly one test.

        See test_demo_shortcut_not_for_production. Correctness tests must use
        self.revoke() instead -- this endpoint hands plaintext to the server.
        """
        return self.client.post(
            f"/api/{mechanism}/demo-revoke-shortcut/",
            {"file_id": file_id, "revoke": username},
            format="json",
        )

    def owner_of(self, file_id):
        from vault.models import File

        return File.objects.get(file_id=file_id).owner_username

    def download(self, file_id, as_user, mechanism=None):
        """THE PRIMARY DOWNLOAD PATH: recipient_client.py, decrypting locally.

        Fetches ciphertext plus this user's own wrapped key from the read-only
        endpoint, then unwraps and decrypts in-process.  The server never
        decrypts and no plaintext crosses the wire.  Returns the plaintext, or
        None if this user cannot decrypt the file.
        """
        import recipient_client

        return recipient_client.download(
            file_id, as_user, mechanism, transport=self.transport
        )

    def demo_download_shortcut(self, mechanism, file_id, as_user):
        """The server-side DEMO shortcut. Deliberately used by exactly one test.

        See test_demo_shortcut_not_for_production. Correctness tests must use
        self.download() instead -- this endpoint decrypts server-side and hands
        the plaintext back over HTTP.
        """
        return self.client.get(
            f"/api/{mechanism}/demo-download-shortcut/{file_id}/", {"as_user": as_user}
        )

    @contextmanager
    def server_may_not_touch_keys_or_crypto(self):
        """Fail if the server loads a private key or runs any encryption.

        Used around a single raw request to an upload or share endpoint.  Every
        way the backend could reach a private key, encrypt, decrypt, wrap,
        unwrap or mint a kfrag is patched to raise, so the request can only
        succeed if the endpoint genuinely just stores what it was sent.

        Verifying a kfrag's signature is not in the list: it uses public keys
        only, and it is the one check the PRE share endpoint is meant to run.

        Build the request body BEFORE entering the block -- in these tests the
        client and the server share a process, so the patches would stop the
        client's legitimate local crypto as well.
        """
        import umbral_pre

        import key_tree
        import pre_sharing
        from users import User

        targets = [
            (services, "load_user"), (services, "load_umbral_secret_key"),
            (services, "decrypt_file"), (services, "try_decrypt_as"),
            (services, "naive_revoke"), (services, "try_decrypt_with_tree"),
            (key_tree, "revoke_bob"),
            (User, "wrap_key"), (User, "unwrap_key"),
            (umbral_pre, "encrypt"), (umbral_pre, "generate_kfrags"),
            (umbral_pre, "reencrypt"), (umbral_pre, "decrypt_original"),
            (umbral_pre, "decrypt_reencrypted"),
            (pre_sharing, "encrypt_dek_for_owner"), (pre_sharing, "create_kfrags"),
            (pre_sharing, "server_reencrypt"), (pre_sharing, "owner_decrypt"),
            (pre_sharing, "recipient_decrypt"),
        ]

        patchers, spies = [], []
        try:
            for owner, name in targets:
                label = f"{getattr(owner, '__name__', owner)}.{name}"
                patcher = mock.patch.object(
                    owner, name, side_effect=AssertionError(f"the server called {label}"))
                spies.append((label, patcher.start()))
                patchers.append(patcher)
            yield
        finally:
            for patcher in reversed(patchers):
                patcher.stop()

        for label, spy in spies:
            self.assertEqual(spy.call_count, 0, f"the server called {label}")

    # -- assertions ---------------------------------------------------------

    def assertNoPlaintextOnTheWire(self, content=CONTENT):
        """Nothing the client sent contains the file, raw or base64."""
        import base64

        wire = self.transport.sent_bodies_as_text()
        self.assertNotIn(content.decode(), wire)
        self.assertNotIn("confidential", wire)
        self.assertNotIn(base64.b64encode(content).decode(), wire)
        return wire

    def assertServerCannotEncrypt(self):
        """The service layer does not even import an encrypt/wrap/mint function."""
        for name in ["encrypt_file", "generate_dek", "upload_and_share", "upload_with_tree"]:
            self.assertFalse(hasattr(services, name),
                             f"vault.services still has '{name}' -- the server could encrypt")

    def assertCanRead(self, file_id, username, content=CONTENT):
        """Assert the user can decrypt the file ON THEIR OWN MACHINE."""
        self.assertEqual(self.download(file_id, username), content,
                         f"{username} should still have access to {file_id}")

    def assertDenied(self, file_id, username):
        """Assert the user cannot decrypt, whether or not the server has a key."""
        self.assertIsNone(self.download(file_id, username),
                          f"{username} should be denied access to {file_id}")
