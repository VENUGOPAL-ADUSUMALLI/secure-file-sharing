"""Shared test scaffolding."""

import os
import shutil
import tempfile
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

import client_keystore
import owner_client
from vault import services

# The demo content used by the crypto modules' own __main__ demos.
CONTENT = b"Quarterly financial report - confidential."


# Generating an RSA-2048 keypair takes a noticeable fraction of a second, and
# nearly every test registers several users.  An identity is therefore
# generated once per username per test run and its keystore file reused: each
# test still gets its own empty keystore directory and its own empty database,
# and re-registers the public keys through the real client code.
_IDENTITY_POOL: dict[str, str] = {}


def register_identity(username, transport):
    """Register `username` through owner_client.register(), reusing its keys."""
    target = client_keystore.path_for(username)
    if username in _IDENTITY_POOL and not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_IDENTITY_POOL[username])
        target.chmod(0o600)
    result = owner_client.register(username, transport=transport)
    _IDENTITY_POOL.setdefault(username, target.read_text())
    return result


@contextmanager
def temporary_keystore(test_case):
    """Point client_keystore at a throwaway directory for one test."""
    directory = tempfile.mkdtemp(prefix="vault-keys-")
    test_case.addCleanup(shutil.rmtree, directory, ignore_errors=True)
    patcher = mock.patch.dict(os.environ, {client_keystore.KEYSTORE_ENV: directory})
    patcher.start()
    test_case.addCleanup(patcher.stop)
    yield directory


class RecordingTransport(owner_client.Session):
    """Client transport backed by DRF's APIClient instead of real sockets.

    The client scripts are written against a tiny .get()/.post_json()/.act_as()
    interface (plus .put_bytes()/.get_stream()/.delete() for large files) so the SAME client code can run against a live server or against
    the test client.  Every outbound request is recorded in self.sent, which is
    what lets test_server_never_receives_plaintext inspect the actual wire
    bytes.

    Login traffic (/api/auth/...) is recorded separately in self.auth_sent, so
    tests that count a flow's own requests are not thrown by whether a user
    happened to be logged in already.  It is still included in
    sent_bodies_as_text(): a login must not leak anything either.

    The acting user's token is attached per request, exactly as HttpTransport
    does -- the underlying APIClient itself stays anonymous.
    """

    def __init__(self, client):
        self.client = client
        self.sent = []       # list of (method, path, body-or-params)
        self.auth_sent = []  # the same, for the login requests
        self.received = []   # list of (method, path, status, response-body)

    def _auth(self):
        return {f"HTTP_{name.upper()}": value for name, value in self.auth_headers().items()}

    def _log(self, method, path, payload):
        (self.auth_sent if path.startswith("/api/auth/") else self.sent).append(
            (method, path, payload))

    def get(self, path, params=None):
        self._log("GET", path, params or {})
        response = self.client.get(path, params or {}, **self._auth())
        body = self._body(response)
        self.received.append(("GET", path, response.status_code, body))
        return response.status_code, body

    def post_json(self, path, payload):
        self._log("POST", path, payload)
        response = self.client.post(path, payload, format="json", **self._auth())
        body = self._body(response)
        self.received.append(("POST", path, response.status_code, body))
        return response.status_code, body

    # -- large files: raw ciphertext parts and streamed downloads ------------

    def put_bytes(self, path, data, headers=None):
        self._log("PUT", path, bytes(data))
        response = self.client.put(path, data=bytes(data),
                                   content_type="application/octet-stream",
                                   **self._wire_headers(headers), **self._auth())
        body = self._body(response)
        self.received.append(("PUT", path, response.status_code, body))
        return response.status_code, body

    @staticmethod
    def _wire_headers(headers):
        """{"X-Content-SHA256": v} -> the test client's HTTP_X_CONTENT_SHA256=v."""
        return {"HTTP_" + name.upper().replace("-", "_"): value
                for name, value in (headers or {}).items()}

    def delete(self, path):
        self._log("DELETE", path, {})
        response = self.client.delete(path, **self._auth())
        body = self._body(response)
        self.received.append(("DELETE", path, response.status_code, body))
        return response.status_code, body

    def get_stream(self, path):
        self._log("GET", path, {})
        response = self.client.get(path, **self._auth())
        if response.status_code >= 400:
            body = self._body(response)
            self.received.append(("GET", path, response.status_code, body))
            return response.status_code, body
        # The streamed bytes are recorded too: a test may need to show that
        # nothing but ciphertext came back.
        data = b"".join(response.streaming_content)
        self.received.append(("GET", path, response.status_code, data))
        return response.status_code, iter([data[i:i + 65536] for i in range(0, len(data), 65536)])

    def token_for(self, username):
        """Log in as `username` (once) and return their token."""
        current = getattr(self, "_token", None)
        self.act_as(username)
        token, self._token = self._token, current
        return token

    @staticmethod
    def _body(response):
        return response.data if hasattr(response, "data") else {}

    def sent_bodies_as_text(self):
        """Everything this client ever sent, logins included, as one JSON string."""
        import json

        return json.dumps(self.sent + self.auth_sent, default=str)

    def received_bodies_as_text(self):
        """Everything the server ever sent back, flattened to one JSON string."""
        import json

        return json.dumps(self.received, default=str)


class VaultAPITestCase(TestCase):
    """Base case: a fresh APIClient, MEDIA_ROOT and client keystore per test.

    Ciphertext blobs are real files on disk, so each test gets its own temp
    directory that is deleted afterwards -- otherwise a test run would litter
    backend/media/ and tests could observe each other's blobs.

    The keystore is the CLIENT side of each test: the directory where the
    simulated users' devices keep their private keys.  The server under test
    has no access to it and stores public keys only.

    `self.client` is deliberately ANONYMOUS.  To make a raw request as a
    particular user, use `self.api("Alice")`, which logs in through the real
    signed-challenge flow and returns a client carrying that user's token.
    """

    def setUp(self):
        self.client = APIClient()

        self.media_root = tempfile.mkdtemp(prefix="vault-test-")
        self.addCleanup(shutil.rmtree, self.media_root, ignore_errors=True)

        override = override_settings(MEDIA_ROOT=self.media_root)
        override.enable()
        self.addCleanup(override.disable)

        with temporary_keystore(self) as directory:
            self.keystore = directory

        # owner_client talks to the server through this; it records every
        # request body so tests can prove what did (and did not) cross the wire.
        self.transport = RecordingTransport(self.client)
        self.last_revoke_result = None

    # -- helpers ------------------------------------------------------------

    def register(self, *usernames):
        """Register each name through owner_client.register().

        Keys are created in this test's keystore (the "device"); only the
        public halves are POSTed to /api/users/.
        """
        for username in usernames:
            result = register_identity(username, self.transport)
            self.assertEqual(result["status"], 201, result["response"])

    def api(self, username):
        """An APIClient logged in as `username`, for raw requests.

        The token comes from the real login flow: challenge, a signature made
        with that user's key from the keystore, token.
        """
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {self.transport.token_for(username)}")
        return client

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
        owner = owner or self.owner_of(file_id)
        with self.assertRaises(owner_client.OwnerClientError) as caught:
            owner_client.revoke(file_id, owner, username, mechanism, transport=self.transport)
        return caught.exception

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

    @contextmanager
    def server_may_not_touch_keys_or_crypto(self):
        """Fail if handling a request loads a private key or runs any encryption.

        Used around a single raw request.  Every way a process could reach a
        private key -- the keystore loaders -- and every encrypt, decrypt,
        wrap, unwrap or kfrag-minting function is patched to raise, so the
        request can only succeed if the endpoint genuinely just stores what it
        was sent.

        Verifying a signature is not in the list: it uses public keys only, and
        it is what the PRE share endpoint and the login are meant to do.

        Build the request body, and obtain the client (`self.api(...)`), BEFORE
        entering the block -- in these tests the client and the server share a
        process, so the patches stop the client's legitimate local crypto too.
        """
        import umbral_pre

        import abe_sharing
        import chunked_crypto
        import file_crypto
        import lkh_tree
        import naive_revocation
        import pre_sharing
        from users import User

        targets = [
            (client_keystore, "load_user"), (client_keystore, "load_umbral_secret_key"),
            (file_crypto, "generate_dek"), (file_crypto, "encrypt_file"),
            (file_crypto, "decrypt_file"),
            (chunked_crypto, "encrypt_chunks"), (chunked_crypto, "decrypt_chunks"),
            (chunked_crypto, "encrypt_bytes"), (chunked_crypto, "decrypt_bytes"),
            (chunked_crypto, "reencrypt_chunks"),
            (naive_revocation, "upload_and_share"), (naive_revocation, "naive_revoke"),
            (naive_revocation, "try_decrypt_as"),
            (lkh_tree, "new_secret"), (lkh_tree, "node_key"), (lkh_tree, "create"),
            (lkh_tree, "all_links"), (lkh_tree, "revoke"), (lkh_tree, "join"),
            (lkh_tree, "climb"),
            (abe_sharing, "setup"), (abe_sharing, "issue_user_key"),
            (abe_sharing, "seal_dek"), (abe_sharing, "open_dek"),
            (abe_sharing, "seal_for"), (abe_sharing, "open_sealed"),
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
        """The service layer imports nothing that encrypts, decrypts or loads a key."""
        forbidden = [
            "encrypt_file", "decrypt_file", "generate_dek",
            "upload_and_share", "naive_revoke", "try_decrypt_as", "Server",
            "lkh_tree", "key_tree", "node_key", "climb",
            "abe_sharing", "seal_dek", "open_dek", "issue_user_key",
            "User", "load_user", "load_umbral_secret_key", "client_keystore",
        ]
        from vault import blobs

        forbidden += ["chunked_crypto", "blob_transfer", "encrypt_chunks", "decrypt_chunks"]
        for module in (services, blobs):
            for name in forbidden:
                self.assertFalse(hasattr(module, name),
                                 f"{module.__name__} still has '{name}'")

    def assertCanRead(self, file_id, username, content=CONTENT):
        """Assert the user can decrypt the file ON THEIR OWN MACHINE."""
        self.assertEqual(self.download(file_id, username), content,
                         f"{username} should still have access to {file_id}")

    def assertDenied(self, file_id, username):
        """Assert the user cannot decrypt, whether or not the server has a key."""
        self.assertIsNone(self.download(file_id, username),
                          f"{username} should be denied access to {file_id}")
