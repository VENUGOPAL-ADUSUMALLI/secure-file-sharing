"""Shared test scaffolding."""

import shutil
import tempfile
from types import SimpleNamespace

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
        """Multipart upload to /api/<mechanism>/upload/."""
        from django.core.files.uploadedfile import SimpleUploadedFile

        return self.client.post(
            f"/api/{mechanism}/upload/",
            {
                "file": SimpleUploadedFile(file_id, content, content_type="application/octet-stream"),
                "file_id": file_id,
                "owner": owner,
                "recipients": recipients,
            },
            format="multipart",
        )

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

    # -- assertions ---------------------------------------------------------

    def assertCanRead(self, file_id, username, content=CONTENT):
        """Assert the user can decrypt the file ON THEIR OWN MACHINE."""
        self.assertEqual(self.download(file_id, username), content,
                         f"{username} should still have access to {file_id}")

    def assertDenied(self, file_id, username):
        """Assert the user cannot decrypt, whether or not the server has a key."""
        self.assertIsNone(self.download(file_id, username),
                          f"{username} should be denied access to {file_id}")
