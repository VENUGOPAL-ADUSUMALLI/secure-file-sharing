"""
In-process transport: how the UI drives the real client scripts.

owner_client.py and recipient_client.py were written to be a USER'S OWN LOCAL
APP talking to the server over HTTP.  They accept any object with .get(),
.post_json() and .act_as() (plus .put_bytes(), .get_stream() and .delete() for
large files), which is how the test suite drives them against
DRF's APIClient.

This console runs in the SAME PROCESS as the server, so there is no second
machine and no real network hop.  This transport therefore *simulates* the
network: it routes each call through Django's URL resolver instead of a socket.

That is exactly why every page that uses it carries the "Demonstration mode"
banner.  The client logic being exercised is the genuine article -- the same
functions, unmodified, including the signed login -- but the separation between
"the user's device" and "the server" is simulated rather than real.  See
BACKEND.md section 8.

Logging in still happens for real: owner_client.Session signs a challenge with
the acting user's key from the keystore on THIS machine, and the API checks the
token on every call.  The console has no way around the API's authentication;
it can act only as users whose keys this machine holds.
"""

from django.core.exceptions import DisallowedHost
from rest_framework.test import APIClient

from owner_client import Session


class InProcessTransport(Session):
    """Speaks the owner_client/recipient_client transport protocol.

    Also records every request and response so pages can show the user exactly
    what crossed the (simulated) wire -- which is the most convincing way to
    demonstrate that plaintext never does.
    """

    def __init__(self, request=None):
        """`request` is the real inbound request this page is serving.

        We reuse its Host header for the simulated calls.  Without this,
        APIClient defaults to Host: "testserver", which the real server rejects
        with DisallowedHost -> every call 400s.  The Django test runner hides
        that by auto-allowing "testserver", so it only shows up under
        `manage.py runserver` -- which is exactly why it is handled here rather
        than by loosening ALLOWED_HOSTS.
        """
        self.client = APIClient()
        if request is not None:
            try:
                self.client.defaults["HTTP_HOST"] = request.get_host()
            except DisallowedHost:
                # Cannot happen for a request that already cleared middleware,
                # but a page is not worth a 500 over a Host header -- fall back
                # to APIClient's default rather than propagating.
                pass
        self.exchanges = []   # [(method, path, status)] for display

    def _auth(self):
        # The acting user's token, per request -- never a sticky credential.
        return {f"HTTP_{name.upper()}": value for name, value in self.auth_headers().items()}

    # -- the protocol owner_client/recipient_client expect --------------------

    def get(self, path, params=None):
        response = self.client.get(path, params or {}, **self._auth())
        self.exchanges.append(("GET", path, response.status_code))
        return response.status_code, self._body(response)

    def post_json(self, path, payload):
        response = self.client.post(path, payload, format="json", **self._auth())
        self.exchanges.append(("POST", path, response.status_code))
        return response.status_code, self._body(response)

    # -- large files: raw ciphertext parts and streamed downloads -------------

    def put_bytes(self, path, data, headers=None):
        response = self.client.put(path, data=bytes(data),
                                   content_type="application/octet-stream",
                                   **self._wire_headers(headers), **self._auth())
        self.exchanges.append(("PUT", path, response.status_code))
        return response.status_code, self._body(response)

    @staticmethod
    def _wire_headers(headers):
        """{"X-Content-SHA256": v} -> the test client's HTTP_X_CONTENT_SHA256=v."""
        return {"HTTP_" + name.upper().replace("-", "_"): value
                for name, value in (headers or {}).items()}

    def delete(self, path):
        response = self.client.delete(path, **self._auth())
        self.exchanges.append(("DELETE", path, response.status_code))
        return response.status_code, self._body(response)

    def get_stream(self, path):
        response = self.client.get(path, **self._auth())
        self.exchanges.append(("GET", path, response.status_code))
        if response.status_code >= 400:
            return response.status_code, self._body(response)
        return response.status_code, response.streaming_content

    @staticmethod
    def _body(response):
        return response.data if hasattr(response, "data") else {}
