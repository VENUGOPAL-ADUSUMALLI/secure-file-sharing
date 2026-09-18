"""
owner_client.py -- what a real file owner's LOCAL app would do to revoke access.

This is the piece that makes revocation genuinely end-to-end encrypted.  The
server never sees the plaintext of a file during a revocation performed through
this script.  The whole decrypt / re-encrypt / re-wrap cycle happens here, in
the owner's process, using the owner's own private key.

The two-step protocol
---------------------
  1. FETCH   GET /api/<mechanism>/file/<file_id>/?as_user=<owner>
             The server returns the current ciphertext blob and the OWNER'S OWN
             wrapped key -- never another user's private key material.

  2. LOCAL   Everything in between happens here and only here:
                unwrap our own DEK        (users.User.unwrap_key)
                decrypt the file          (file_crypto.decrypt_file)
                new DEK, re-encrypt,      (naive_revocation.naive_revoke
                re-wrap for the survivors  or key_tree.revoke_bob)
             The existing revocation functions are called EXACTLY as they
             already work -- they are simply invoked from this local script
             instead of from a Django view.

  3. COMMIT  POST /api/<mechanism>/commit-revoke/
             We upload only the finished artefacts: the new ciphertext and the
             new wrapped keys.  The server stores them.  It does not run
             naive_revoke or revoke_bob, and there is no field in that request
             through which plaintext could travel.

What this script needs from the server, and why it is safe
----------------------------------------------------------
To re-wrap the new DEK for the people who KEEP access, the owner needs their
PUBLIC keys.  Those come from GET /api/users/<name>/public-key/ -- a normal key
directory.  Public keys are not secrets, and using them means this script
builds wrap-only User objects and never touches anyone else's private key.

Simulation caveat (unchanged, and still flagged in BACKEND.md section 5a):
the owner's OWN private key is loaded with vault.services.load_user(), i.e.
read out of the server's database, because that is how this project simulates
"a client app that remembers its own key across runs".  A real client would
read it from local storage.  That caveat is about where the owner's key lives;
it does not put plaintext on the network.

Usage
-----
    python owner_client.py                       # runs the end-to-end demo
    python owner_client.py report.pdf Alice Bob  # revoke Bob from report.pdf
"""

from __future__ import annotations

import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from pathlib import Path

# --- the pre-existing, unmodified crypto modules ---------------------------
import key_tree
from cryptography.hazmat.primitives import serialization
from file_crypto import decrypt_file
from key_tree import revoke_bob, try_decrypt_with_tree
from naive_revocation import Server, naive_revoke, try_decrypt_as
from users import User

DEFAULT_BASE_URL = "http://127.0.0.1:8000"


class OwnerClientError(Exception):
    """A revocation the owner cannot perform (raised before anything is sent)."""


# ===========================================================================
# Transport
# ===========================================================================
#
# The client talks to the server through a tiny transport object with .get()
# and .post_json().  Real runs use HttpTransport below; the Django tests pass
# in a transport backed by APIClient so the same client code is exercised.


class HttpTransport:
    """Real HTTP, over the standard library (no extra dependency)."""

    def __init__(self, base_url: str = DEFAULT_BASE_URL):
        self.base_url = base_url.rstrip("/")

    def _send(self, request) -> tuple[int, dict]:
        try:
            with urllib.request.urlopen(request) as response:
                return response.status, json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            body = exc.read()
            try:
                return exc.code, json.loads(body or b"{}")
            except json.JSONDecodeError:
                return exc.code, {"detail": body.decode(errors="replace")}

    def get(self, path: str, params: dict | None = None) -> tuple[int, dict]:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        return self._send(urllib.request.Request(url, method="GET"))

    def post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        request = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return self._send(request)


def _require_ok(status: int, body: dict, what: str) -> dict:
    if status >= 400:
        raise OwnerClientError(f"{what} failed ({status}): {body.get('detail', body)}")
    return body


# ===========================================================================
# Local key handling
# ===========================================================================


def _ensure_django() -> None:
    """Boot Django so load_user() works when this file is run as a script.

    A no-op when we are already inside a Django process (e.g. the test suite).
    """
    from django.conf import settings

    if settings.configured:
        return
    import django

    sys.path.insert(0, str(Path(__file__).resolve().parent / "backend"))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "backend.settings")
    django.setup()


def load_own_user(username: str) -> User:
    """Load THIS user's OWN private key into a real users.User.

    Shared by owner_client and recipient_client: both need exactly one private
    key, their own.  See the module docstring -- reading it from the server's
    DB is the project's stand-in for a client app that remembers its own key.
    Other users' keys are only ever fetched as PUBLIC keys, via
    wrap_only_user() below.
    """
    _ensure_django()
    from vault.services import load_user

    return load_user(username)


def wrap_only_user(name: str, public_key_pem: str) -> User:
    """Build a users.User that can wrap_key() but has no private key at all.

    naive_revoke() only ever calls user.wrap_key(), which touches nothing but
    the public key -- so a wrap-only object is enough to re-wrap the new DEK
    for a recipient.  Setting private_key to None makes that explicit: if any
    code path ever tried to unwrap as this user, it would fail loudly instead
    of silently succeeding.
    """
    user = User.__new__(User)
    user.name = name
    user.private_key = None
    user.public_key = serialization.load_pem_public_key(public_key_pem.encode())
    return user


@contextmanager
def local_tree(node_keys: dict[str, bytes], known_paths: dict[str, list[str]]):
    """Run key_tree functions against THIS client's own copy of the tree.

    key_tree.py keeps `node_keys`/`known_paths` in module globals and mutates
    them in place.  The server has its own version of this swap in
    vault/services.py; the duplication is intentional -- a client is a separate
    program and should not import the server's internals.
    """
    saved_keys, saved_paths = key_tree.node_keys, key_tree.known_paths
    key_tree.node_keys, key_tree.known_paths = node_keys, known_paths
    try:
        yield
    finally:
        key_tree.node_keys, key_tree.known_paths = saved_keys, saved_paths


# ===========================================================================
# Step 1: fetch
# ===========================================================================


def fetch_current_file(file_id: str, owner_username: str, mechanism: str | None = None,
                       *, transport=None) -> dict:
    """GET the current ciphertext and the owner's own wrapped key.

    Nothing here can be decrypted by the server or by anyone but the owner.
    If `mechanism` is omitted we look it up from /api/files/ first.
    """
    transport = transport or HttpTransport()

    if mechanism is None:
        mechanism = lookup_mechanism(transport, file_id)

    status, body = transport.get(f"/api/{mechanism}/file/{file_id}/",
                                 {"as_user": owner_username})
    payload = _require_ok(status, body, f"fetch of '{file_id}'")
    payload["mechanism"] = mechanism
    return payload


def lookup_mechanism(transport, file_id: str) -> str:
    """Ask which mechanism a file uses. Metadata only -- no keys, no ciphertext."""
    _, listing = transport.get("/api/files/")
    match = next((f for f in listing if f["file_id"] == file_id), None)
    if match is None:
        raise OwnerClientError(f"no such file '{file_id}'")
    return match["mechanism"]


def _fetch_public_key(transport, username: str) -> str:
    status, body = transport.get(f"/api/users/{username}/public-key/")
    return _require_ok(status, body, f"public key lookup for '{username}'")["public_key_pem"]


# ===========================================================================
# Mechanism 1: naive, revoked locally by the owner
# ===========================================================================


def revoke_naive(file_id: str, owner_username: str, revoke_username: str,
                 *, transport=None) -> dict:
    """Revoke `revoke_username` from a naive file, entirely on this machine."""
    transport = transport or HttpTransport()

    # Checked before anything else: revoking ourselves would throw away the one
    # key this whole flow depends on. The server refuses it too.
    if revoke_username == owner_username:
        raise OwnerClientError(
            f"'{owner_username}' owns '{file_id}' and cannot be revoked from it")

    # --- step 1: fetch our own key material --------------------------------
    payload = fetch_current_file(file_id, owner_username, "naive", transport=transport)
    blob = base64.b64decode(payload["blob_b64"])
    own_wrapped = base64.b64decode(payload["wrapped_key_b64"])
    recipients = payload.get("recipients")
    if recipients is None:
        raise OwnerClientError(f"'{owner_username}' is not the owner of '{file_id}'")
    if revoke_username not in recipients:
        raise OwnerClientError(
            f"'{revoke_username}' does not currently have access to '{file_id}'")

    remaining = [name for name in recipients if name != revoke_username]

    # --- step 2: everything below happens LOCALLY --------------------------
    owner = load_own_user(owner_username)

    # Decrypt with our own key. We build a one-entry Server so we can reuse the
    # existing try_decrypt_as() unchanged -- note it contains only OUR key.
    local_server = Server()
    local_server.store_file(file_id, blob, {owner_username: own_wrapped})
    plaintext = try_decrypt_as(local_server, file_id, owner)
    if plaintext is None:
        raise OwnerClientError(f"'{owner_username}' could not decrypt '{file_id}' locally")

    # Public keys of the people who keep access. Public material only.
    remaining_users = [
        wrap_only_user(name, _fetch_public_key(transport, name)) for name in remaining
    ]

    # The existing revocation function, called from here instead of a view.
    # New DEK, re-encrypt, re-wrap per survivor -- all in this process.
    elapsed = naive_revoke(local_server, file_id, plaintext, remaining_users)
    record = local_server.get_file(file_id)

    # --- step 3: commit ciphertext + wrapped keys only ---------------------
    body = {
        "file_id": file_id,
        "owner": owner_username,
        "revoked": revoke_username,
        "blob_b64": base64.b64encode(record["blob"]).decode(),
        "wrapped_keys": {
            name: base64.b64encode(wrapped).decode()
            for name, wrapped in record["wrapped_keys"].items()
        },
    }
    status, response = transport.post_json("/api/naive/commit-revoke/", body)
    return {
        "mechanism": "naive",
        "revoked": revoke_username,
        "remaining": remaining,
        "elapsed_ms": round(elapsed * 1000, 3),
        "status": status,
        "response": _require_ok(status, response, "commit-revoke"),
    }


# ===========================================================================
# Mechanism 2: key tree, revoked locally by the owner
# ===========================================================================


def revoke_tree(file_id: str, owner_username: str, revoke_username: str,
                *, transport=None) -> dict:
    """Revoke `revoke_username` from a tree file, entirely on this machine."""
    transport = transport or HttpTransport()

    # --- step 1 ------------------------------------------------------------
    payload = fetch_current_file(file_id, owner_username, "tree", transport=transport)
    if "branch_keys" not in payload:
        raise OwnerClientError(f"'{owner_username}' is not the owner of '{file_id}'")

    # revoke_bob() hardcodes the user it removes and the branch it rotates, so
    # this is the one name we can revoke. Checked after the fetch so that a
    # wrong-mechanism or wrong-owner mistake reports itself first.
    if revoke_username != "bob":
        raise OwnerClientError(
            f"the existing key_tree.revoke_bob() only supports revoking 'bob'; "
            f"got '{revoke_username}'"
        )

    blob = base64.b64decode(payload["blob_b64"])
    branch = payload["branch"]
    own_wrapped = base64.b64decode(payload["wrapped_key_b64"])
    branch_keys = {name: base64.b64decode(key) for name, key in payload["branch_keys"].items()}
    known_paths = payload["known_paths"]
    if revoke_username not in known_paths:
        raise OwnerClientError(
            f"'{revoke_username}' does not currently have access to '{file_id}'")

    # --- step 2: LOCAL decrypt + revoke ------------------------------------
    with local_tree(branch_keys, known_paths):
        # Only our own branch's wrapped key is supplied -- that is all we got.
        plaintext = try_decrypt_with_tree(blob, {branch: own_wrapped}, owner_username)
        if plaintext is None:
            raise OwnerClientError(f"'{owner_username}' could not decrypt '{file_id}' locally")

        # The existing tree revocation, run here: rotates the branch key,
        # re-encrypts under a new DEK, re-wraps once per branch.
        new_blob, new_wrapped_for_branch, elapsed = revoke_bob(plaintext)
        new_branch_keys = dict(key_tree.node_keys)
        new_known_paths = dict(key_tree.known_paths)

    # --- step 3: commit ----------------------------------------------------
    body = {
        "file_id": file_id,
        "owner": owner_username,
        "revoked": revoke_username,
        "blob_b64": base64.b64encode(new_blob).decode(),
        "wrapped_for_branch": {
            name: base64.b64encode(value).decode()
            for name, value in new_wrapped_for_branch.items()
        },
        "branch_keys": {
            name: base64.b64encode(value).decode()
            for name, value in new_branch_keys.items()
        },
        "known_paths": new_known_paths,
    }
    status, response = transport.post_json("/api/tree/commit-revoke/", body)
    return {
        "mechanism": "tree",
        "revoked": revoke_username,
        "remaining": sorted(new_known_paths),
        "elapsed_ms": round(elapsed * 1000, 3),
        "status": status,
        "response": _require_ok(status, response, "commit-revoke"),
    }


def revoke(file_id: str, owner_username: str, revoke_username: str,
           mechanism: str | None = None, *, transport=None) -> dict:
    """Dispatch to the right local revocation for this file's mechanism."""
    transport = transport or HttpTransport()
    if mechanism is None:
        # Resolve from the cheap listing rather than a full fetch -- no point
        # pulling the whole ciphertext down twice.
        mechanism = lookup_mechanism(transport, file_id)
    if mechanism == "naive":
        return revoke_naive(file_id, owner_username, revoke_username, transport=transport)
    return revoke_tree(file_id, owner_username, revoke_username, transport=transport)


if __name__ == "__main__":
    if len(sys.argv) == 4:
        file_id, owner_username, revoke_username = sys.argv[1:4]
        print(json.dumps(revoke(file_id, owner_username, revoke_username), indent=2))
    else:
        print(__doc__)
        print("Start the server first:  cd backend && python manage.py runserver")
        print("Then:  python owner_client.py <file_id> <owner> <user-to-revoke>")
