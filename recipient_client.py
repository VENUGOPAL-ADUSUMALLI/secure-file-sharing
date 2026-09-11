"""
recipient_client.py -- what a recipient's LOCAL app does to read a shared file.

This is the download counterpart to owner_client.py.  Together they mean the
server never handles plaintext on any primary code path: the owner re-encrypts
locally when revoking, and each recipient decrypts locally when reading.

    NOTHING DECRYPTED IS EVER SENT BACK TO THE SERVER.  This script only ever
    issues ONE request -- a read-only GET for the ciphertext and this user's
    own wrapped key.  There is no POST, no PUT, no upload of any kind here.
    The plaintext is produced in this process, printed to this terminal, and
    discarded.  Plaintext crosses the network in neither direction.

The protocol
------------
  1. FETCH   GET /api/<mechanism>/file/<file_id>/?as_user=<username>
             The same read-only endpoint owner_client.py already uses.  It
             returns the ciphertext blob and ONLY this user's own wrapped key.
             No other user's key material is included, and the response
             contains nothing the server could have decrypted for us.

  2. LOCAL   Unwrap our own DEK and decrypt, here, in this process:
                naive -> users.User.unwrap_key, via naive_revocation.try_decrypt_as
                tree  -> AES branch key,        via key_tree.try_decrypt_with_tree
             Both existing functions are called EXACTLY as they already work;
             they are simply invoked from this local script instead of from a
             Django view.

  3. SHOW    Print the plaintext locally -- "the app now displays your file".
             That is the end of it.  Nothing is sent back.

Where each mechanism's local secret comes from
----------------------------------------------
* naive: the recipient's RSA private key, loaded with load_user().  As in
  owner_client.py, reading it from the server's DB is this project's stand-in
  for a client app that remembers its own key (BACKEND.md section 5a).  Only
  this user's own key is ever loaded.

* tree: the AES key of the branch this user already sits under, returned by the
  fetch as `branch_key_b64`.  That is this user's own key material in the tree
  scheme.  It comes from the server because key_tree.py has no notion of client
  key custody -- the documented limitation in BACKEND.md section 5a, unchanged
  by this script.

Usage
-----
    python recipient_client.py <file_id> <username>
"""

from __future__ import annotations

import base64
import json
import sys

# --- the pre-existing, unmodified crypto modules ---------------------------
from key_tree import try_decrypt_with_tree
from naive_revocation import Server, try_decrypt_as

# The transport and the local-key helpers are shared with the owner's app --
# a real deployment would ship them as one client library.
from owner_client import (
    DEFAULT_BASE_URL,
    HttpTransport,
    load_own_user,
    local_tree,
    lookup_mechanism,
)


class RecipientClientError(Exception):
    """Something went wrong that is not simply "you do not have access"."""


# ===========================================================================
# Step 1: fetch our own access
# ===========================================================================


def fetch_own_access(file_id: str, username: str, mechanism: str | None = None,
                     *, transport=None) -> dict | None:
    """GET the ciphertext plus THIS user's own wrapped key.

    Read-only, and the only network call this module makes.  Returns None when
    the server answers 403, i.e. this user holds no key for the file -- the
    same "denied" signal try_decrypt_as returns when a key is missing.
    """
    transport = transport or HttpTransport()

    if mechanism is None:
        mechanism = lookup_mechanism(transport, file_id)

    status, body = transport.get(f"/api/{mechanism}/file/{file_id}/", {"as_user": username})
    if status == 403:
        return None
    if status >= 400:
        raise RecipientClientError(f"fetch of '{file_id}' failed ({status}): "
                                   f"{body.get('detail', body)}")
    body["mechanism"] = mechanism
    return body


# ===========================================================================
# Step 2: decrypt locally
# ===========================================================================


def _decrypt_naive(payload: dict, username: str) -> bytes | None:
    """Unwrap our own DEK with our own RSA private key, then decrypt. Locally."""
    blob = base64.b64decode(payload["blob_b64"])
    own_wrapped = base64.b64decode(payload["wrapped_key_b64"])

    user = load_own_user(username)

    # A one-entry Server so try_decrypt_as() can be reused unchanged. Note what
    # is in it: only OUR wrapped key. We were never given anyone else's.
    local_server = Server()
    local_server.store_file(payload["file_id"], blob, {username: own_wrapped})
    return try_decrypt_as(local_server, payload["file_id"], user)


def _decrypt_tree(payload: dict, username: str) -> bytes | None:
    """Unwrap the DEK with our own branch key, then decrypt. Locally."""
    blob = base64.b64decode(payload["blob_b64"])
    branch = payload["branch"]
    own_wrapped = base64.b64decode(payload["wrapped_key_b64"])
    own_branch_key = base64.b64decode(payload["branch_key_b64"])

    # Our slice of the tree: one branch key and one path -- ours. Installed into
    # key_tree's module globals only for this call (see local_tree).
    with local_tree({branch: own_branch_key}, {username: payload["path"]}):
        return try_decrypt_with_tree(blob, {branch: own_wrapped}, username)


def download(file_id: str, username: str, mechanism: str | None = None,
             *, transport=None) -> bytes | None:
    """Read a file as `username`, decrypting entirely on this machine.

    Returns the plaintext, or None if this user cannot decrypt it -- either
    because the server holds no key for them (403 on the fetch) or because
    unwrapping fails, e.g. after their access was revoked.

    The returned bytes exist only in this process. Nothing is sent back.
    """
    transport = transport or HttpTransport()

    payload = fetch_own_access(file_id, username, mechanism, transport=transport)
    if payload is None:
        return None

    if payload["mechanism"] == "naive":
        return _decrypt_naive(payload, username)
    return _decrypt_tree(payload, username)


# ===========================================================================
# Step 3: show it
# ===========================================================================


def show(file_id: str, username: str, mechanism: str | None = None,
         *, transport=None) -> bytes | None:
    """Decrypt locally and display -- "the app now shows you the file".

    This is the end of the line. The plaintext is printed to this terminal and
    then dropped; it is never uploaded, echoed back, or persisted anywhere the
    server can reach.
    """
    plaintext = download(file_id, username, mechanism, transport=transport)

    if plaintext is None:
        print(f"[recipient] {username} cannot decrypt '{file_id}' -> DENIED")
        return None

    try:
        rendered = plaintext.decode()
    except UnicodeDecodeError:
        rendered = f"<{len(plaintext)} bytes of binary>"
    print(f"[recipient] {username} decrypted '{file_id}' locally:")
    print(rendered)
    return plaintext


if __name__ == "__main__":
    if len(sys.argv) == 3:
        file_id, username = sys.argv[1:3]
        result = show(file_id, username)
        sys.exit(0 if result is not None else 1)
    print(__doc__)
    print(f"Start the server first:  cd backend && python manage.py runserver")
    print(f"    (expects {DEFAULT_BASE_URL})")
    print("Then:  python recipient_client.py <file_id> <username>")
