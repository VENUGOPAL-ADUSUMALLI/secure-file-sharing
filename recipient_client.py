"""
recipient_client.py -- what a recipient's LOCAL app does to read a file.

Reading is a client-side operation.  The server hands this device ciphertext
and the reader's OWN wrapped key; everything that turns that into plaintext
happens here, with a private key that never leaves this machine.

    1. LOGIN   prove we hold the reader's key (challenge -> sign -> token).
               Done by the transport; see owner_client.login.
    2. FETCH   GET /api/<mechanism>/file/<file_id>/
               The server answers for whoever the token says we are.  There is
               no name in the request, so we cannot ask for anybody else's key.
    3. LOCAL   unwrap the DEK and decrypt, in this process:
                 naive -> unwrap the DEK with our own RSA private key
                 tree  -> unwrap our LEAF key with our own RSA private key,
                          then climb the key tree to the root key
                 abe   -> open our ATTRIBUTE key with our own RSA private key,
                          then open the policy-sealed DEK with it

Nothing is ever sent back: this module only ever GETs, and the plaintext
exists only in this process (or in the file you asked it to write).

Where the keys come from
------------------------
* naive: the reader's RSA private key, from client_keystore -- this device's
  own key file.  The server has no copy of it.

* tree: the same RSA private key.  The server sends the ciphertexts on our
  path through the key tree -- our wrapped leaf key, then one link per level
  -- and each is opened with the key recovered just before it.  The server
  holds no key in this chain; without our private key the first step fails
  and nothing above it can be opened.

Large files
-----------
The file itself is encrypted in chunks (chunked_crypto.py).  A small
ciphertext comes inside the fetch; a large one is streamed afterwards from
/api/blobs/file/<file_id>/ and decrypted a chunk at a time.  `download`
returns the plaintext in memory; `download_to` writes it to a path without
ever holding more than one chunk.

Usage
-----
    python recipient_client.py <file_id> <username>               print it
    python recipient_client.py <file_id> <username> <save-path>   save it
"""

from __future__ import annotations

import base64
import json
import sys

# --- the crypto modules ----------------------------------------------------
import abe_policy
import blob_transfer
import chunked_crypto
import client_keystore
import lkh_tree
from file_crypto import decrypt_file

# The transport and the local-key helpers are shared with the owner's app --
# a real deployment would ship them as one client library.
from owner_client import (
    DEFAULT_BASE_URL,
    ClientAuthError,
    HttpTransport,
    OwnerClientError,
    load_own_user,
    lookup_mechanism,
)


def lookup_mechanism_as(username: str, file_id: str) -> str:
    """Log in as `username` and ask which mechanism a file uses."""
    transport = HttpTransport()
    transport.act_as(username)
    return lookup_mechanism(transport, file_id)


class RecipientClientError(Exception):
    """Something went wrong that is not simply "you do not have access"."""


# ===========================================================================
# Step 1: fetch our own access
# ===========================================================================


def fetch_own_access(file_id: str, username: str, mechanism: str | None = None,
                     *, transport=None) -> dict | None:
    """GET the ciphertext plus THIS user's own wrapped key.

    Read-only.  Returns None when the server answers 403, i.e. this user holds
    no key for the file.  Also None when this device cannot even log in as
    `username` (no key here, or no such account): someone who cannot prove who
    they are has no access to anything.
    """
    transport = transport or HttpTransport()
    try:
        transport.act_as(username)
    except ClientAuthError:
        return None

    if mechanism is None:
        mechanism = lookup_mechanism(transport, file_id)

    status, body = transport.get(f"/api/{mechanism}/file/{file_id}/")
    if status == 403:
        return None
    if status >= 400:
        raise RecipientClientError(f"fetch of '{file_id}' failed ({status}): "
                                   f"{body.get('detail', body)}")
    body["mechanism"] = mechanism
    return body


# ===========================================================================
# Step 2: recover the DEK locally
# ===========================================================================
#
# Each mechanism differs only in how the reader gets the DEK.  Once they have
# it, opening the file is the same for all of them (step 3).  Each function
# returns the DEK, or None if this reader cannot recover it.


def _dek_naive(payload: dict, username: str) -> bytes | None:
    """Unwrap our own DEK with our own RSA private key. Locally."""
    user = load_own_user(username)
    try:
        return user.unwrap_key(base64.b64decode(payload["wrapped_key_b64"]))
    except Exception as exc:
        print(f"[access] {username} FAILED -> {type(exc).__name__}")
        return None


def _dek_tree(payload: dict, username: str) -> bytes | None:
    """Climb the key tree from our own leaf to the root, then open the DEK. Locally.

    Every step uses a key this process just recovered; the first uses our RSA
    private key.  Returns None if any step fails -- which is what happens to a
    revoked member who still has an old copy of their leaf key: the links
    above it were replaced and no longer open.
    """
    user = load_own_user(username)
    try:
        own_leaf_key = user.unwrap_key(base64.b64decode(payload["leaf_wrap_b64"]))
        root_key = lkh_tree.climb(
            own_leaf_key, [base64.b64decode(link) for link in payload["path_links"]])
        return decrypt_file(base64.b64decode(payload["wrapped_dek_b64"]), root_key)
    except Exception as exc:
        print(f"[access] {username} FAILED -> {type(exc).__name__}")
        return None


def _dek_abe(payload: dict, username: str) -> bytes | None:
    """Open a policy-sealed DEK with our own ATTRIBUTE key. Locally.

    Our attribute key arrives sealed under our RSA public key; we open it with
    our private key and try it against the file's sealed DEK.  If our
    attributes do not satisfy the policy -- or are an old version of an
    attribute we were since revoked from -- the scheme refuses and we get
    nothing.

    The owner needs no issued key: they hold the authority's master key and
    make themselves one.
    """
    import abe_sharing

    if not abe_sharing.AVAILABLE:
        print(f"[access] {username} FAILED -> {abe_sharing.INSTALL_HINT}")
        return None

    public = base64.b64decode(payload["public_params_b64"])
    try:
        if payload.get("is_owner"):
            key = abe_sharing.issue_user_key(
                public, client_keystore.load_abe_master(username),
                abe_policy.tokens_for(abe_policy.attributes_in(payload["policy"]),
                                      payload["attributes"]))
        else:
            user = load_own_user(username)
            key = abe_sharing.open_sealed(
                user.unwrap_key, base64.b64decode(payload["key_wrap_b64"]))
        dek = abe_sharing.open_dek(public, key, base64.b64decode(payload["sealed_dek_b64"]))
    except OwnerClientError:
        raise
    except Exception as exc:
        print(f"[access] {username} FAILED -> {type(exc).__name__}")
        return None
    if dek is None:
        print(f"[access] {username} does not satisfy '{payload['policy']}' -> DENIED")
    return dek


def _decrypt_tree(payload: dict, username: str) -> bytes | None:
    """Open a tree file from an answer already in hand -- no request is made.

    This is the position of someone who SAVED what the server once sent them
    (their key material and a small file's ciphertext) and tries it again
    later, for instance after being revoked.
    """
    dek = _dek_tree(payload, username)
    if dek is None:
        return None
    try:
        return chunked_crypto.decrypt_bytes(base64.b64decode(payload["blob_b64"]), dek)
    except chunked_crypto.ChunkedCryptoError as exc:
        print(f"[access] {username} FAILED -> {type(exc).__name__}")
        return None


def recover_dek(file_id: str, username: str, mechanism: str | None = None,
                *, transport=None) -> tuple[dict, bytes] | None:
    """Fetch our own access to a file and recover its DEK on this machine.

    Returns (the server's answer, the DEK), or None if this user cannot --
    the server holds no key for them (403), this device holds no private key
    for them, or unwrapping fails, e.g. after their access was revoked.
    """
    payload = fetch_own_access(file_id, username, mechanism, transport=transport)
    if payload is None:
        return None
    try:
        if payload["mechanism"] == "naive":
            dek = _dek_naive(payload, username)
        elif payload["mechanism"] == "abe":
            dek = _dek_abe(payload, username)
        else:
            dek = _dek_tree(payload, username)
    except OwnerClientError:
        # This device holds no private key for `username`. Ciphertext without
        # the key that opens it is all anyone gets -- which is the point.
        return None
    return None if dek is None else (payload, dek)


# ===========================================================================
# Step 3: decrypt the file locally
# ===========================================================================


def download(file_id: str, username: str, mechanism: str | None = None,
             *, transport=None) -> bytes | None:
    """Read a file as `username`, decrypting entirely on this machine.

    Returns the plaintext, or None if this user cannot decrypt it -- either
    because the server holds no key for them (403 on the fetch) or because
    unwrapping fails, e.g. after their access was revoked.

    The returned bytes exist only in this process. Nothing is sent back.  The
    whole plaintext is held in memory: for a large file use download_to.
    """
    transport = transport or HttpTransport()
    access = recover_dek(file_id, username, mechanism, transport=transport)
    if access is None:
        return None
    payload, dek = access
    try:
        plaintext = blob_transfer.open_bytes(transport, payload, dek)
    except (chunked_crypto.ChunkedCryptoError, blob_transfer.TransferError) as exc:
        print(f"[access] {username} FAILED -> {type(exc).__name__}")
        return None
    shown = plaintext if len(plaintext) <= 200 else f"<{len(plaintext)} bytes>"
    print(f"[access] {username} decrypted: {shown!r}")
    return plaintext


def download_to(file_id: str, username: str, destination, mechanism: str | None = None,
                *, transport=None) -> int | None:
    """Read a file as `username` straight to disk, a chunk at a time.

    For large files: at most one chunk is in memory.  `destination` appears
    only if every chunk authenticated -- a damaged or cut-short download
    leaves nothing behind.  Returns the bytes written, or None if this user
    cannot decrypt the file.
    """
    transport = transport or HttpTransport()
    access = recover_dek(file_id, username, mechanism, transport=transport)
    if access is None:
        return None
    payload, dek = access
    try:
        return blob_transfer.open_to_file(transport, payload, dek, destination)
    except (chunked_crypto.ChunkedCryptoError, blob_transfer.TransferError) as exc:
        print(f"[access] {username} FAILED -> {type(exc).__name__}")
        return None


# ===========================================================================
# Step 4: show it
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
    if len(sys.argv) == 4:
        # Save to a file instead of printing: the way to read a large file.
        file_id, username, destination = sys.argv[1:4]
        if lookup_mechanism_as(username, file_id) == "pre":
            import pre_recipient_client
            written = pre_recipient_client.download_to(file_id, username, destination)
        else:
            written = download_to(file_id, username, destination)
        if written is None:
            print(f"[recipient] {username} cannot decrypt '{file_id}' -> DENIED")
            sys.exit(1)
        print(f"[recipient] {username} decrypted '{file_id}' locally -> "
              f"{destination} ({written} bytes)")
        sys.exit(0)
    print(__doc__)
    print(f"Start the server first:  cd backend && python manage.py runserver")
    print(f"    (expects {DEFAULT_BASE_URL})")
    print("Then:  python recipient_client.py <file_id> <username> [save-to-path]")
