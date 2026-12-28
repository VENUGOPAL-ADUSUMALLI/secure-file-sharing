"""
pre_recipient_client.py -- a recipient's LOCAL app for proxy-re-encrypted files.

The PRE counterpart to recipient_client.py.  Same guarantee, reached a
different way:

    NOTHING DECRYPTED IS EVER SENT BACK TO THE SERVER.  This script issues ONE
    read-only GET and then does all its work in this process.  The DEK is
    reconstructed here, the file is decrypted here, and both are discarded
    here.  Neither the plaintext nor the DEK crosses the network in either
    direction.

How this differs from recipient_client.py
-----------------------------------------
Under the naive mechanism the server hands you a DEK wrapped with your RSA
public key, and you unwrap it.  Under PRE the server hands you a `cfrag`: a
capsule that the server TRANSFORMED to be openable by you, without the server
being able to open it itself.  You combine that cfrag with your own Umbral
secret key to recover the DEK.

    server  : capsule + your kfrag  ->  cfrag        (no private key involved)
    you     : cfrag + your secret key  ->  DEK       (here, locally)
    you     : file_crypto.decrypt_file(blob, DEK)    (here, locally)

The step that makes revocation cheap is invisible from here: if the owner
revoked you, the server simply has no kfrag to transform with, so the fetch
returns 403.  No file was re-encrypted and nobody else's key changed to lock
you out.

Simulation caveat (unchanged, BACKEND.md section 5a): the recipient's own
Umbral secret key is read from the server's DB via load_umbral_secret_key(),
standing in for a client app that remembers its own key.  Only ever this one
user's own key.

Usage
-----
    python pre_recipient_client.py <file_id> <username>
"""

from __future__ import annotations

import base64
import sys

# --- the pre-existing, unmodified file encryption --------------------------
from file_crypto import decrypt_file

# --- the PRE mechanism -----------------------------------------------------
import pre_sharing

# Transport is shared with the other client scripts -- one client library.
from owner_client import DEFAULT_BASE_URL, HttpTransport, load_own_umbral_key, lookup_mechanism


class PRERecipientClientError(Exception):
    """Something went wrong that is not simply "you do not have access"."""


def _load_own_umbral_key(username: str):
    """This user's OWN Umbral secret key. Never anybody else's.

    The loader is shared with owner_client.py -- one client library, one place
    that knows where this device keeps its key.
    """
    return load_own_umbral_key(username)


# ===========================================================================
# Step 1: fetch our own access (the server does the proxy step for us)
# ===========================================================================


def fetch_own_access(file_id: str, username: str, *, transport=None) -> dict | None:
    """GET the ciphertext, the sealed DEK, and a cfrag minted for us.

    Read-only, and the only network call this module makes.  Returns None on
    403 -- meaning the server holds no kfrag for us, i.e. we were never shared
    with or we have been revoked.

    Note what comes back: ciphertext and a transformed capsule.  Nothing in
    this response is readable by the server that sent it.
    """
    transport = transport or HttpTransport()

    status, body = transport.get(f"/api/pre/file/{file_id}/", {"as_user": username})
    if status == 403:
        return None
    if status >= 400:
        raise PRERecipientClientError(
            f"fetch of '{file_id}' failed ({status}): {body.get('detail', body)}")
    return body


# ===========================================================================
# Step 2: recover the DEK and decrypt -- all local
# ===========================================================================


def download(file_id: str, username: str, *, transport=None) -> bytes | None:
    """Read a PRE-shared file as `username`, decrypting on this machine.

    Returns the plaintext, or None if this user has no valid kfrag.
    """
    transport = transport or HttpTransport()

    payload = fetch_own_access(file_id, username, transport=transport)
    if payload is None:
        return None

    blob = base64.b64decode(payload["blob_b64"])
    capsule = pre_sharing.capsule_from_bytes(base64.b64decode(payload["capsule_b64"]))
    dek_ciphertext = base64.b64decode(payload["dek_ciphertext_b64"])
    owner_pk = pre_sharing.public_key_from_bytes(
        base64.b64decode(payload["owner_public_key_b64"]))

    own_secret_key = _load_own_umbral_key(username)

    try:
        if payload.get("is_owner"):
            # The owner opens their own capsule directly -- no proxy needed.
            dek = pre_sharing.owner_decrypt(capsule, dek_ciphertext, own_secret_key)
        else:
            # Combine the server's cfrag with OUR secret key. The server could
            # not have done this step: it does not have this key.
            cfrag = pre_sharing.cfrag_from_bytes(base64.b64decode(payload["cfrag_b64"]))
            dek = pre_sharing.recipient_decrypt(
                capsule, [cfrag], dek_ciphertext, own_secret_key, owner_pk)
    except Exception:
        # Verification or decryption failed -- treat as denied, mirroring the
        # None that try_decrypt_as returns in the other mechanisms.
        return None

    # The DEK now exists only in this process. Decrypt with the SAME unchanged
    # file_crypto function the other two mechanisms use.
    return decrypt_file(blob, dek)


# ===========================================================================
# Step 3: show it
# ===========================================================================


def show(file_id: str, username: str, *, transport=None) -> bytes | None:
    """Decrypt locally and display -- "the app now shows you the file"."""
    plaintext = download(file_id, username, transport=transport)

    if plaintext is None:
        print(f"[pre-recipient] {username} cannot decrypt '{file_id}' -> DENIED")
        return None

    try:
        rendered = plaintext.decode()
    except UnicodeDecodeError:
        rendered = f"<{len(plaintext)} bytes of binary>"
    print(f"[pre-recipient] {username} decrypted '{file_id}' locally:")
    print(rendered)
    return plaintext


if __name__ == "__main__":
    if len(sys.argv) == 3:
        file_id, username = sys.argv[1:3]
        sys.exit(0 if show(file_id, username) is not None else 1)
    print(__doc__)
    print(f"Start the server first:  cd backend && python manage.py runserver")
    print(f"    (expects {DEFAULT_BASE_URL})")
    print("Then:  python pre_recipient_client.py <file_id> <username>")
