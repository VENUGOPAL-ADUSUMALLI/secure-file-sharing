"""
pre_recipient_client.py -- a recipient's LOCAL app for proxy-re-encrypted files.

The PRE counterpart to recipient_client.py.  Same guarantee, reached a
different way:

    NOTHING DECRYPTED IS EVER SENT BACK TO THE SERVER.  After logging in, this
    script issues ONE read-only GET and then does all its work in this process.  The DEK is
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
    you     : chunked_crypto decrypts the file with the DEK (here, locally)

Several proxies (T-of-N)
------------------------
A file can split each delegation across N proxies so that no single one has to
be trusted.  Then the file fetch carries no cfrag at all: this script asks the
proxies one by one, each transforms the capsule with its own kfrag fragment,
and as soon as T of them have answered the DEK can be recovered.  Fewer than T
cfrags recover nothing -- which is also why fewer than T dishonest proxies
cannot keep a revoked reader alive.

The step that makes revocation cheap is invisible from here: if the owner
revoked you, the server simply has no kfrag to transform with, so the fetch
returns 403.  No file was re-encrypted and nobody else's key changed to lock
you out.

The recipient's own Umbral secret key comes from THIS DEVICE's keystore
(client_keystore.py).  The server has no copy of it.  The same key signs the
login challenge that proves to the server who is asking -- there is no name in
the request, so this script can only ever fetch its own user's cfrag.

Usage
-----
    python pre_recipient_client.py <file_id> <username>
"""

from __future__ import annotations

import base64
import sys

# --- the file's own encryption: chunked, streamed --------------------------
import blob_transfer
import chunked_crypto

# --- the PRE mechanism -----------------------------------------------------
import pre_sharing

# Transport is shared with the other client scripts -- one client library.
from owner_client import (
    DEFAULT_BASE_URL,
    ClientAuthError,
    HttpTransport,
    OwnerClientError,
    load_own_umbral_key,
)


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
    try:
        # Prove we hold `username`'s key; the server then answers for them.
        transport.act_as(username)
    except ClientAuthError:
        return None

    status, body = transport.get(f"/api/pre/file/{file_id}/")
    if status == 403:
        return None
    if status >= 400:
        raise PRERecipientClientError(
            f"fetch of '{file_id}' failed ({status}): {body.get('detail', body)}")
    return body


# ===========================================================================
# Step 2: recover the DEK and decrypt -- all local
# ===========================================================================


def collect_cfrags(file_id: str, shares: int, threshold: int, *, transport) -> list:
    """Ask the proxies for their cfrags until `threshold` of them have answered.

    Each proxy is asked separately and answers only for itself.  A proxy that
    has no kfrag for us (it was told to delete it, or never had one) answers
    403 and we move on to the next.  Returns however many we got -- the caller
    decides whether that is enough.
    """
    cfrags = []
    for proxy_id in range(shares):
        if len(cfrags) >= threshold:
            break
        status, body = transport.get(f"/api/pre/proxy/{proxy_id}/cfrag/{file_id}/")
        if status == 200:
            cfrags.append(pre_sharing.cfrag_from_bytes(base64.b64decode(body["cfrag_b64"])))
    return cfrags


def recover_dek(file_id: str, username: str, *, transport=None) -> tuple[dict, bytes] | None:
    """Fetch our own access to a PRE file and recover its DEK on this machine.

    Returns (the server's answer, the DEK), or None if this user has no valid
    kfrag or this device has no key for them.
    """
    transport = transport or HttpTransport()

    payload = fetch_own_access(file_id, username, transport=transport)
    if payload is None:
        return None

    capsule = pre_sharing.capsule_from_bytes(base64.b64decode(payload["capsule_b64"]))
    dek_ciphertext = base64.b64decode(payload["dek_ciphertext_b64"])
    owner_pk = pre_sharing.public_key_from_bytes(
        base64.b64decode(payload["owner_public_key_b64"]))

    try:
        own_secret_key = _load_own_umbral_key(username)
    except OwnerClientError:
        # No key for this user on this device: a cfrag alone opens nothing.
        return None

    try:
        if payload.get("is_owner"):
            # The owner opens their own capsule directly -- no proxy needed.
            dek = pre_sharing.owner_decrypt(capsule, dek_ciphertext, own_secret_key)
        else:
            threshold = payload.get("threshold", 1)
            if "cfrag_b64" in payload:
                # Single proxy: the storage server is the proxy, and its cfrag
                # came with the file.
                cfrags = [pre_sharing.cfrag_from_bytes(base64.b64decode(payload["cfrag_b64"]))]
            else:
                # T-of-N: collect cfrags from the proxies themselves.
                cfrags = collect_cfrags(file_id, payload["shares"], threshold,
                                        transport=transport)
            if len(cfrags) < threshold:
                print(f"[pre-recipient] only {len(cfrags)} of the {threshold} proxies "
                      f"needed would re-encrypt for {username}")
                return None
            # Combine the proxies' cfrags with OUR secret key. No proxy could
            # have done this step: none of them has this key.
            dek = pre_sharing.recipient_decrypt(
                capsule, cfrags, dek_ciphertext, own_secret_key, owner_pk)
    except Exception:
        # Verification or decryption failed -- treat as denied, as the other
        # mechanisms' clients do.
        return None

    # The DEK now exists only in this process.
    return payload, dek


def download(file_id: str, username: str, *, transport=None) -> bytes | None:
    """Read a PRE-shared file as `username`, decrypting on this machine.

    Returns the plaintext, or None if this user has no valid kfrag.  The
    file is opened with the same chunked decryption every mechanism uses; the
    whole plaintext is held in memory, so for a large file use download_to.
    """
    transport = transport or HttpTransport()
    access = recover_dek(file_id, username, transport=transport)
    if access is None:
        return None
    payload, dek = access
    try:
        return blob_transfer.open_bytes(transport, payload, dek)
    except (chunked_crypto.ChunkedCryptoError, blob_transfer.TransferError):
        return None


def download_to(file_id: str, username: str, destination, *, transport=None) -> int | None:
    """Read a PRE-shared file straight to disk, a chunk at a time.

    `destination` appears only if every chunk authenticated.  Returns the
    bytes written, or None if this user cannot decrypt the file.
    """
    transport = transport or HttpTransport()
    access = recover_dek(file_id, username, transport=transport)
    if access is None:
        return None
    payload, dek = access
    try:
        return blob_transfer.open_to_file(transport, payload, dek, destination)
    except (chunked_crypto.ChunkedCryptoError, blob_transfer.TransferError):
        return None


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
