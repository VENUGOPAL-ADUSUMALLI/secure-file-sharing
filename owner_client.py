"""
owner_client.py -- what a real file owner's LOCAL app does: upload, share, revoke.

This is the piece that makes the system genuinely end-to-end encrypted.  Every
operation that needs plaintext, a DEK or a private key happens here, in the
owner's process.  The server is handed only the finished artefacts.

    UPLOAD   encrypt the file and wrap/seal the DEK locally, then POST the
             ciphertext and the wrapped keys.            /api/<mechanism>/upload/
    SHARE    naive: unwrap our own DEK, wrap it for one more public key.
             tree:  put the newcomer at a free leaf of the key tree.
             pre:   mint a kfrag with our own Umbral secret key.
             POST the one wrapped key / the few links / the one kfrag.
                                                         /api/<mechanism>/share/
    REVOKE   fetch -> decrypt, re-encrypt and re-wrap locally -> commit.
                                                 /api/<mechanism>/commit-revoke/

There is no request in this file that carries plaintext, and no field in any of
those endpoints through which plaintext could travel.

The two-step revocation protocol
--------------------------------
  1. FETCH   GET /api/<mechanism>/file/<file_id>/      (as the logged-in owner)
             The server returns the current ciphertext blob and the OWNER'S OWN
             wrapped key -- never another user's private key material.

  2. LOCAL   Everything in between happens here and only here:
                unwrap our own DEK        (users.User.unwrap_key)
                new DEK; re-encrypt the   (chunked_crypto, streamed through
                file chunk by chunk        blob_transfer.reseal)
                re-key for the survivors  (RSA wraps, or lkh_tree.revoke)
             The revocation runs in this local script, not on a server.  A
             large file is decrypted and re-encrypted a chunk at a time, so
             its plaintext is never whole in memory and never written to disk.

  3. COMMIT  POST /api/<mechanism>/commit-revoke/
             We upload only the finished artefacts: the new ciphertext and the
             new wrapped keys (for the tree: the few links that changed).
             The server stores them.  It runs no revocation code.

What this script needs from the server, and why it is safe
----------------------------------------------------------
To wrap a DEK for other people the owner needs their PUBLIC keys.  Those come
from GET /api/users/<name>/public-key/ -- a normal key directory (RSA key for
the naive mechanism, Umbral key for PRE).  Public keys are not secrets, and
using them means this script builds wrap-only User objects and never touches
anyone else's private key.

Where the owner's own keys come from
------------------------------------
From THIS DEVICE's keystore (client_keystore.py, ~/.vault-keys by default) and
nowhere else.  The keys are generated here by `register`, the private halves
never leave this machine, and the server is told the public halves only.  This
script imports nothing from the Django backend: it is a separate program that
talks to the server over HTTP.

Who the server thinks we are
----------------------------
Whoever we can PROVE we are.  Before its first request for a user, the
transport logs in: it asks for a nonce, signs it with that user's own secret
key from the keystore, and receives a token (see auth_protocol.py).  Requests
no longer carry an `owner` or `as_user` name -- the server takes the caller's
identity from the token, so this script cannot act as anyone whose key this
device does not hold.

Usage
-----
    python owner_client.py register Alice
    python owner_client.py upload naive report.pdf Alice ./report.txt Alice,Bob,Carol
    python owner_client.py upload pre   pre.pdf    alice ./report.txt bob,carol
    python owner_client.py upload pre   safe.pdf   alice ./report.txt bob,carol 2of3
    python owner_client.py share  pre.pdf alice dave
    python owner_client.py revoke report.pdf Alice Bob
    python owner_client.py report.pdf Alice Bob      # same as `revoke`

Attribute-based encryption (a policy instead of a list of people):

    python owner_client.py abe-grant  alice bob finance,manager
    python owner_client.py abe-upload plan.pdf alice ./plan.txt "finance and manager"
    python owner_client.py abe-revoke alice bob finance
"""

from __future__ import annotations

import base64
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# --- the crypto modules ----------------------------------------------------
import abe_policy
import auth_protocol
import blob_transfer
import chunked_crypto
import client_keystore
import lkh_tree
import pre_sharing
from cryptography.hazmat.primitives import serialization
from file_crypto import decrypt_file, encrypt_file, generate_dek
from users import User

DEFAULT_BASE_URL = "http://127.0.0.1:8000"


class OwnerClientError(Exception):
    """Something the owner cannot do: refused locally, or refused by the server.

    `status` and `body` are the server's answer when the refusal came back over
    HTTP, and None when this client stopped before sending anything.
    """

    def __init__(self, message: str, status: int | None = None, body: dict | None = None):
        super().__init__(message)
        self.status = status
        self.body = body


# ===========================================================================
# Transport
# ===========================================================================
#
# The client talks to the server through a tiny transport object with .get()
# and .post_json().  Real runs use HttpTransport below; the Django tests pass
# in a transport backed by APIClient so the same client code is exercised.


class ClientAuthError(OwnerClientError):
    """This device could not log in as that user.

    Either it holds no key for them, or the server does not know them, or the
    server rejected the signature.  Whichever it is, the answer to "can this
    device act as that user?" is no.
    """


def login(transport, username: str) -> str:
    """Prove to the server that this device holds `username`'s key. Returns a token.

    challenge -> sign locally -> token.  The secret key is read from this
    device's keystore, used to sign one nonce, and never sent anywhere.
    """
    try:
        secret_key = client_keystore.load_umbral_secret_key(username)
    except client_keystore.KeystoreError as exc:
        raise ClientAuthError(str(exc))

    status, body = transport.post_json("/api/auth/challenge/", {"username": username})
    if status >= 400:
        raise ClientAuthError(
            f"login as '{username}' failed ({status}): {body.get('detail', body)}", status, body)

    signature = auth_protocol.sign_login(secret_key, username, body["nonce"])
    status, body = transport.post_json("/api/auth/token/", {
        "username": username,
        "nonce": body["nonce"],
        "signature_b64": base64.b64encode(signature).decode(),
    })
    if status >= 400:
        raise ClientAuthError(
            f"login as '{username}' failed ({status}): {body.get('detail', body)}", status, body)
    return body["token"]


class Session:
    """Mixin for transports: remembers who we are logged in as.

    `act_as(username)` logs in the first time a user is needed and afterwards
    attaches that user's token to every request.  A transport only has to call
    self.auth_headers() when it builds a request.
    """

    def act_as(self, username: str) -> None:
        tokens = self.__dict__.setdefault("_tokens", {})
        if username not in tokens:
            # The two login requests themselves go out unauthenticated.
            self._token = None
            tokens[username] = login(self, username)
        self._token = tokens[username]

    def auth_headers(self) -> dict:
        token = getattr(self, "_token", None)
        return {"Authorization": f"Token {token}"} if token else {}


class HttpTransport(Session):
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
        return self._send(urllib.request.Request(
            url, headers=self.auth_headers(), method="GET"))

    def post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        request = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", **self.auth_headers()},
            method="POST",
        )
        return self._send(request)

    # -- large files: raw ciphertext in, raw ciphertext out (blob_transfer.py) --

    def put_bytes(self, path: str, data: bytes, headers: dict | None = None) -> tuple[int, dict]:
        """PUT one part of a ciphertext as a raw request body."""
        request = urllib.request.Request(
            self.base_url + path,
            data=bytes(data),
            headers={"Content-Type": "application/octet-stream", **(headers or {}),
                     **self.auth_headers()},
            method="PUT",
        )
        return self._send(request)

    def delete(self, path: str) -> tuple[int, dict]:
        return self._send(urllib.request.Request(
            self.base_url + path, headers=self.auth_headers(), method="DELETE"))

    def get_stream(self, path: str, read_size: int = 256 * 1024):
        """GET a ciphertext as a stream: (status, iterator of bytes).

        On an error status the second item is the decoded error body instead.
        The response is read piece by piece, never whole.
        """
        request = urllib.request.Request(
            self.base_url + path, headers=self.auth_headers(), method="GET")
        try:
            response = urllib.request.urlopen(request)
        except urllib.error.HTTPError as exc:
            body = exc.read()
            try:
                return exc.code, json.loads(body or b"{}")
            except json.JSONDecodeError:
                return exc.code, {"detail": body.decode(errors="replace")}

        def pieces():
            with response:
                while True:
                    piece = response.read(read_size)
                    if not piece:
                        return
                    yield piece

        return response.status, pieces()


def _require_ok(status: int, body: dict, what: str) -> dict:
    if status >= 400:
        detail = body.get("detail", body) if isinstance(body, dict) else body
        raise OwnerClientError(f"{what} failed ({status}): {detail}", status, body)
    return body


# ===========================================================================
# Local key handling
# ===========================================================================


def load_own_user(username: str) -> User:
    """Load THIS user's OWN RSA private key from this device's keystore.

    Shared by owner_client and recipient_client: both need exactly one private
    key, their own.  Other users' keys are only ever fetched as PUBLIC keys,
    via wrap_only_user() below.
    """
    try:
        return client_keystore.load_user(username)
    except client_keystore.KeystoreError as exc:
        raise OwnerClientError(str(exc))


def load_own_umbral_key(username: str):
    """Load THIS user's OWN Umbral secret key from this device's keystore.

    Needed for two things only: minting a kfrag when sharing a PRE file, and
    opening a PRE file we were given access to.
    """
    try:
        return client_keystore.load_umbral_secret_key(username)
    except client_keystore.KeystoreError as exc:
        raise OwnerClientError(str(exc))


def register(username: str, *, transport=None) -> dict:
    """Create an identity on THIS device and register its PUBLIC keys.

    The keypairs are generated here (client_keystore.create).  The request
    carries the two public keys and nothing else -- the server never receives,
    and so can never store, a private key.

    If this device already holds a key for `username` (for instance the server
    was reset but the keystore was kept), that existing identity is registered
    rather than replaced.
    """
    transport = transport or HttpTransport()
    created = not client_keystore.exists(username)
    public = (client_keystore.create(username) if created
              else client_keystore.public_material(username))

    status, body = transport.post_json("/api/users/", {"username": username, **public})
    if status >= 400:
        if created:
            # The server refused (e.g. the name is taken): do not leave behind
            # a brand-new key that could never be used.
            client_keystore.delete(username)
        _require_ok(status, body, f"registration of '{username}'")
    return {"username": username, "status": status, "response": body,
            "keystore": str(client_keystore.path_for(username))}


def wrap_only_user(name: str, public_key_pem: str) -> User:
    """Build a users.User that can wrap_key() but has no private key at all.

    Wrapping a DEK for someone calls user.wrap_key(), which touches nothing
    but the public key -- so a wrap-only object is enough to wrap the DEK for
    a recipient.  Setting private_key to None makes that explicit: if any
    code path ever tried to unwrap as this user, it would fail loudly instead
    of silently succeeding.
    """
    user = User.__new__(User)
    user.name = name
    user.private_key = None
    user.public_key = serialization.load_pem_public_key(public_key_pem.encode())
    return user


# ===========================================================================
# Step 1: fetch
# ===========================================================================


def fetch_current_file(file_id: str, owner_username: str, mechanism: str | None = None,
                       *, transport=None) -> dict:
    """GET the current ciphertext and the owner's own wrapped key.

    Nothing here can be decrypted by the server or by anyone but the owner.
    If `mechanism` is omitted we look it up from /api/files/<file_id>/ first.
    """
    transport = transport or HttpTransport()
    transport.act_as(owner_username)

    if mechanism is None:
        mechanism = lookup_mechanism(transport, file_id)

    # No name in the request: the server answers for whoever the token says.
    status, body = transport.get(f"/api/{mechanism}/file/{file_id}/")
    payload = _require_ok(status, body, f"fetch of '{file_id}'")
    payload["mechanism"] = mechanism
    return payload


def file_summary(transport, file_id: str) -> dict:
    """One file's metadata -- mechanism, owner, split. No keys, no ciphertext."""
    status, body = transport.get(f"/api/files/{file_id}/")
    if status == 404:
        raise OwnerClientError(f"no such file '{file_id}'", status, body)
    return _require_ok(status, body, f"lookup of '{file_id}'")


def lookup_mechanism(transport, file_id: str) -> str:
    """Ask which mechanism a file uses. Metadata only -- no keys, no ciphertext."""
    return file_summary(transport, file_id)["mechanism"]


def _fetch_public_key(transport, username: str) -> str:
    status, body = transport.get(f"/api/users/{username}/public-key/")
    return _require_ok(status, body, f"public key lookup for '{username}'")["public_key_pem"]


def _fetch_public_keys(transport, usernames: list[str]) -> dict[str, str]:
    """Look up MANY users' RSA public keys in one request: {username: PEM}.

    Wrapping a key for every member of a group needs every member's public
    key.  Asking for them one at a time costs a round trip per member; this
    asks once.
    """
    names = list(dict.fromkeys(usernames))
    if not names:
        return {}
    status, body = transport.post_json("/api/users/public-keys/", {"usernames": names})
    keys = _require_ok(status, body, "public key lookup")["keys"]
    return {name: keys[name]["public_key_pem"] for name in names}


def _wrappers_for(transport, usernames: list[str]) -> dict[str, User]:
    """{username: a wrap-only User} for everyone named, from one directory lookup."""
    return {name: wrap_only_user(name, pem)
            for name, pem in _fetch_public_keys(transport, usernames).items()}


def _fetch_umbral_public_key(transport, username: str):
    """Look up someone's Umbral PUBLIC key in the key directory (for PRE)."""
    status, body = transport.get(f"/api/users/{username}/public-key/")
    encoded = _require_ok(
        status, body, f"public key lookup for '{username}'").get("umbral_public_key_b64")
    if not encoded:
        raise OwnerClientError(f"'{username}' has no Umbral public key in the directory")
    return pre_sharing.public_key_from_bytes(base64.b64decode(encoded))


def _b64(raw: bytes) -> str:
    return base64.b64encode(bytes(raw)).decode()


# ===========================================================================
# The file's ciphertext -- encrypted here, in chunks, whatever its size
# ===========================================================================
#
# chunked_crypto.py encrypts; blob_transfer.py delivers.  A small ciphertext
# rides inside the request (`blob_b64`); a large one is sent ahead in parts and
# the request names it (`blob_upload`).  `plaintext` below may therefore be
# bytes, a path, or an open file -- a path or file is read a chunk at a time.


def _send_blob(transport, plaintext, dek: bytes) -> dict:
    """Encrypt `plaintext` under `dek` and deliver it; the fields for the request."""
    try:
        return blob_transfer.send(transport, plaintext, dek)
    except blob_transfer.TransferError as exc:
        raise OwnerClientError(str(exc), exc.status, exc.body)


def _reseal_blob(transport, payload: dict, old_dek: bytes, new_dek: bytes,
                 owner_username: str) -> dict:
    """Re-encrypt a stored file under a new DEK, streamed; the fields for the request."""
    try:
        return blob_transfer.reseal(transport, payload, old_dek, new_dek)
    except chunked_crypto.ChunkedCryptoError:
        raise OwnerClientError(
            f"'{owner_username}' could not decrypt '{payload['file_id']}' locally")
    except blob_transfer.TransferError as exc:
        raise OwnerClientError(str(exc), exc.status, exc.body)


def _post_with_blob(transport, path: str, body: dict) -> tuple[int, dict]:
    """POST a request that names a ciphertext; drop the ciphertext if it is refused."""
    status, response = transport.post_json(path, body)
    if status >= 400:
        blob_transfer.discard(transport, body)
        for update in (body.get("files") or {}).values():
            blob_transfer.discard(transport, update)
    return status, response


# ===========================================================================
# UPLOAD -- encrypt here, send only ciphertext
# ===========================================================================
#
# Each function below encrypts on this machine and then POSTs what it
# produced.  The plaintext and the DEK never leave this process; the request
# bodies have no field that could carry them.
#
# `plaintext` may be bytes, a path, or an open binary file.  Give a path for a
# large file: it is then read and encrypted one chunk at a time.


def upload_naive(file_id: str, owner_username: str, plaintext: bytes,
                 recipients: list[str], *, transport=None) -> dict:
    """Encrypt a file and wrap its DEK once per recipient -- on this machine.

    The owner is always wrapped for, whether or not they were listed: revoking
    and sharing both start by unwrapping the DEK with the owner's own key, so
    an owner holding no key could never do either.
    """
    transport = transport or HttpTransport()
    transport.act_as(owner_username)
    names = list(dict.fromkeys([owner_username, *recipients]))

    # PUBLIC keys only -- wrapping a DEK needs nothing else, for anybody.
    wrappers = _wrappers_for(transport, names)
    users = [wrappers[name] for name in names]

    # New DEK; the file encrypted under it in chunks; the DEK wrapped once per
    # recipient with RSA-OAEP.  All in this process.
    dek = generate_dek()
    body = {
        "file_id": file_id,
        **_send_blob(transport, plaintext, dek),
        "wrapped_keys": {name: _b64(user.wrap_key(dek)) for name, user in zip(names, users)},
    }
    status, response = _post_with_blob(transport, "/api/naive/upload/", body)
    return {
        "mechanism": "naive",
        "recipients": names,
        "status": status,
        "response": _require_ok(status, response, f"upload of '{file_id}'"),
    }


def _b64_links(links: dict) -> dict:
    return {node: {child: _b64(ct) for child, ct in by_child.items()}
            for node, by_child in links.items()}


def upload_tree(file_id: str, owner_username: str, plaintext: bytes,
                recipients: list[str], *, transport=None) -> dict:
    """Encrypt a file and build its whole key tree -- on this machine.

    The owner is the group manager, so this is where the tree secret is made.
    Every node key derives from it (lkh_tree).  What gets sent is ciphertext
    only: each member's leaf key wrapped under THEIR RSA public key, each node
    key encrypted under its children's keys, the DEK encrypted under the root
    key, and the tree secret wrapped under OUR OWN public key so that only we
    can ever rebuild the tree.  The server receives no usable key.

    The owner is always a member: they manage the tree, and they read their own
    file by climbing from their leaf like everyone else.
    """
    transport = transport or HttpTransport()
    transport.act_as(owner_username)
    names = list(dict.fromkeys([owner_username, *recipients]))

    # PUBLIC keys only -- a leaf key is wrapped for its member, by anyone.
    wrappers = _wrappers_for(transport, names)

    secret = lkh_tree.new_secret()
    topology = lkh_tree.create(names)
    links, link_ops = lkh_tree.all_links(secret, topology)

    dek = generate_dek()

    body = {
        "file_id": file_id,
        **_send_blob(transport, plaintext, dek),
        "height": topology["height"],
        "members": topology["members"],
        "versions": topology["versions"],
        "links": _b64_links(links),
        "leaf_wraps": {
            name: _b64(wrappers[name].wrap_key(lkh_tree.leaf_key(secret, topology, name)))
            for name in names
        },
        "wrapped_dek_b64": _b64(encrypt_file(dek, lkh_tree.root_key(secret, topology))),
        "manager_secret_b64": _b64(wrappers[owner_username].wrap_key(secret)),
    }
    status, response = _post_with_blob(transport, "/api/tree/upload/", body)
    return {
        "mechanism": "tree",
        "recipients": names,
        "tree_height": topology["height"],
        "key_encryptions": link_ops,
        "status": status,
        "response": _require_ok(status, response, f"upload of '{file_id}'"),
    }


def upload_pre(file_id: str, owner_username: str, plaintext: bytes,
               recipients: list[str] | None = None, *, threshold: int = 1, shares: int = 1,
               transport=None) -> dict:
    """Encrypt a file and seal its DEK once under OUR Umbral key -- on this machine.

    The file encryption is the same as the other two mechanisms.  The DEK is
    then sealed under the owner's own Umbral PUBLIC key, producing the capsule
    the server will store and never be able to open.  Any `recipients` are
    shared with afterwards (see share_pre) -- sharing is a separate step under
    PRE, and stays one.

    `threshold` / `shares` choose how every delegation of this file is split
    across proxies: with shares=N and threshold=T each recipient's
    re-encryption key is cut into N fragments, one per proxy, and a reader
    needs cfrags from T of them.  The default, 1-of-1, is a single proxy --
    which one misbehaving proxy can undermine on its own.
    """
    transport = transport or HttpTransport()
    transport.act_as(owner_username)
    if not 1 <= threshold <= shares:
        raise OwnerClientError("the threshold must be between 1 and the number of shares")

    # Sealing needs only the PUBLIC half of our key, so nothing secret is
    # loaded for an upload.
    owner_pk = _fetch_umbral_public_key(transport, owner_username)

    dek = generate_dek()
    capsule, dek_ciphertext = pre_sharing.encrypt_dek_for_owner(dek, owner_pk)

    body = {
        "file_id": file_id,
        **_send_blob(transport, plaintext, dek),
        "capsule_b64": _b64(pre_sharing.capsule_to_bytes(capsule)),
        "dek_ciphertext_b64": _b64(dek_ciphertext),
        "owner_public_key_b64": _b64(pre_sharing.public_key_to_bytes(owner_pk)),
    }
    if shares > 1:
        body["threshold"], body["shares"] = threshold, shares
    status, response = _post_with_blob(transport, "/api/pre/upload/", body)
    response = _require_ok(status, response, f"upload of '{file_id}'")

    shared = []
    for recipient in recipients or []:
        result = share_pre(file_id, owner_username, recipient,
                           split=(threshold, shares), transport=transport)
        # Each share returns the file's current summary; keep the latest.
        response = {k: v for k, v in result["response"].items()
                    if k not in ("shared_with", "proxy")}
        shared.append(recipient)

    return {
        "mechanism": "pre",
        "recipients": shared,
        "threshold": threshold,
        "shares": shares,
        "status": status,
        "response": response,
    }


def upload(mechanism: str, file_id: str, owner_username: str, plaintext: bytes,
           recipients: list[str] | None = None, *, threshold: int = 1, shares: int = 1,
           transport=None) -> dict:
    """Dispatch to the right local upload for `mechanism`.

    `threshold` / `shares` apply to the pre mechanism only (see upload_pre).
    """
    transport = transport or HttpTransport()
    recipients = list(recipients or [])
    if mechanism == "naive":
        return upload_naive(file_id, owner_username, plaintext, recipients, transport=transport)
    if mechanism == "tree":
        return upload_tree(file_id, owner_username, plaintext, recipients, transport=transport)
    if mechanism == "pre":
        return upload_pre(file_id, owner_username, plaintext, recipients,
                          threshold=threshold, shares=shares, transport=transport)
    if mechanism == "abe":
        return upload_abe_group(file_id, owner_username, plaintext, recipients, transport=transport)
    raise OwnerClientError(f"unknown mechanism '{mechanism}' (expected naive, tree, pre or abe)")


# ===========================================================================
# SHARE after upload -- one new key, nothing re-encrypted
# ===========================================================================


def share_naive(file_id: str, owner_username: str, recipient: str,
                *, transport=None) -> dict:
    """Give one more person access to a naive file, entirely on this machine.

    Unwrap the DEK with our own private key, wrap it again under the new
    recipient's PUBLIC key, and send that one wrapped key.  The file is not
    re-encrypted and nobody else's key changes: adding a recipient costs one
    unwrap and one wrap however large the group already is.
    """
    transport = transport or HttpTransport()

    payload = fetch_current_file(file_id, owner_username, "naive", transport=transport)
    recipients = payload.get("recipients")
    if recipients is None:
        raise OwnerClientError(f"'{owner_username}' is not the owner of '{file_id}'")
    if recipient in recipients:
        raise OwnerClientError(f"'{recipient}' already has access to '{file_id}'")

    # Looked up first, so an unknown recipient fails before we touch our key.
    newcomer = wrap_only_user(recipient, _fetch_public_key(transport, recipient))

    # --- LOCAL: the DEK exists only inside this function --------------------
    owner = load_own_user(owner_username)
    dek = owner.unwrap_key(base64.b64decode(payload["wrapped_key_b64"]))
    wrapped_for_newcomer = newcomer.wrap_key(dek)

    body = {
        "file_id": file_id,
        "recipient": recipient,
        "wrapped_key_b64": _b64(wrapped_for_newcomer),
    }
    status, response = transport.post_json("/api/naive/share/", body)
    return {
        "mechanism": "naive",
        "shared_with": recipient,
        "status": status,
        "response": _require_ok(status, response, f"share of '{file_id}'"),
    }


def _open_tree_as_manager(payload: dict, owner_username: str, file_id: str):
    """Unwrap the tree secret with OUR private key. Returns (secret, topology).

    Only the owner's fetch carries the wrapped secret, and only the owner's
    private key opens it -- this is the step that makes us the group manager.
    """
    if "manager_secret_b64" not in payload:
        raise OwnerClientError(f"'{owner_username}' is not the owner of '{file_id}'")
    owner = load_own_user(owner_username)
    try:
        secret = owner.unwrap_key(base64.b64decode(payload["manager_secret_b64"]))
    except Exception:
        raise OwnerClientError(f"'{owner_username}' could not open the tree secret of '{file_id}'")
    topology = {
        "height": payload["height"],
        "members": dict(payload["members"]),
        "versions": dict(payload["versions"]),
    }
    return secret, topology


def share_tree(file_id: str, owner_username: str, recipient: str,
               *, transport=None) -> dict:
    """Give one more person access to a tree file, entirely on this machine.

    The newcomer is put at a free leaf (lkh_tree.join): their leaf key is
    wrapped under THEIR RSA public key and the leaf is connected to the keys
    the tree already uses.  Nothing is rotated and the file is not re-encrypted
    -- typically ONE link, however large the group is.

    If the tree was full it grows a level, which creates a new root key; the
    32-byte DEK is then re-wrapped under it.  Still no file re-encryption.
    """
    transport = transport or HttpTransport()

    payload = fetch_current_file(file_id, owner_username, "tree", transport=transport)
    secret, topology = _open_tree_as_manager(payload, owner_username, file_id)
    if recipient in topology["members"]:
        raise OwnerClientError(f"'{recipient}' already has access to '{file_id}'")

    # Looked up first, so an unknown recipient fails before we change anything.
    newcomer = wrap_only_user(recipient, _fetch_public_key(transport, recipient))

    # --- LOCAL ---------------------------------------------------------------
    new_topology, patch, operations, grew = lkh_tree.join(secret, topology, recipient)

    body = {
        "file_id": file_id,
        "recipient": recipient,
        "height": new_topology["height"],
        "leaf": new_topology["members"][recipient],
        "versions": patch["versions"],
        "links": _b64_links(patch["links"]),
        "leaf_wrap_b64": _b64(newcomer.wrap_key(lkh_tree.leaf_key(secret, new_topology, recipient))),
    }
    if grew:
        # New root key: move the DEK under it. The file is untouched.
        dek = decrypt_file(base64.b64decode(payload["wrapped_dek_b64"]),
                           lkh_tree.root_key(secret, topology))
        body["wrapped_dek_b64"] = _b64(
            encrypt_file(dek, lkh_tree.root_key(secret, new_topology)))
        operations += 1

    status, response = transport.post_json("/api/tree/share/", body)
    return {
        "mechanism": "tree",
        "shared_with": recipient,
        "key_encryptions": operations,
        "tree_grew": grew,
        "status": status,
        "response": _require_ok(status, response, f"share of '{file_id}'"),
    }


def _pre_split(transport, file_id: str) -> tuple[int, int]:
    """(threshold, shares) of a PRE file, from its public metadata."""
    summary = file_summary(transport, file_id)
    return summary.get("threshold", 1), summary.get("shares", 1)


def share_pre(file_id: str, owner_username: str, recipient: str,
              *, split: tuple[int, int] | None = None, transport=None) -> dict:
    """Give one more person access to a PRE file by minting kfrags HERE.

    This is the one PRE step that needs the owner's Umbral SECRET key, which is
    exactly why it runs on the owner's machine.  A kfrag is a transformation
    key that reveals nothing about the DEK; a proxy verifies its signature
    with public keys and stores it.

    For a T-of-N file one call to Umbral cuts the re-encryption key into N
    fragments and each goes to a DIFFERENT proxy.  No proxy ever sees another
    proxy's fragment, and fewer than T of them cannot produce what a reader
    needs.
    """
    transport = transport or HttpTransport()
    transport.act_as(owner_username)

    if recipient == owner_username:
        raise OwnerClientError("the owner already holds the capsule; no kfrag needed")

    recipient_pk = _fetch_umbral_public_key(transport, recipient)
    threshold, shares = split or _pre_split(transport, file_id)

    # --- LOCAL: our secret key never leaves this function -------------------
    owner_sk = load_own_umbral_key(owner_username)
    kfrags = pre_sharing.create_kfrags(
        owner_sk, owner_sk.public_key(), recipient_pk, threshold, shares)

    if shares == 1:
        body = {
            "file_id": file_id,
            "recipient": recipient,
            "kfrag_b64": _b64(pre_sharing.kfrag_to_bytes(kfrags[0])),
        }
        status, response = transport.post_json("/api/pre/share/", body)
        response = _require_ok(status, response, f"share of '{file_id}'")
    else:
        # One fragment per proxy. Each proxy is told only about its own.
        for proxy_id, kfrag in enumerate(kfrags):
            status, response = transport.post_json(f"/api/pre/proxy/{proxy_id}/kfrag/", {
                "file_id": file_id,
                "recipient": recipient,
                "kfrag_b64": _b64(pre_sharing.kfrag_to_bytes(kfrag)),
            })
            response = _require_ok(status, response,
                                   f"share of '{file_id}' with proxy {proxy_id}")

    return {
        "mechanism": "pre",
        "shared_with": recipient,
        "threshold": threshold,
        "shares": shares,
        "status": status,
        "response": response,
    }


def share(file_id: str, owner_username: str, recipient: str,
          mechanism: str | None = None, *, transport=None) -> dict:
    """Dispatch to the right local share step for this file's mechanism."""
    transport = transport or HttpTransport()
    transport.act_as(owner_username)
    if mechanism is None:
        mechanism = lookup_mechanism(transport, file_id)
    if mechanism == "naive":
        return share_naive(file_id, owner_username, recipient, transport=transport)
    if mechanism == "tree":
        return share_tree(file_id, owner_username, recipient, transport=transport)
    if mechanism == "pre":
        return share_pre(file_id, owner_username, recipient, transport=transport)
    if mechanism == "abe":
        return share_abe_group(file_id, owner_username, recipient, transport=transport)
    raise OwnerClientError(f"unknown mechanism '{mechanism}'")


# ===========================================================================
# Mechanism 1: naive, revoked locally by the owner
# ===========================================================================


def revoke_naive(file_id: str, owner_username: str, revoke_username: str,
                 *, transport=None) -> dict:
    """Revoke `revoke_username` from a naive file, entirely on this machine."""
    transport = transport or HttpTransport()
    transport.act_as(owner_username)

    # Checked before anything else: revoking ourselves would throw away the one
    # key this whole flow depends on. The server refuses it too.
    if revoke_username == owner_username:
        raise OwnerClientError(
            f"'{owner_username}' owns '{file_id}' and cannot be revoked from it")

    # --- step 1: fetch our own key material --------------------------------
    payload = fetch_current_file(file_id, owner_username, "naive", transport=transport)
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

    # Unwrap the current DEK with our own private key.
    try:
        old_dek = owner.unwrap_key(own_wrapped)
    except Exception:
        raise OwnerClientError(f"'{owner_username}' could not decrypt '{file_id}' locally")

    # Public keys of the people who keep access. Public material only.
    wrappers = _wrappers_for(transport, remaining)
    remaining_users = [wrappers[name] for name in remaining]

    # The naive revocation: a new DEK, the WHOLE file re-encrypted under it
    # (streamed, a chunk at a time), and the new DEK wrapped once per survivor.
    # The time covers all of that -- for a large file it is dominated by the
    # re-encryption and the transfer, which is this mechanism's real cost.
    start = time.perf_counter()
    new_dek = generate_dek()
    blob_fields = _reseal_blob(transport, payload, old_dek, new_dek, owner_username)
    wrapped_keys = {name: _b64(user.wrap_key(new_dek))
                    for name, user in zip(remaining, remaining_users)}
    elapsed = time.perf_counter() - start
    print(f"[revoke-naive] {len(wrapped_keys)} key wraps for "
          f"{len(remaining)} remaining users, {elapsed*1000:.3f} ms")

    # --- step 3: commit ciphertext + wrapped keys only ---------------------
    body = {
        "file_id": file_id,
        "revoked": revoke_username,
        **blob_fields,
        "wrapped_keys": wrapped_keys,
    }
    status, response = _post_with_blob(transport, "/api/naive/commit-revoke/", body)
    return {
        "mechanism": "naive",
        "revoked": revoke_username,
        "remaining": remaining,
        "key_wraps": len(wrapped_keys),
        "elapsed_ms": round(elapsed * 1000, 3),
        "status": status,
        "response": _require_ok(status, response, "commit-revoke"),
    }


# ===========================================================================
# Mechanism 2: key tree, revoked locally by the owner
# ===========================================================================


def revoke_tree(file_id: str, owner_username: str, revoke_username: str,
                *, transport=None) -> dict:
    """Revoke ANY member of a tree file, entirely on this machine.

    Compare with revoke_naive above.  Both pick a new DEK and re-encrypt the
    file.  The difference is how the new key reaches everyone who remains:

        naive   wrap the new DEK once PER REMAINING MEMBER      n - 1 RSA wraps
        tree    replace the keys on the revoked member's path   <= 2 * log2(n)
                and encrypt each for the two subtrees below it  AES encryptions

    and what travels to the server: every wrapped key (naive) against a patch
    of the few links that changed (tree).
    """
    transport = transport or HttpTransport()
    transport.act_as(owner_username)

    if revoke_username == owner_username:
        raise OwnerClientError(
            f"'{owner_username}' owns '{file_id}' and cannot be revoked from it")

    # --- step 1: fetch our own view, which for the owner includes the wrapped
    # tree secret and the tree's shape ---------------------------------------
    payload = fetch_current_file(file_id, owner_username, "tree", transport=transport)
    secret, topology = _open_tree_as_manager(payload, owner_username, file_id)
    if revoke_username not in topology["members"]:
        raise OwnerClientError(
            f"'{revoke_username}' does not currently have access to '{file_id}'")

    # --- step 2: everything below happens LOCALLY --------------------------
    try:
        old_dek = decrypt_file(base64.b64decode(payload["wrapped_dek_b64"]),
                               lkh_tree.root_key(secret, topology))
    except Exception:
        raise OwnerClientError(f"'{owner_username}' could not decrypt '{file_id}' locally")

    start = time.perf_counter()

    # Replace every key the revoked member knew. O(log n).
    new_topology, patch, operations = lkh_tree.revoke(secret, topology, revoke_username)

    # New DEK, file re-encrypted (streamed, a chunk at a time), DEK wrapped
    # under the NEW root key.
    new_dek = generate_dek()
    blob_fields = _reseal_blob(transport, payload, old_dek, new_dek, owner_username)
    new_wrapped_dek = encrypt_file(new_dek, lkh_tree.root_key(secret, new_topology))
    operations += 1

    elapsed = time.perf_counter() - start
    print(f"[revoke-tree] {operations} key encryptions for "
          f"{len(new_topology['members'])} remaining users, {elapsed*1000:.3f} ms")

    # --- step 3: commit a PATCH -- only what changed -----------------------
    body = {
        "file_id": file_id,
        "revoked": revoke_username,
        **blob_fields,
        "versions": patch["versions"],
        "links": _b64_links(patch["links"]),
        "drop": patch["drop"],
        "wrapped_dek_b64": _b64(new_wrapped_dek),
    }
    status, response = _post_with_blob(transport, "/api/tree/commit-revoke/", body)
    return {
        "mechanism": "tree",
        "revoked": revoke_username,
        "remaining": sorted(new_topology["members"]),
        "key_encryptions": operations,
        "elapsed_ms": round(elapsed * 1000, 3),
        "status": status,
        "response": _require_ok(status, response, "commit-revoke"),
    }


# ===========================================================================
# Mechanism 3: proxy re-encryption -- there is nothing to do locally
# ===========================================================================


def revoke_pre(file_id: str, owner_username: str, revoke_username: str,
               *, transport=None) -> dict:
    """Revoke under PRE: ask every proxy to delete its kfrag.

    Compare with the two functions above.  There is no fetch, no decrypt, no
    new DEK and no re-wrap, because nothing is re-encrypted -- for a
    single-proxy file the whole operation is one request naming who loses
    access, and for a T-of-N file it is that same request sent to each proxy.

    A proxy that keeps its fragment anyway is the weakness of PRE revocation.
    With a threshold, the revoked user needs T such proxies, not one: the
    revocation holds as long as fewer than T of them misbehave.
    """
    transport = transport or HttpTransport()
    transport.act_as(owner_username)
    threshold, shares = _pre_split(transport, file_id)
    body = {"file_id": file_id, "revoke": revoke_username}

    if shares == 1:
        status, response = transport.post_json("/api/pre/revoke/", body)
        response = _require_ok(status, response, "revoke")
        acknowledged = [0]
    else:
        acknowledged, refusals, response, status = [], [], {}, 200
        for proxy_id in range(shares):
            proxy_status, proxy_response = transport.post_json(
                f"/api/pre/proxy/{proxy_id}/revoke/", body)
            if proxy_status < 400:
                acknowledged.append(proxy_id)
                response = proxy_response
            else:
                refusals.append((proxy_status, proxy_response))
        if not acknowledged:
            # Every proxy said no: report the first reason (e.g. "not the owner").
            _require_ok(refusals[0][0], refusals[0][1], "revoke")

    return {
        "mechanism": "pre",
        "revoked": revoke_username,
        "remaining": response.get("recipients", []),
        "threshold": threshold,
        "shares": shares,
        "proxies_acknowledged": acknowledged,
        "crypto_operations": 0,
        "elapsed_ms": 0.0,
        "status": status,
        "response": response,
    }


def revoke(file_id: str, owner_username: str, revoke_username: str,
           mechanism: str | None = None, *, transport=None) -> dict:
    """Dispatch to the right local revocation for this file's mechanism."""
    transport = transport or HttpTransport()
    transport.act_as(owner_username)
    if mechanism is None:
        # Resolve from the cheap listing rather than a full fetch -- no point
        # pulling the whole ciphertext down twice.
        mechanism = lookup_mechanism(transport, file_id)
    if mechanism == "naive":
        return revoke_naive(file_id, owner_username, revoke_username, transport=transport)
    if mechanism == "pre":
        return revoke_pre(file_id, owner_username, revoke_username, transport=transport)
    if mechanism == "abe":
        return revoke_abe_group(file_id, owner_username, revoke_username, transport=transport)
    return revoke_tree(file_id, owner_username, revoke_username, transport=transport)


# ===========================================================================
# Mechanism 4: attribute-based encryption -- a rule instead of a list of people
# ===========================================================================
#
# The owner is the ABE AUTHORITY for their own files.  The master key lives in
# this device's keystore; the server is given the public parameters only.
#
#   grant_attributes   issue a user a key for their attributes   (once per user)
#   upload_abe         seal the DEK under a POLICY               (no recipients)
#   revoke_attribute   bump the attribute's version, reissue the other
#                      holders' keys, re-encrypt the files that use it


def _abe():
    import abe_sharing

    if not abe_sharing.AVAILABLE:
        raise OwnerClientError(abe_sharing.INSTALL_HINT)
    return abe_sharing


def abe_authority(owner_username: str, *, transport=None) -> dict:
    """Our ABE authority: set it up on first use, then return its state.

    Returns the server's view (public parameters, attribute table, who holds
    what, which files use which policy) plus the master key from this device's
    keystore, under "master" / "public".
    """
    abe = _abe()
    transport = transport or HttpTransport()
    transport.act_as(owner_username)

    status, body = transport.get(f"/api/abe/authority/{owner_username}/")
    if status == 404:
        # First use: generate the authority HERE; publish the public half.
        public, master = abe.setup()
        client_keystore.save_abe_master(owner_username, master)
        status, body = transport.post_json(
            "/api/abe/authority/", {"public_params_b64": _b64(public)})
    body = _require_ok(status, body, "ABE authority lookup")

    try:
        body["master"] = client_keystore.load_abe_master(owner_username)
    except client_keystore.KeystoreError as exc:
        raise OwnerClientError(str(exc))
    body["public"] = base64.b64decode(body["public_params_b64"])
    return body


def _policy_error(exc) -> OwnerClientError:
    return OwnerClientError(f"policy problem: {exc}")


def grant_attributes(owner_username: str, recipient: str, attributes: list[str],
                     *, transport=None) -> dict:
    """Give `recipient` these attributes, by issuing them a key -- on this machine.

    An ABE user holds ONE key carrying all their attributes (keys cannot be
    combined), so this issues a new key for everything they had plus the new
    attributes.  The key is sealed under the recipient's RSA public key; the
    server relays it and cannot open it.

    This is the whole cost of sharing under ABE, and it is paid once per USER,
    not once per file: afterwards the user can read every file, existing or
    future, whose policy they satisfy.
    """
    abe = _abe()
    transport = transport or HttpTransport()
    state = abe_authority(owner_username, transport=transport)

    table = dict(state["attributes"])
    next_id = max([entry["id"] for entry in table.values()], default=0) + 1
    new_attributes = {}
    for name in attributes:
        if not abe_policy.valid_name(name):
            raise OwnerClientError(f"'{name}' is not a valid attribute name")
        if name not in table:
            new_attributes[name] = {"id": next_id, "version": 1}
            table[name] = new_attributes[name]
            next_id += 1

    names = sorted(set(state["grants"].get(recipient, [])) | set(attributes))
    wrapper = wrap_only_user(recipient, _fetch_public_key(transport, recipient))

    # --- LOCAL: the master key never leaves this function --------------------
    key = abe.issue_user_key(state["public"], state["master"],
                             abe_policy.tokens_for(names, table))
    body = {
        "recipient": recipient,
        "attributes": names,
        "new_attributes": new_attributes,
        "key_wrap_b64": _b64(abe.seal_for(wrapper.wrap_key, key)),
    }
    status, response = transport.post_json("/api/abe/grant/", body)
    return {
        "mechanism": "abe",
        "granted_to": recipient,
        "attributes": names,
        "status": status,
        "response": _require_ok(status, response, f"grant to '{recipient}'"),
    }


def upload_abe(file_id: str, owner_username: str, plaintext: bytes, policy: str,
               *, transport=None) -> dict:
    """Encrypt a file and seal its DEK under a POLICY -- on this machine.

    No recipients are named.  Sealing needs only the public parameters, and
    the result is one ciphertext however many people can read the file.
    """
    abe = _abe()
    transport = transport or HttpTransport()
    state = abe_authority(owner_username, transport=transport)
    try:
        compiled = abe_policy.compile_policy(policy, state["attributes"])
    except abe_policy.PolicyError as exc:
        raise _policy_error(exc)

    dek = generate_dek()
    sealed = abe.seal_dek(state["public"], dek, compiled)

    body = {
        "file_id": file_id,
        **_send_blob(transport, plaintext, dek),
        "policy": policy,
        "sealed_dek_b64": _b64(sealed),
    }
    status, response = _post_with_blob(transport, "/api/abe/upload/", body)
    return {
        "mechanism": "abe",
        "policy": policy,
        "status": status,
        "response": _require_ok(status, response, f"upload of '{file_id}'"),
    }


def _abe_owner_dek(abe, state: dict, policy: str, table: dict, sealed: bytes) -> bytes:
    """Open one of OUR OWN files as the authority.

    The owner holds the master key, so they issue themselves a key carrying
    every attribute the policy mentions and open the DEK with it.
    """
    key = abe.issue_user_key(
        state["public"], state["master"],
        abe_policy.tokens_for(abe_policy.attributes_in(policy), table))
    dek = abe.open_dek(state["public"], key, sealed)
    if dek is None:
        raise OwnerClientError("the authority could not open its own file")
    return dek


def revoke_attribute(owner_username: str, recipient: str, attribute: str,
                     *, transport=None) -> dict:
    """Take one attribute away from one user -- entirely on this machine.

    An issued key cannot be recalled, so the ATTRIBUTE moves to a new version:

        1. every OTHER holder of the attribute is issued a fresh key
           (one key issuance each -- linear in the number of holders);
        2. every file whose policy uses the attribute is re-encrypted under a
           new DEK, sealed under the new version.

    The revoked user keeps their old key.  It carries the old version of the
    attribute, which no longer satisfies any policy.
    """
    abe = _abe()
    transport = transport or HttpTransport()
    state = abe_authority(owner_username, transport=transport)

    old_table = state["attributes"]
    held = state["grants"].get(recipient)
    if held is None or attribute not in held:
        raise OwnerClientError(f"'{recipient}' does not currently hold '{attribute}'")

    start = time.perf_counter()
    new_table = dict(old_table)
    new_table[attribute] = {"id": old_table[attribute]["id"],
                            "version": old_table[attribute]["version"] + 1}

    # 1. New keys: the other holders, and the revoked user's remaining attributes.
    reissue = {}
    for user, attrs in state["grants"].items():
        attrs = [name for name in attrs if not (user == recipient and name == attribute)]
        if attribute not in attrs and user != recipient:
            continue                    # never held it: their key is unaffected
        if not attrs:
            continue                    # the revoked user holds nothing else
        reissue[user] = attrs
    wrappers = _wrappers_for(transport, list(reissue))
    grants = {}
    for user, attrs in reissue.items():
        key = abe.issue_user_key(state["public"], state["master"],
                                 abe_policy.tokens_for(attrs, new_table))
        grants[user] = _b64(abe.seal_for(wrappers[user].wrap_key, key))

    # 2. Re-encrypt every file whose policy mentions the attribute.
    files = {}
    for file_id, policy in state["files"].items():
        if attribute not in abe_policy.attributes_in(policy):
            continue
        payload = fetch_current_file(file_id, owner_username, "abe", transport=transport)
        old_dek = _abe_owner_dek(abe, state, policy, old_table,
                                 base64.b64decode(payload["sealed_dek_b64"]))
        new_dek = generate_dek()
        files[file_id] = {
            **_reseal_blob(transport, payload, old_dek, new_dek, owner_username),
            "sealed_dek_b64": _b64(abe.seal_dek(
                state["public"], new_dek, abe_policy.compile_policy(policy, new_table))),
        }

    elapsed = time.perf_counter() - start
    print(f"[revoke-abe] reissued {len(grants)} keys, re-encrypted {len(files)} files, "
          f"{elapsed*1000:.3f} ms")

    body = {"recipient": recipient, "attribute": attribute, "grants": grants, "files": files}
    status, response = _post_with_blob(transport, "/api/abe/commit-revoke/", body)
    return {
        "mechanism": "abe",
        "revoked": recipient,
        "attribute": attribute,
        "keys_reissued": len(grants),
        "files_re_encrypted": len(files),
        "elapsed_ms": round(elapsed * 1000, 3),
        "status": status,
        "response": _require_ok(status, response, "commit-revoke"),
    }


# --- the same three verbs as the other mechanisms --------------------------
#
# upload / share / revoke take a file and a list of PEOPLE.  For ABE that is
# expressed with one attribute per file -- "readers of this file" -- which lets
# the four mechanisms be driven and compared the same way.  It is also ABE at
# its least interesting: the attribute functions above are the real interface.


def _group_attribute(file_id: str, taken: dict) -> str:
    base = "readers." + re.sub(r"[^A-Za-z0-9_.-]", "-", file_id)
    name, suffix = base, 2
    while name in taken:
        name, suffix = f"{base}-{suffix}", suffix + 1
    return name


def _single_attribute_of(state: dict, file_id: str) -> str:
    policy = state["files"].get(file_id)
    if policy is None:
        raise OwnerClientError(f"'{file_id}' is not one of your ABE files")
    names = abe_policy.attributes_in(policy)
    if len(names) != 1:
        raise OwnerClientError(
            f"'{file_id}' has the policy '{policy}', not a single reader group -- "
            f"use grant_attributes() / revoke_attribute() for it")
    return names[0]


def upload_abe_group(file_id: str, owner_username: str, plaintext: bytes,
                     recipients: list[str], *, transport=None) -> dict:
    """upload() for ABE: a per-file "readers" attribute, granted to each person."""
    transport = transport or HttpTransport()
    state = abe_authority(owner_username, transport=transport)
    attribute = _group_attribute(file_id, state["attributes"])
    names = list(dict.fromkeys([owner_username, *recipients]))

    for name in names:
        grant_attributes(owner_username, name, [attribute], transport=transport)
    result = upload_abe(file_id, owner_username, plaintext, attribute, transport=transport)
    result["recipients"] = names
    return result


def share_abe_group(file_id: str, owner_username: str, recipient: str,
                    *, transport=None) -> dict:
    """share() for ABE: grant the file's reader attribute. The file is untouched."""
    transport = transport or HttpTransport()
    state = abe_authority(owner_username, transport=transport)
    attribute = _single_attribute_of(state, file_id)
    if attribute in state["grants"].get(recipient, []):
        raise OwnerClientError(f"'{recipient}' already has access to '{file_id}'")
    result = grant_attributes(owner_username, recipient, [attribute], transport=transport)
    result["shared_with"] = recipient
    return result


def revoke_abe_group(file_id: str, owner_username: str, revoke_username: str,
                     *, transport=None) -> dict:
    """revoke() for ABE: revoke the file's reader attribute from one person."""
    transport = transport or HttpTransport()
    if revoke_username == owner_username:
        raise OwnerClientError(
            f"'{owner_username}' owns '{file_id}' and cannot be revoked from it")
    state = abe_authority(owner_username, transport=transport)
    attribute = _single_attribute_of(state, file_id)
    if attribute not in state["grants"].get(revoke_username, []):
        raise OwnerClientError(
            f"'{revoke_username}' does not currently have access to '{file_id}'")
    result = revoke_attribute(owner_username, revoke_username, attribute, transport=transport)
    result["remaining"] = sorted(
        user for user, attrs in state["grants"].items()
        if attribute in attrs and user != revoke_username)
    return result


def _names(argument: str | None) -> list[str]:
    return [name.strip() for name in (argument or "").split(",") if name.strip()]


def _existing_file(path: str) -> Path:
    """A path to upload.  It is read a chunk at a time, never loaded whole."""
    target = Path(path)
    if not target.is_file():
        raise OwnerClientError(f"no such file: {path}")
    return target


def main(argv: list[str]) -> int:
    """Command line: upload / share / revoke. Returns a process exit code."""
    try:
        if len(argv) == 2 and argv[0] == "register":
            result = register(argv[1])
        elif len(argv) in (5, 6, 7) and argv[0] == "upload":
            mechanism, file_id, owner_username, path = argv[1:5]
            threshold, shares = 1, 1
            if len(argv) == 7:
                # "2of3": split every delegation across 3 proxies, any 2 suffice.
                match = re.fullmatch(r"(\d+)of(\d+)", argv[6])
                if match is None:
                    raise OwnerClientError("the split must look like 2of3")
                threshold, shares = int(match.group(1)), int(match.group(2))
            result = upload(mechanism, file_id, owner_username, _existing_file(path),
                            _names(argv[5] if len(argv) >= 6 else None),
                            threshold=threshold, shares=shares)
        elif len(argv) == 4 and argv[0] == "abe-grant":
            result = grant_attributes(argv[1], argv[2], _names(argv[3]))
        elif len(argv) == 5 and argv[0] == "abe-upload":
            result = upload_abe(argv[1], argv[2], _existing_file(argv[3]), argv[4])
        elif len(argv) == 4 and argv[0] == "abe-revoke":
            result = revoke_attribute(argv[1], argv[2], argv[3])
        elif len(argv) == 4 and argv[0] == "share":
            result = share(*argv[1:4])
        elif len(argv) == 4 and argv[0] == "revoke":
            result = revoke(*argv[1:4])
        elif len(argv) == 3:
            # The original form: <file_id> <owner> <user-to-revoke>.
            result = revoke(*argv)
        else:
            print(__doc__)
            print("Start the server first:  cd backend && python manage.py runserver")
            return 2
    except OwnerClientError as exc:
        print(f"[owner] {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
