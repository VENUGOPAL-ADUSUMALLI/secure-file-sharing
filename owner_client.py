"""
owner_client.py -- what a real file owner's LOCAL app does: upload, share, revoke.

This is the piece that makes the system genuinely end-to-end encrypted.  Every
operation that needs plaintext, a DEK or a private key happens here, in the
owner's process.  The server is handed only the finished artefacts.

    UPLOAD   encrypt the file and wrap/seal the DEK locally, then POST the
             ciphertext and the wrapped keys.            /api/<mechanism>/upload/
    SHARE    naive: unwrap our own DEK, wrap it for one more public key.
             pre:   mint a kfrag with our own Umbral secret key.
             POST the one wrapped key / the one kfrag.   /api/<mechanism>/share/
    REVOKE   fetch -> decrypt, re-encrypt and re-wrap locally -> commit.
                                                 /api/<mechanism>/commit-revoke/

There is no request in this file that carries plaintext, and no field in any of
those endpoints through which plaintext could travel.

The two-step revocation protocol
--------------------------------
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
             naive_revoke or revoke_bob.

What this script needs from the server, and why it is safe
----------------------------------------------------------
To wrap a DEK for other people the owner needs their PUBLIC keys.  Those come
from GET /api/users/<name>/public-key/ -- a normal key directory (RSA key for
the naive mechanism, Umbral key for PRE).  Public keys are not secrets, and
using them means this script builds wrap-only User objects and never touches
anyone else's private key.

Simulation caveat (unchanged, and still flagged in BACKEND.md section 5a):
the owner's OWN private keys are loaded with vault.services.load_user() and
load_umbral_secret_key(), i.e. read out of the server's database, because that
is how this project simulates "a client app that remembers its own key across
runs".  A real client would read them from local storage.  That caveat is about
where the owner's key lives; it does not put plaintext on the network.

Usage
-----
    python owner_client.py upload naive report.pdf Alice ./report.txt Alice,Bob,Carol
    python owner_client.py upload pre   pre.pdf    alice ./report.txt bob,carol
    python owner_client.py share  pre.pdf alice dave
    python owner_client.py revoke report.pdf Alice Bob
    python owner_client.py report.pdf Alice Bob      # same as `revoke`
"""

from __future__ import annotations

import base64
import copy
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
import pre_sharing
from cryptography.hazmat.primitives import serialization
from file_crypto import decrypt_file, encrypt_file, generate_dek
from key_tree import revoke_bob, try_decrypt_with_tree, upload_with_tree
from naive_revocation import Server, naive_revoke, try_decrypt_as, upload_and_share
from users import User

DEFAULT_BASE_URL = "http://127.0.0.1:8000"


# The key tree's fixed SHAPE, captured at import before anything mutates the
# module: node names (root/n1/n2/alice/bob/carol/dave) and each member's path.
TREE_NODE_NAMES = list(key_tree.node_keys)
TREE_PATHS = copy.deepcopy(key_tree.known_paths)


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
        detail = body.get("detail", body) if isinstance(body, dict) else body
        raise OwnerClientError(f"{what} failed ({status}): {detail}", status, body)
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
    from vault.services import VaultError, load_user

    try:
        return load_user(username)
    except VaultError as exc:
        raise OwnerClientError(f"no local key for '{username}': {exc}")


def load_own_umbral_key(username: str):
    """Load THIS user's OWN Umbral secret key -- the PRE counterpart of the above.

    Needed for exactly one owner-side operation: minting a kfrag when sharing.
    Same simulation caveat as load_own_user(): it is read from the server's DB
    as a stand-in for the client's own local key storage.
    """
    _ensure_django()
    from vault.services import VaultError, load_umbral_secret_key

    try:
        return load_umbral_secret_key(username)
    except VaultError as exc:
        raise OwnerClientError(f"no local key for '{username}': {exc}")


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
# UPLOAD -- encrypt here, send only ciphertext
# ===========================================================================
#
# Each function below runs the mechanism's EXISTING upload code on this
# machine and then POSTs what it produced.  The plaintext and the DEK never
# leave this process; the request bodies have no field that could carry them.


def upload_naive(file_id: str, owner_username: str, plaintext: bytes,
                 recipients: list[str], *, transport=None) -> dict:
    """Encrypt a file and wrap its DEK once per recipient -- on this machine.

    The owner is always wrapped for, whether or not they were listed: revoking
    and sharing both start by unwrapping the DEK with the owner's own key, so
    an owner holding no key could never do either.
    """
    transport = transport or HttpTransport()
    names = list(dict.fromkeys([owner_username, *recipients]))

    # PUBLIC keys only -- wrapping a DEK needs nothing else, for anybody.
    users = [wrap_only_user(name, _fetch_public_key(transport, name)) for name in names]

    # The existing function, unchanged: new DEK, encrypt the file, wrap the
    # DEK per recipient with RSA-OAEP.  It fills in a Server that exists only
    # in this process.
    local_server = Server()
    upload_and_share(local_server, file_id, plaintext, users)
    record = local_server.get_file(file_id)

    body = {
        "file_id": file_id,
        "owner": owner_username,
        "blob_b64": _b64(record["blob"]),
        "wrapped_keys": {name: _b64(wrapped) for name, wrapped in record["wrapped_keys"].items()},
    }
    status, response = transport.post_json("/api/naive/upload/", body)
    return {
        "mechanism": "naive",
        "recipients": names,
        "status": status,
        "response": _require_ok(status, response, f"upload of '{file_id}'"),
    }


def upload_tree(file_id: str, owner_username: str, plaintext: bytes,
                recipients: list[str], *, transport=None) -> dict:
    """Encrypt a file and wrap its DEK once per BRANCH -- on this machine.

    The owner is the group manager, so the owner's machine is where this
    file's node keys are generated.  Only the two branch keys are sent to the
    server (it has to hand a member their branch key on download -- the
    documented tree limitation, BACKEND.md 5a).  The leaf and root keys that
    key_tree generates but never uses stay here.
    """
    transport = transport or HttpTransport()
    members = list(dict.fromkeys(recipients))

    unknown = [name for name in members if name not in TREE_PATHS]
    if unknown:
        raise OwnerClientError(
            f"not in the key tree: {', '.join(sorted(unknown))} "
            f"(tree members are {', '.join(sorted(TREE_PATHS))})")

    # Fresh keys for THIS file, so rotating a branch later affects only it.
    node_keys = {name: generate_dek() for name in TREE_NODE_NAMES}
    known_paths = {name: list(TREE_PATHS[name]) for name in members}

    with local_tree(node_keys, known_paths):
        # The existing function, unchanged: new DEK, encrypt the file, wrap
        # the DEK under each branch key.
        blob, wrapped_for_branch = upload_with_tree(plaintext)

    body = {
        "file_id": file_id,
        "owner": owner_username,
        "blob_b64": _b64(blob),
        "wrapped_for_branch": {name: _b64(value) for name, value in wrapped_for_branch.items()},
        "branch_keys": {name: _b64(node_keys[name]) for name in wrapped_for_branch},
        "known_paths": known_paths,
    }
    status, response = transport.post_json("/api/tree/upload/", body)
    return {
        "mechanism": "tree",
        "recipients": members,
        "status": status,
        "response": _require_ok(status, response, f"upload of '{file_id}'"),
    }


def upload_pre(file_id: str, owner_username: str, plaintext: bytes,
               recipients: list[str] | None = None, *, transport=None) -> dict:
    """Encrypt a file and seal its DEK once under OUR Umbral key -- on this machine.

    The file encryption is the same as the other two mechanisms.  The DEK is
    then sealed under the owner's own Umbral PUBLIC key, producing the capsule
    the server will store and never be able to open.  Any `recipients` are
    shared with afterwards, one kfrag each (see share_pre) -- sharing is a
    separate step under PRE, and stays one.
    """
    transport = transport or HttpTransport()

    # Sealing needs only the PUBLIC half of our key, so nothing secret is
    # loaded for an upload.
    owner_pk = _fetch_umbral_public_key(transport, owner_username)

    dek = generate_dek()
    blob = encrypt_file(plaintext, dek)
    capsule, dek_ciphertext = pre_sharing.encrypt_dek_for_owner(dek, owner_pk)

    body = {
        "file_id": file_id,
        "owner": owner_username,
        "blob_b64": _b64(blob),
        "capsule_b64": _b64(pre_sharing.capsule_to_bytes(capsule)),
        "dek_ciphertext_b64": _b64(dek_ciphertext),
        "owner_public_key_b64": _b64(pre_sharing.public_key_to_bytes(owner_pk)),
    }
    status, response = transport.post_json("/api/pre/upload/", body)
    response = _require_ok(status, response, f"upload of '{file_id}'")

    shared = []
    for recipient in recipients or []:
        result = share_pre(file_id, owner_username, recipient, transport=transport)
        # Each share returns the file's current summary; keep the latest.
        response = {k: v for k, v in result["response"].items() if k != "shared_with"}
        shared.append(recipient)

    return {
        "mechanism": "pre",
        "recipients": shared,
        "status": status,
        "response": response,
    }


def upload(mechanism: str, file_id: str, owner_username: str, plaintext: bytes,
           recipients: list[str] | None = None, *, transport=None) -> dict:
    """Dispatch to the right local upload for `mechanism`."""
    transport = transport or HttpTransport()
    recipients = list(recipients or [])
    if mechanism == "naive":
        return upload_naive(file_id, owner_username, plaintext, recipients, transport=transport)
    if mechanism == "tree":
        return upload_tree(file_id, owner_username, plaintext, recipients, transport=transport)
    if mechanism == "pre":
        return upload_pre(file_id, owner_username, plaintext, recipients, transport=transport)
    raise OwnerClientError(f"unknown mechanism '{mechanism}' (expected naive, tree or pre)")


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
        "owner": owner_username,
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


def share_pre(file_id: str, owner_username: str, recipient: str,
              *, transport=None) -> dict:
    """Give one more person access to a PRE file by minting a kfrag HERE.

    This is the one PRE step that needs the owner's Umbral SECRET key, which is
    exactly why it runs on the owner's machine.  The server receives the kfrag
    -- a transformation key that reveals nothing about the DEK -- verifies its
    signature with public keys, and stores it.
    """
    transport = transport or HttpTransport()

    if recipient == owner_username:
        raise OwnerClientError("the owner already holds the capsule; no kfrag needed")

    recipient_pk = _fetch_umbral_public_key(transport, recipient)

    # --- LOCAL: our secret key never leaves this function -------------------
    owner_sk = load_own_umbral_key(owner_username)
    kfrag = pre_sharing.create_kfrags(owner_sk, owner_sk.public_key(), recipient_pk)[0]

    body = {
        "file_id": file_id,
        "owner": owner_username,
        "recipient": recipient,
        "kfrag_b64": _b64(pre_sharing.kfrag_to_bytes(kfrag)),
    }
    status, response = transport.post_json("/api/pre/share/", body)
    return {
        "mechanism": "pre",
        "shared_with": recipient,
        "status": status,
        "response": _require_ok(status, response, f"share of '{file_id}'"),
    }


def share(file_id: str, owner_username: str, recipient: str,
          mechanism: str | None = None, *, transport=None) -> dict:
    """Dispatch to the right local share step for this file's mechanism."""
    transport = transport or HttpTransport()
    if mechanism is None:
        mechanism = lookup_mechanism(transport, file_id)
    if mechanism == "naive":
        return share_naive(file_id, owner_username, recipient, transport=transport)
    if mechanism == "pre":
        return share_pre(file_id, owner_username, recipient, transport=transport)
    raise OwnerClientError(
        f"the {mechanism} mechanism fixes its members at upload time -- key_tree.py "
        f"has no join operation, so a tree file cannot be shared after upload")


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


# ===========================================================================
# Mechanism 3: proxy re-encryption -- there is nothing to do locally
# ===========================================================================


def revoke_pre(file_id: str, owner_username: str, revoke_username: str,
               *, transport=None) -> dict:
    """Revoke under PRE: ask the proxy to delete one kfrag.

    Compare with the two functions above.  There is no fetch, no decrypt, no
    new DEK and no re-wrap, because nothing is re-encrypted -- the whole
    operation is one request naming who loses access.
    """
    transport = transport or HttpTransport()
    status, response = transport.post_json("/api/pre/revoke/", {
        "file_id": file_id, "owner": owner_username, "revoke": revoke_username,
    })
    response = _require_ok(status, response, "revoke")
    return {
        "mechanism": "pre",
        "revoked": revoke_username,
        "remaining": response.get("recipients", []),
        "elapsed_ms": 0.0,
        "status": status,
        "response": response,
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
    if mechanism == "pre":
        return revoke_pre(file_id, owner_username, revoke_username, transport=transport)
    return revoke_tree(file_id, owner_username, revoke_username, transport=transport)


def _names(argument: str | None) -> list[str]:
    return [name.strip() for name in (argument or "").split(",") if name.strip()]


def main(argv: list[str]) -> int:
    """Command line: upload / share / revoke. Returns a process exit code."""
    try:
        if len(argv) in (5, 6) and argv[0] == "upload":
            mechanism, file_id, owner_username, path = argv[1:5]
            result = upload(mechanism, file_id, owner_username, Path(path).read_bytes(),
                            _names(argv[5] if len(argv) == 6 else None))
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
