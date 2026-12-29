"""
Service layer: what the server does with what clients hand it.

THE SERVER RUNS NO ENCRYPTION AND HOLDS NO PRIVATE KEY.

Every operation that needs plaintext, a DEK or a private key happens in the
client scripts at the repo root (owner_client.py, recipient_client.py,
pre_recipient_client.py), using the original crypto modules.  This layer only
validates and stores their output -- ciphertext, wrapped keys, capsules and
kfrags -- and serves it back to whoever is entitled to it.

It imports no encrypt, decrypt, wrap or unwrap function at all.  The two
cryptographic things it does are both public-key operations and both belong to
the PRE mechanism:

    pre_sharing.server_reencrypt   the proxy step: capsule + kfrag -> cfrag
    KeyFrag.verify                 checking a kfrag's signature on share

(lkh_topology is imported for the SHAPE of the key tree only -- which node is
whose parent -- and abe_policy for reading the attribute NAMES in a policy.
Neither contains a key or any cryptography.  The ABE scheme itself is never
imported here: the server stores ABE ciphertexts and performs no ABE operation.)

`caller` / `owner` arguments below are always the AUTHENTICATED username taken
from the request's token by the view (see vault/auth.py).  Nothing in this file
trusts a name that arrived in a request body.
"""

import base64
import json

from cryptography.hazmat.primitives import serialization
from django.conf import settings

import abe_policy
import lkh_topology as shape
import pre_sharing

from . import blobs
from .models import (
    ABEAuthority,
    ABEFile,
    ABEGrant,
    File,
    PREFile,
    PREGrant,
    TreeState,
    UserAccount,
    WrappedKey,
)


class VaultError(Exception):
    """Raised for caller mistakes; views turn this into a 400 response."""


# ===========================================================================
# User registry -- PUBLIC keys only
# ===========================================================================
#
# A user's keys are generated on their own device (client_keystore.py).  The
# server is told the public halves and never anything else.


def register_user(username: str, public_key_pem: str, umbral_public_key: bytes) -> UserAccount:
    """Record a new user's PUBLIC keys.

    Both keys are parsed before being stored, so the directory can never hand
    out something that is not a usable public key -- and so a client that sent
    a private key by mistake is refused rather than recorded.
    """
    if UserAccount.objects.filter(username=username).exists():
        raise VaultError(f"user '{username}' is already registered")

    if "PRIVATE KEY" in public_key_pem:
        raise VaultError("that is a PRIVATE key -- register the public key only")
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
    except Exception:
        raise VaultError("public_key_pem is not a valid PEM public key")
    try:
        umbral_pk = pre_sharing.public_key_from_bytes(bytes(umbral_public_key))
    except Exception:
        raise VaultError("umbral_public_key_b64 is not a valid Umbral public key")

    return UserAccount.objects.create(
        username=username,
        # Re-serialised, so what is stored is canonical and nothing but a key.
        public_key_pem=public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode(),
        umbral_public_key=pre_sharing.public_key_to_bytes(umbral_pk),
    )


KEY_BUNDLE_MAX_BYTES = 16 * 1024
_KEY_BUNDLE_FIELDS = {"v", "kdf", "iterations", "salt_b64", "iv_b64", "ciphertext_b64"}


def set_key_bundle(username: str, bundle) -> UserAccount:
    """Store a user's password-encrypted key bundle (web app).

    The bundle was encrypted in the user's browser; the server cannot open it
    and does not try.  It only checks the shape, so that the directory never
    hands back something that is not a bundle -- and refuses anything that
    looks like an unencrypted private key sent by mistake.
    """
    account = _account(username)
    if not isinstance(bundle, dict) or set(bundle) != _KEY_BUNDLE_FIELDS:
        raise VaultError("key_bundle must have exactly the fields: "
                         + ", ".join(sorted(_KEY_BUNDLE_FIELDS)))
    text = json.dumps(bundle, sort_keys=True)
    if len(text) > KEY_BUNDLE_MAX_BYTES:
        raise VaultError("key_bundle is too large")
    if "PRIVATE KEY" in text:
        raise VaultError("key_bundle must be encrypted -- it contains a private key in the clear")
    if bundle["kdf"] != "PBKDF2-SHA256" or not isinstance(bundle["iterations"], int) \
            or bundle["iterations"] < 100_000:
        raise VaultError("key_bundle must use PBKDF2-SHA256 with at least 100000 iterations")
    for name in ("salt_b64", "iv_b64", "ciphertext_b64"):
        try:
            base64.b64decode(bundle[name], validate=True)
        except Exception:
            raise VaultError(f"key_bundle.{name} is not valid base64")
    account.key_bundle = text
    account.save(update_fields=["key_bundle"])
    return account


def key_bundle(username: str) -> dict:
    """A user's encrypted key bundle, as they stored it."""
    account = _account(username)
    if not account.key_bundle:
        raise VaultError(f"'{username}' has no key bundle stored on the server")
    return json.loads(account.key_bundle)


def _account(username: str) -> UserAccount:
    try:
        return UserAccount.objects.get(username=username)
    except UserAccount.DoesNotExist:
        raise VaultError(f"unknown user '{username}' -- register it via POST /api/users/")


def load_umbral_public_key(username: str):
    """A user's Umbral PUBLIC key -- the PRE half of the key directory."""
    account = _account(username)
    if not account.umbral_public_key:
        raise VaultError(f"user '{username}' has no Umbral public key")
    return pre_sharing.public_key_from_bytes(bytes(account.umbral_public_key))


def require_registered(usernames: list[str]) -> None:
    """Fail with one clear message listing every unknown username."""
    known = set(
        UserAccount.objects.filter(username__in=usernames).values_list("username", flat=True)
    )
    missing = [name for name in usernames if name not in known]
    if missing:
        raise VaultError(f"unknown user(s): {', '.join(sorted(missing))} -- register via POST /api/users/")


def public_key_pem(username: str) -> str:
    """Return `username`'s RSA PUBLIC key as PEM.

    This is the key directory an end-to-end-encrypted system needs: to wrap a
    DEK for someone, the owner's client must know their public key.  Public
    keys are not secrets, so serving them to anyone is correct.
    """
    return _account(username).public_key_pem


def public_keys(usernames: list[str]) -> dict[str, dict]:
    """PUBLIC keys of many users at once: {username: {public_key_pem, umbral...}}.

    One query however many users are named.  Every name must be registered;
    the error lists the ones that are not.
    """
    require_registered(usernames)
    return {
        account.username: {
            "public_key_pem": account.public_key_pem,
            "umbral_public_key_b64": (
                base64.b64encode(bytes(account.umbral_public_key)).decode()
                if account.umbral_public_key else None),
        }
        for account in UserAccount.objects.filter(username__in=usernames)
    }


def umbral_public_key_b64(username: str) -> str | None:
    """Return `username`'s Umbral PUBLIC key, base64, or None if they have none."""
    account = UserAccount.objects.filter(username=username).first()
    if account is None or not account.umbral_public_key:
        return None
    return base64.b64encode(bytes(account.umbral_public_key)).decode()


# ===========================================================================
# Ciphertext blobs
# ===========================================================================
#
# Where blobs live and how large ones arrive is vault/blobs.py.  The service
# functions below receive a `blob` that is either the ciphertext bytes (sent
# inline) or a blobs.StagedBlob naming an upload session, and use these three
# helpers so they never need to care which.


def read_blob(storage_path: str, parts: int = 0) -> bytes:
    """A whole blob in memory -- for inspection and tests; blobs may be large."""
    return blobs.read_bytes(storage_path, parts)


def _create_file(file_id: str, owner: str, mechanism: str, blob) -> File:
    """Create the File row for an upload and make `blob` its ciphertext."""
    file = File(file_id=file_id, owner_username=owner, mechanism=mechanism)
    try:
        blobs.attach(file, blob, owner)
    except blobs.BlobError as exc:
        raise VaultError(str(exc))
    file.save()
    return file


def _same_ciphertext(file: File, blob, owner: str) -> bool:
    """Is `blob` byte-for-byte the ciphertext the file already has?

    Compared by SHA-256, so a large blob is not read back to find out.
    """
    try:
        return blobs.digest_of_incoming(blob, owner) == blobs.digest_of(file)
    except blobs.BlobError as exc:
        raise VaultError(str(exc))


def _replace_blob(file: File, blob, owner: str) -> None:
    """Swap in a re-encrypted ciphertext; the old one is deleted on commit."""
    try:
        blobs.replace(file, blob, owner)
    except blobs.BlobError as exc:
        raise VaultError(str(exc))


# ===========================================================================
# Mechanism 1: naive revocation
# ===========================================================================


def naive_store_upload(file_id: str, owner: str, blob: bytes,
                       wrapped_keys: dict[str, bytes]) -> File:
    """POST /api/naive/upload/ -- store an upload the OWNER'S CLIENT encrypted.

    owner_client.upload_naive() ran on the owner's machine: it generated the
    DEK, encrypted the file and wrapped the DEK once per recipient with that
    recipient's PUBLIC key.  The server
    receives the finished ciphertext and the wrapped keys and writes them down.

    The owner must be among the wrapped keys.  Revocation and sharing in this
    mechanism start by unwrapping the DEK with the owner's own key, so an owner
    holding no key could never revoke or share -- or read their own file.
    """
    if not blob:
        raise VaultError("the uploaded ciphertext is empty")
    if owner not in wrapped_keys:
        raise VaultError(
            f"the owner ('{owner}') must hold a wrapped key for '{file_id}' -- "
            f"without one they could never revoke or share")
    require_registered(list(wrapped_keys))

    file = _create_file(file_id, owner, File.NAIVE, blob)
    WrappedKey.objects.bulk_create([
        WrappedKey(file=file, recipient_username=name, wrapped_key=wrapped)
        for name, wrapped in wrapped_keys.items()
    ])
    return file


def naive_store_share(file: File, owner: str, recipient: str, wrapped_key: bytes) -> WrappedKey:
    """POST /api/naive/share/ -- add ONE recipient after upload.

    owner_client.share_naive() unwrapped the DEK with the owner's own private
    key and wrapped it again under the new recipient's PUBLIC key, all on the
    owner's machine.  The server stores that one extra wrapped key.  The file
    is not re-encrypted and nobody else's wrapped key is touched.
    """
    if owner != file.owner_username:
        raise VaultError(f"only the owner ('{file.owner_username}') may share this file")
    if file.wrapped_keys.filter(recipient_username=recipient).exists():
        raise VaultError(f"'{recipient}' already has access to '{file.file_id}'")
    if not wrapped_key:
        raise VaultError("the wrapped key is empty")
    require_registered([recipient])

    return WrappedKey.objects.create(
        file=file, recipient_username=recipient, wrapped_key=wrapped_key)


def naive_file_payload(file: File, caller: str) -> dict | None:
    """Read-only view of a naive file for the CALLER (GET /api/naive/file/<id>/).

    Returns the ciphertext blob and ONLY the caller's own wrapped key -- never
    anybody else's key material.  The owner additionally gets the recipient
    list (usernames only, no keys), because an owner about to revoke someone
    has to know who keeps access.

    Returns None when the caller holds no key for this file -> 403.
    """
    rows = {r.recipient_username: bytes(r.wrapped_key) for r in file.wrapped_keys.all()}
    own = rows.get(caller)
    if own is None:
        return None

    payload = {
        "file_id": file.file_id,
        "mechanism": file.mechanism,
        "owner": file.owner_username,
        # The ciphertext itself when it is small; None when it is large, in
        # which case the client streams it from /api/blobs/file/<file_id>/.
        "blob_b64": blobs.inline_b64(file),
        "blob_size": file.blob_size,
        # The caller's own wrapped DEK. Only they can unwrap it.
        "wrapped_key_b64": base64.b64encode(own).decode(),
    }
    if caller == file.owner_username:
        payload["recipients"] = sorted(rows)
    return payload


def naive_commit_revoke(
    file: File,
    owner: str,
    revoked: str,
    blob: bytes,
    wrapped_keys: dict[str, bytes],
) -> None:
    """Store a revocation that the OWNER'S CLIENT already performed locally.

    The validation below is integrity checking, not decryption: it confirms the
    submitted recipient set is exactly "everyone who had access, minus the
    revoked user", so a buggy or malicious client cannot quietly add someone.
    """
    if owner != file.owner_username:
        raise VaultError(f"only the owner ('{file.owner_username}') may commit a revocation")
    if revoked == file.owner_username:
        raise VaultError(
            f"'{revoked}' owns '{file.file_id}' -- an owner cannot be revoked from "
            f"their own file (it would leave the file unreadable and unrevocable)")

    current = {r.recipient_username for r in file.wrapped_keys.all()}
    if revoked not in current:
        raise VaultError(f"'{revoked}' does not currently have access to '{file.file_id}'")

    expected = current - {revoked}
    if set(wrapped_keys) != expected:
        raise VaultError(
            f"submitted recipients {sorted(wrapped_keys)} do not match the expected "
            f"set after revoking '{revoked}': {sorted(expected)}"
        )

    # A real revocation must produce new ciphertext. Identical bytes mean the
    # client skipped the re-encryption step.
    if _same_ciphertext(file, blob, owner):
        raise VaultError("submitted ciphertext is unchanged -- the file was not re-encrypted")

    _replace_blob(file, blob, owner)
    file.wrapped_keys.all().delete()
    WrappedKey.objects.bulk_create([
        WrappedKey(file=file, recipient_username=name, wrapped_key=wrapped)
        for name, wrapped in wrapped_keys.items()
    ])


# ===========================================================================
# Mechanism 2: key tree  (lkh_tree.py, run by the client)
# ===========================================================================
#
# The server stores a tree of CIPHERTEXTS and nothing else: leaf keys wrapped
# under members' RSA public keys, node keys encrypted under child keys, the DEK
# encrypted under the root key, and the tree secret wrapped for the owner.
# Opening any of it starts with an RSA private key, and the server has none.
#
# What the server CAN do is bookkeeping on the tree's shape: check that what a
# client submits is structurally whole, and pick out the ciphertexts that lie
# on one member's path.

# A tree of height 20 holds a million members; anything taller is a mistake.
MAX_TREE_HEIGHT = 20


def _b64(raw: bytes) -> str:
    return base64.b64encode(bytes(raw)).decode()


def _check_tree(height, members, versions, links, leaf_wraps) -> None:
    if not 0 <= height <= MAX_TREE_HEIGHT:
        raise VaultError(f"tree height must be between 0 and {MAX_TREE_HEIGHT}")
    problems = shape.structure_problems(height, members, versions, links, leaf_wraps)
    if problems:
        raise VaultError("the submitted key tree is not complete: " + "; ".join(problems[:5]))


def _apply_tree_patch(links: dict, drop: list[str], new_links: dict) -> dict:
    """Apply a client's link changes. Ciphertexts are moved around, never opened."""
    links = {node: dict(by_child) for node, by_child in links.items()}
    for entry in drop:
        if ">" in entry:
            upper, lower = entry.split(">", 1)
            links.get(upper, {}).pop(lower, None)
        else:
            links.pop(entry, None)
    for upper, by_child in new_links.items():
        links.setdefault(upper, {}).update(by_child)
    return {node: by_child for node, by_child in links.items() if by_child}


def tree_store_upload(
    file_id: str,
    owner: str,
    blob: bytes,
    height: int,
    members: dict[str, int],
    versions: dict[str, int],
    links: dict[str, dict[str, str]],
    leaf_wraps: dict[str, str],
    wrapped_dek: bytes,
    manager_secret: bytes,
) -> File:
    """POST /api/tree/upload/ -- store a key tree the OWNER'S CLIENT built.

    owner_client.upload_tree() generated the tree secret, derived every node
    key, encrypted the file and produced every ciphertext below, all on the
    owner's machine.  The server checks the tree is structurally whole -- every
    member has a wrapped leaf key and an unbroken chain of links to the root --
    and stores it.  It cannot check the ciphertexts are *right*, because it has
    no key to open them with; that is the point.

    The owner must be a member: they are the group manager, and they read their
    own file like anyone else, by climbing from their leaf.
    """
    if not blob:
        raise VaultError("the uploaded ciphertext is empty")
    if owner not in members:
        raise VaultError(f"the owner ('{owner}') must be a member of the key tree")
    if not wrapped_dek or not manager_secret:
        raise VaultError("the wrapped DEK and the wrapped tree secret are both required")
    require_registered(list(members))
    _check_tree(height, members, versions, links, leaf_wraps)

    file = _create_file(file_id, owner, File.TREE, blob)
    TreeState.objects.create(
        file=file, height=height, members=members, versions=versions, links=links,
        leaf_wraps=leaf_wraps, wrapped_dek=bytes(wrapped_dek),
        manager_secret=bytes(manager_secret),
    )
    return file


def tree_file_payload(file: File, caller: str) -> dict | None:
    """Read-only view of a tree file for the CALLER (GET /api/tree/file/<id>/).

    A member gets the ciphertext blob and the pieces that lie on THEIR path:
    their own wrapped leaf key, the log2(n) links from their leaf to the root,
    and the wrapped DEK.  Every one of those is ciphertext; the first is opened
    with the member's RSA private key, on their device, and the rest unlock in
    sequence from there.

    The owner additionally gets what the group manager needs to rebuild keys:
    the wrapped tree secret (openable only with the owner's private key) and
    the tree's shape.

    Returns None when the caller is not a member of this file's tree -> 403.
    """
    state = file.tree_state
    leaf_index = state.members.get(caller)
    if leaf_index is None:
        return None

    payload = {
        "file_id": file.file_id,
        "mechanism": file.mechanism,
        "owner": file.owner_username,
        # The ciphertext itself when it is small; None when it is large, in
        # which case the client streams it from /api/blobs/file/<file_id>/.
        "blob_b64": blobs.inline_b64(file),
        "blob_size": file.blob_size,
        "height": state.height,
        "leaf": leaf_index,
        # The caller's leaf key, wrapped under the caller's RSA public key.
        "leaf_wrap_b64": state.leaf_wraps[caller],
        # The links on the caller's path, bottom-up. Nobody else's.
        "path_links": [
            state.links[upper][lower]
            for upper, lower in shape.path_steps(leaf_index, state.height)
        ],
        "wrapped_dek_b64": _b64(state.wrapped_dek),
    }
    if caller == file.owner_username:
        # Group-manager material. The secret is ciphertext to everyone but the
        # owner; members and versions are the tree's shape, not secrets.
        payload["manager_secret_b64"] = _b64(state.manager_secret)
        payload["members"] = state.members
        payload["versions"] = state.versions
    return payload


def tree_commit_revoke(
    file: File,
    owner: str,
    revoked: str,
    blob: bytes,
    versions: dict[str, int],
    links: dict[str, dict[str, str]],
    drop: list[str],
    wrapped_dek: bytes,
) -> None:
    """Store a tree revocation the OWNER'S CLIENT already performed locally.

    lkh_tree.revoke() ran on the owner's machine: it replaced every key on the
    revoked member's path and re-encrypted each new key for the members who
    remain.  What arrives is a PATCH -- the handful of changed versions and
    links, O(log n) of them -- plus the re-encrypted file and its re-wrapped
    DEK.

    The server cannot verify the ciphertexts, but it can verify the SHAPE of an
    honest revocation, and refuses anything else:
      * every node the revoked member knew, that anyone is still under, got a
        new key version and new link ciphertexts;
      * the revoked member's leaf, wrapped key and links are gone;
      * everyone who remains still has an unbroken chain to the root;
      * the file and the wrapped DEK both changed.
    """
    if owner != file.owner_username:
        raise VaultError(f"only the owner ('{file.owner_username}') may commit a revocation")

    state = file.tree_state
    if revoked not in state.members:
        raise VaultError(f"'{revoked}' does not currently have access to '{file.file_id}'")
    if revoked == file.owner_username:
        raise VaultError(
            f"'{revoked}' owns '{file.file_id}' -- an owner cannot be revoked from "
            f"their own file (nobody else could manage its key tree)")

    members = {name: leaf for name, leaf in state.members.items() if name != revoked}
    vacated = state.members[revoked]
    still_used = shape.occupied(members, state.height)

    for node, version in versions.items():
        if version <= state.versions.get(node, 0):
            raise VaultError(f"node {node}: a key version can only go up")
    for node in shape.path(vacated, state.height)[1:]:
        if node in still_used and node not in versions:
            raise VaultError(
                f"node {node} was known to '{revoked}' and was not given a new key")

    new_versions = {**state.versions, **versions}
    new_links = _apply_tree_patch(state.links, drop, links)
    new_wraps = {name: wrap for name, wrap in state.leaf_wraps.items() if name != revoked}

    # A rotated node must come with fresh ciphertexts for everyone below it.
    for node in versions:
        for child, ciphertext in new_links.get(node, {}).items():
            if state.links.get(node, {}).get(child) == ciphertext:
                raise VaultError(f"node {node} got a new key but an old link to {child}")

    _check_tree(state.height, members, new_versions, new_links, new_wraps)

    if _same_ciphertext(file, blob, owner):
        raise VaultError("submitted ciphertext is unchanged -- the file was not re-encrypted")
    if not wrapped_dek or bytes(wrapped_dek) == bytes(state.wrapped_dek):
        raise VaultError("the wrapped DEK is unchanged -- a revocation needs a new DEK")

    _replace_blob(file, blob, owner)
    state.members = members
    state.versions = new_versions
    state.links = new_links
    state.leaf_wraps = new_wraps
    state.wrapped_dek = bytes(wrapped_dek)
    state.save()


def tree_store_share(
    file: File,
    owner: str,
    recipient: str,
    height: int,
    leaf: int,
    versions: dict[str, int],
    links: dict[str, dict[str, str]],
    leaf_wrap: str,
    wrapped_dek: bytes | None,
) -> None:
    """POST /api/tree/share/ -- add ONE member after upload.

    lkh_tree.join() ran on the owner's machine: it put the newcomer at a free
    leaf, wrapped that leaf's key under the newcomer's RSA public key, and
    connected the leaf to the keys the tree already uses.  Nothing is rotated
    and the file is not re-encrypted -- the newcomer is being let in.

    If the tree was full it grew by one level, which gives it a new root key;
    the DEK then has to be re-wrapped under that key (the 32-byte DEK, not the
    file), so `wrapped_dek` must accompany a growth and nothing else.
    """
    if owner != file.owner_username:
        raise VaultError(f"only the owner ('{file.owner_username}') may share this file")

    state = file.tree_state
    if recipient in state.members:
        raise VaultError(f"'{recipient}' already has access to '{file.file_id}'")
    require_registered([recipient])
    if not leaf_wrap:
        raise VaultError("the newcomer's wrapped leaf key is required")

    grew = height == state.height + 1
    if height != state.height and not grew:
        raise VaultError("a key tree can only stay the same height or grow by one level")
    if leaf in state.members.values():
        raise VaultError(f"leaf {leaf} is already taken")

    # Joining lets someone in; it must not disturb a key anyone already uses.
    in_use = shape.occupied(state.members, state.height)
    for node, version in versions.items():
        if node in in_use:
            raise VaultError(f"node {node} is already in use; joining must not replace its key")
        if version <= state.versions.get(node, 0):
            raise VaultError(f"node {node}: a key version can only go up")

    members = {**state.members, recipient: leaf}
    new_versions = {**state.versions, **versions}
    new_links = _apply_tree_patch(state.links, [], links)
    new_wraps = {**state.leaf_wraps, recipient: leaf_wrap}
    _check_tree(height, members, new_versions, new_links, new_wraps)

    if grew:
        if not wrapped_dek or bytes(wrapped_dek) == bytes(state.wrapped_dek):
            raise VaultError(
                "the tree grew, so it has a new root key -- the DEK must be re-wrapped under it")
        state.wrapped_dek = bytes(wrapped_dek)
    elif wrapped_dek and bytes(wrapped_dek) != bytes(state.wrapped_dek):
        raise VaultError("the root key did not change, so the wrapped DEK must not either")

    state.height = height
    state.members = members
    state.versions = new_versions
    state.links = new_links
    state.leaf_wraps = new_wraps
    state.save()


# ===========================================================================
# Mechanism 3: proxy re-encryption  (pre_sharing.py)
# ===========================================================================
#
#   naive  -> N wrapped keys per file. Revoke = rewrite all of them + the file.
#   tree   -> 2 wrapped keys per file. Revoke = rotate a branch + rewrite file.
#   PRE    -> 1 capsule per file, never rewritten, plus one kfrag per recipient.
#             Revoke = DELETE ONE ROW. Nothing is re-encrypted.


def pre_store_upload(
    file_id: str,
    owner: str,
    blob: bytes,
    capsule: bytes,
    dek_ciphertext: bytes,
    owner_public_key: bytes,
    threshold: int = 1,
    shares: int = 1,
) -> File:
    """POST /api/pre/upload/ -- store an upload the OWNER'S CLIENT encrypted.

    owner_client.upload_pre() encrypted the file and sealed its DEK ONCE under
    the owner's own Umbral public key, on the owner's machine.  The server
    receives ciphertext, a capsule and an encrypted DEK; it cannot open them.

    `threshold` and `shares` fix how this file's delegations are split across
    proxies (T-of-N).  They are set at upload and never change.

    Two integrity checks, neither of which needs a secret: the capsule must
    parse, and the submitted owner public key must be the one registered for
    the caller.
    """
    if not blob:
        raise VaultError("the uploaded ciphertext is empty")
    if not 1 <= threshold <= shares:
        raise VaultError("the threshold must be between 1 and the number of shares")
    if shares > settings.PRE_PROXY_COUNT:
        raise VaultError(
            f"this deployment runs {settings.PRE_PROXY_COUNT} proxies; "
            f"a delegation cannot be split across {shares}")

    registered_pk = pre_sharing.public_key_to_bytes(load_umbral_public_key(owner))
    if bytes(owner_public_key) != registered_pk:
        raise VaultError(
            f"the submitted owner public key is not the one registered for '{owner}'")
    try:
        pre_sharing.capsule_from_bytes(bytes(capsule))
    except Exception:
        raise VaultError("the submitted capsule is not a valid Umbral capsule")
    if not dek_ciphertext:
        raise VaultError("the encrypted DEK is empty")

    file = _create_file(file_id, owner, File.PRE, blob)
    PREFile.objects.create(
        file=file,
        capsule=bytes(capsule),
        dek_ciphertext=bytes(dek_ciphertext),
        owner_public_key=registered_pk,
        threshold=threshold,
        shares=shares,
    )
    return file


def _check_proxy(file: File, proxy_id: int) -> None:
    if not 0 <= proxy_id < file.pre_state.shares:
        raise VaultError(
            f"'{file.file_id}' is split across proxies 0..{file.pre_state.shares - 1}; "
            f"there is no proxy {proxy_id} for it")


def pre_readers(file: File) -> list[str]:
    """Recipients who can currently collect enough cfrags to read the file."""
    counts: dict[str, int] = {}
    for name in PREGrant.objects.filter(file=file).values_list("recipient_username", flat=True):
        counts[name] = counts.get(name, 0) + 1
    return sorted(name for name, held in counts.items() if held >= file.pre_state.threshold)


def pre_store_grant(file: File, owner: str, recipient: str, kfrag: bytes,
                    proxy_id: int = 0) -> PREGrant:
    """Store one kfrag, at ONE PROXY, that the OWNER'S CLIENT minted.

    Generating kfrags needs the OWNER'S Umbral SECRET key, so it happens on
    the owner's machine (owner_client.share_pre).  For a T-of-N file the owner
    mints N fragments and sends each to a different proxy; this stores the one
    addressed to `proxy_id`.

    The one check that involves the kfrag is a signature verification against
    PUBLIC keys only: the kfrag must have been signed by this file's owner and
    aimed at this recipient.  A proxy also refuses a fragment another proxy
    already holds -- N copies of one fragment are not a T-of-N split.
    """
    if owner != file.owner_username:
        raise VaultError(f"only the owner ('{file.owner_username}') may share this file")
    if recipient == owner:
        raise VaultError("the owner already holds the capsule; no kfrag needed")
    _check_proxy(file, proxy_id)
    if PREGrant.objects.filter(file=file, recipient_username=recipient, proxy_id=proxy_id).exists():
        raise VaultError(f"'{recipient}' already has access to '{file.file_id}'")

    require_registered([recipient])
    owner_pk = pre_sharing.public_key_from_bytes(bytes(file.pre_state.owner_public_key))
    recipient_pk = load_umbral_public_key(recipient)

    try:
        # PUBLIC keys only: verifying key, delegating key, receiving key.
        pre_sharing.kfrag_from_bytes(bytes(kfrag)).verify(owner_pk, owner_pk, recipient_pk)
    except Exception:
        raise VaultError(
            f"the submitted kfrag does not verify as a delegation from "
            f"'{owner}' to '{recipient}'")

    for other in PREGrant.objects.filter(file=file, recipient_username=recipient):
        if bytes(other.kfrag) == bytes(kfrag):
            raise VaultError(
                f"proxy {other.proxy_id} already holds this exact fragment -- "
                f"each proxy must be given a different one")

    return PREGrant.objects.create(
        file=file,
        recipient_username=recipient,
        proxy_id=proxy_id,
        kfrag=bytes(kfrag),
    )


def pre_revoke(file: File, owner: str, recipient: str, proxy_id: int = 0) -> int:
    """Revoke at ONE PROXY -> DELETE ONE ROW. THAT IS THE ENTIRE OPERATION.

    !!  THIS FUNCTION CONTAINS NO CRYPTOGRAPHIC OPERATIONS.  !!

    Read the body: an ownership check, a filter and a delete.  There is no new
    DEK, no re-encryption, no re-wrapping, no key rotation, no call into
    pre_sharing or umbral_pre of any kind.  The stored ciphertext, the capsule
    and every other recipient's kfrag are left byte-for-byte identical.

    For a T-of-N file the owner sends this to every proxy.  Each proxy deletes
    only its own fragment.

    Enforced, not merely asserted: see
    test_pre_api.PRERevocationTests.test_revoke_performs_zero_crypto_operations.

    (settings.PRE_DISHONEST_PROXIES is a fault-injection switch for tests: a
    proxy listed there says "done" and keeps the fragment, which is exactly
    the misbehaviour a threshold is meant to survive.)
    """
    if owner != file.owner_username:
        raise VaultError(f"only the owner ('{file.owner_username}') may revoke")
    _check_proxy(file, proxy_id)

    grants = PREGrant.objects.filter(file=file, recipient_username=recipient, proxy_id=proxy_id)
    if not grants.exists():
        raise VaultError(f"'{recipient}' does not currently have access to '{file.file_id}'")
    if proxy_id in settings.PRE_DISHONEST_PROXIES:
        return 1            # claims to have deleted it. It has not.
    deleted, _ = grants.delete()
    return deleted


def _reencrypt_for(file: File, grant: PREGrant, caller: str) -> str:
    """THE PROXY STEP: capsule + this proxy's kfrag -> a cfrag for `caller`."""
    state = file.pre_state
    owner_pk = pre_sharing.public_key_from_bytes(bytes(state.owner_public_key))
    capsule = pre_sharing.capsule_from_bytes(bytes(state.capsule))
    recipient_pk = load_umbral_public_key(caller)
    kfrag = pre_sharing.kfrag_from_bytes(bytes(grant.kfrag))

    # >>> Inputs: a capsule, a kfrag, and three PUBLIC keys. No secret anywhere.
    cfrag = pre_sharing.server_reencrypt(
        capsule, kfrag,
        verifying_pk=owner_pk, delegating_pk=owner_pk, receiving_pk=recipient_pk,
    )
    return base64.b64encode(pre_sharing.cfrag_to_bytes(cfrag)).decode()


def pre_proxy_cfrag(file: File, caller: str, proxy_id: int) -> dict | None:
    """GET /api/pre/proxy/<n>/cfrag/<id>/ -- ONE proxy's contribution.

    If this proxy holds a kfrag for the caller it re-encrypts the capsule with
    it and returns the resulting cfrag.  One cfrag is useless below the
    threshold: the caller has to collect them from T different proxies.

    Returns None when this proxy has no kfrag for the caller -> 403.
    """
    _check_proxy(file, proxy_id)
    grant = PREGrant.objects.filter(
        file=file, recipient_username=caller, proxy_id=proxy_id).first()
    if grant is None:
        return None
    return {"file_id": file.file_id, "proxy": proxy_id,
            "cfrag_b64": _reencrypt_for(file, grant, caller)}


def pre_file_payload(file: File, caller: str) -> dict | None:
    """Read-only view for the CALLER (GET /api/pre/file/<id>/).

    Returns the ciphertext blob, the capsule and the encrypted DEK -- none of
    which the server can open -- plus how the delegation is split.

    For a 1-of-1 file the storage server is also the only proxy, so the cfrag
    is included right here, as it always was.  For a T-of-N file it is not: the
    reader collects cfrags from the proxies themselves (pre_proxy_cfrag).

    What the server does NOT do here: decrypt anything.  It cannot.  Producing
    a cfrag requires no private key, and turning cfrags back into a DEK
    requires the recipient's Umbral secret key, which exists only on the
    recipient's device.

    Returns None when no proxy holds a kfrag for the caller -> 403.
    """
    state = file.pre_state
    payload = {
        "file_id": file.file_id,
        "mechanism": file.mechanism,
        "owner": file.owner_username,
        # The ciphertext itself when it is small; None when it is large, in
        # which case the client streams it from /api/blobs/file/<file_id>/.
        "blob_b64": blobs.inline_b64(file),
        "blob_size": file.blob_size,
        "capsule_b64": base64.b64encode(bytes(state.capsule)).decode(),
        "dek_ciphertext_b64": base64.b64encode(bytes(state.dek_ciphertext)).decode(),
        "owner_public_key_b64": base64.b64encode(bytes(state.owner_public_key)).decode(),
        "threshold": state.threshold,
        "shares": state.shares,
    }

    # The owner needs no cfrag: they can open their own capsule directly.
    if caller == file.owner_username:
        payload["is_owner"] = True
        payload["recipients"] = sorted(set(
            PREGrant.objects.filter(file=file).values_list("recipient_username", flat=True)))
        return payload

    grants = list(PREGrant.objects.filter(file=file, recipient_username=caller))
    if not grants:
        # Revoked everywhere, or never shared with. Either way no proxy has
        # anything to transform -- this is what revocation accomplishes.
        return None

    payload["is_owner"] = False
    if state.shares == 1:
        payload["cfrag_b64"] = _reencrypt_for(file, grants[0], caller)
    return payload

# ===========================================================================
# Mechanism 4: attribute-based encryption  (abe_sharing.py, run by the client)
# ===========================================================================
#
#   naive  -> a list of people, one wrapped DEK each.
#   tree   -> a list of people, arranged so a revocation touches one path.
#   PRE    -> a list of people, one kfrag each.
#   ABE    -> NO list of people. A policy over attributes; the DEK is sealed
#             once and anyone whose key satisfies the policy can open it.
#
# The server's part is bookkeeping over attribute NAMES.  It holds public
# parameters, sealed DEKs and users' attribute keys sealed under their own RSA
# public keys -- none of which it can open -- and it never runs the ABE scheme.


def _authority(owner: str) -> ABEAuthority:
    authority = ABEAuthority.objects.filter(owner_username=owner).first()
    if authority is None:
        raise VaultError(f"'{owner}' has not set up an ABE authority yet")
    return authority


def abe_create_authority(owner: str, public_params: bytes) -> ABEAuthority:
    """POST /api/abe/authority/ -- publish an owner's ABE PUBLIC parameters.

    The owner ran abe_sharing.setup() on their own machine.  The master key it
    produced stays in their keystore; only the public half is sent here.
    """
    if ABEAuthority.objects.filter(owner_username=owner).exists():
        raise VaultError(f"'{owner}' already has an ABE authority")
    if not public_params:
        raise VaultError("the public parameters are empty")
    return ABEAuthority.objects.create(owner_username=owner, public_params=bytes(public_params))


def abe_authority_payload(owner: str, caller: str) -> dict:
    """GET /api/abe/authority/<owner>/ -- public parameters and attribute table.

    Everything here is public.  The owner additionally sees who holds which
    attribute, which they need in order to reissue keys on a revocation.
    """
    authority = _authority(owner)
    payload = {
        "owner": owner,
        "public_params_b64": base64.b64encode(bytes(authority.public_params)).decode(),
        "attributes": authority.attributes,
    }
    if caller == owner:
        payload["grants"] = {
            grant.recipient_username: grant.attributes
            for grant in ABEGrant.objects.filter(owner_username=owner)
        }
        payload["files"] = {
            state.file.file_id: state.policy
            for state in ABEFile.objects.filter(file__owner_username=owner).select_related("file")
        }
    return payload


def abe_store_grant(owner: str, recipient: str, attributes: list[str],
                    new_attributes: dict[str, dict], wrapped_key: bytes) -> ABEGrant:
    """POST /api/abe/grant/ -- store a user's attribute key, sealed for them.

    The owner issued the key with the master key, on their machine, and sealed
    it under the recipient's RSA public key.  The server stores the sealed key
    and the list of attribute NAMES it carries.

    Granting REPLACES the user's key: an ABE user holds one key carrying all
    their attributes, so adding an attribute means issuing a new, larger key.
    An attribute must not be dropped this way -- taking one away is a
    revocation, which has to bump the attribute's version (abe_commit_revoke).

    `new_attributes` defines attribute names the owner is using for the first
    time; each starts at version 1.
    """
    authority = _authority(owner)
    require_registered([recipient])
    if not wrapped_key:
        raise VaultError("the sealed attribute key is empty")
    if not attributes:
        raise VaultError("a grant needs at least one attribute")

    table = dict(authority.attributes)
    used_ids = {entry["id"] for entry in table.values()}
    for name, entry in new_attributes.items():
        if not abe_policy.valid_name(name):
            raise VaultError(f"'{name}' is not a valid attribute name")
        if name in table:
            raise VaultError(f"attribute '{name}' already exists")
        if entry.get("version") != 1 or entry.get("id") in used_ids:
            raise VaultError(f"attribute '{name}' must start at version 1 with an unused id")
        used_ids.add(entry["id"])
        table[name] = {"id": entry["id"], "version": 1}

    unknown = [name for name in attributes if name not in table]
    if unknown:
        raise VaultError(f"unknown attribute(s): {', '.join(sorted(unknown))}")

    existing = ABEGrant.objects.filter(owner_username=owner, recipient_username=recipient).first()
    if existing is not None:
        dropped = set(existing.attributes) - set(attributes)
        if dropped:
            raise VaultError(
                f"a grant cannot take away '{sorted(dropped)[0]}' -- "
                f"removing an attribute is a revocation (POST /api/abe/commit-revoke/)")

    authority.attributes = table
    authority.save()
    grant, _ = ABEGrant.objects.update_or_create(
        owner_username=owner, recipient_username=recipient,
        defaults={"attributes": sorted(set(attributes)), "wrapped_key": bytes(wrapped_key)},
    )
    return grant


def abe_readers(file: File) -> list[str]:
    """Who currently satisfies this file's policy, judged by attribute NAMES.

    For listing only.  Whether someone can really decrypt is decided by the
    ABE key they hold, which the server cannot inspect.
    """
    policy = file.abe_state.policy
    return sorted(
        grant.recipient_username
        for grant in ABEGrant.objects.filter(owner_username=file.owner_username)
        if abe_policy.satisfies(policy, grant.attributes)
    )


def abe_store_upload(file_id: str, owner: str, blob: bytes, policy: str,
                     sealed_dek: bytes) -> File:
    """POST /api/abe/upload/ -- store a file whose DEK is sealed under a policy.

    owner_client.upload_abe() encrypted the file and sealed its DEK under the
    policy, on the owner's machine, using only the public parameters.  The
    server checks the policy parses and names attributes that exist, and
    stores it.  There is no recipient list to store.
    """
    if not blob:
        raise VaultError("the uploaded ciphertext is empty")
    if not sealed_dek:
        raise VaultError("the sealed DEK is empty")
    authority = _authority(owner)
    try:
        names = abe_policy.attributes_in(policy)
        abe_policy.satisfies(policy, [])
    except abe_policy.PolicyError as exc:
        raise VaultError(str(exc))
    unknown = [name for name in names if name not in authority.attributes]
    if unknown:
        raise VaultError(f"the policy names unknown attribute(s): {', '.join(sorted(unknown))}")

    file = _create_file(file_id, owner, File.ABE, blob)
    ABEFile.objects.create(file=file, policy=policy, sealed_dek=bytes(sealed_dek))
    return file


def abe_file_payload(file: File, caller: str) -> dict | None:
    """Read-only view for the CALLER (GET /api/abe/file/<id>/).

    A reader gets the ciphertext, the sealed DEK, the public parameters and
    THEIR OWN attribute key (sealed under their RSA public key).  The server
    hands these out only to someone whose attribute names satisfy the policy,
    but that is a courtesy: the sealed DEK is useless to anyone whose key does
    not satisfy it, whatever the server does.

    Returns None when the caller is neither the owner nor a satisfying holder
    -> 403.
    """
    state = file.abe_state
    authority = _authority(file.owner_username)
    payload = {
        "file_id": file.file_id,
        "mechanism": file.mechanism,
        "owner": file.owner_username,
        "policy": state.policy,
        # The ciphertext itself when it is small; None when it is large, in
        # which case the client streams it from /api/blobs/file/<file_id>/.
        "blob_b64": blobs.inline_b64(file),
        "blob_size": file.blob_size,
        "sealed_dek_b64": base64.b64encode(bytes(state.sealed_dek)).decode(),
        "public_params_b64": base64.b64encode(bytes(authority.public_params)).decode(),
    }
    if caller == file.owner_username:
        # The owner is the authority: they can issue themselves whatever key
        # the policy needs, so they are sent the attribute table instead.
        payload["is_owner"] = True
        payload["attributes"] = authority.attributes
        return payload

    grant = ABEGrant.objects.filter(
        owner_username=file.owner_username, recipient_username=caller).first()
    if grant is None or not abe_policy.satisfies(state.policy, grant.attributes):
        return None
    payload["is_owner"] = False
    payload["key_wrap_b64"] = base64.b64encode(bytes(grant.wrapped_key)).decode()
    return payload


def abe_commit_revoke(
    owner: str,
    recipient: str,
    attribute: str,
    grants: dict[str, bytes],
    files: dict[str, dict],
) -> dict:
    """Store an attribute revocation the OWNER'S CLIENT performed locally.

    A key that has been issued cannot be taken back, so the attribute itself
    moves on: its version goes up by one, which makes every key and every
    ciphertext issued for the old version useless against the new.  The
    owner's client therefore sends:

      * `grants` -- a freshly issued key for every OTHER holder of the
        attribute (and for the revoked user too, if they keep other
        attributes, now without this one);
      * `files`  -- every file whose policy uses the attribute, re-encrypted
        under a new DEK and re-sealed under the new version.

    The server cannot open any of it, but it knows from the attribute NAMES
    exactly who and what must be covered, and refuses a revocation that leaves
    a holder or a file behind.
    """
    authority = _authority(owner)
    if attribute not in authority.attributes:
        raise VaultError(f"unknown attribute '{attribute}'")

    all_grants = {g.recipient_username: g for g in ABEGrant.objects.filter(owner_username=owner)}
    target = all_grants.get(recipient)
    if target is None or attribute not in target.attributes:
        raise VaultError(f"'{recipient}' does not currently hold '{attribute}'")

    # Who must receive a new key.
    must_reissue = {name for name, grant in all_grants.items()
                    if attribute in grant.attributes and name != recipient}
    remaining_for_target = [name for name in target.attributes if name != attribute]
    if remaining_for_target:
        must_reissue.add(recipient)
    if set(grants) != must_reissue:
        raise VaultError(
            f"new keys were submitted for {sorted(grants)} but must cover exactly "
            f"{sorted(must_reissue)}")
    for name, wrapped in grants.items():
        if not wrapped or bytes(wrapped) == bytes(all_grants[name].wrapped_key):
            raise VaultError(f"'{name}' was not issued a new key")

    # Which files must be re-encrypted.
    affected = {
        state.file.file_id: state
        for state in ABEFile.objects.filter(file__owner_username=owner).select_related("file")
        if attribute in abe_policy.attributes_in(state.policy)
    }
    if set(files) != set(affected):
        raise VaultError(
            f"files {sorted(files)} were re-encrypted but the attribute is used by "
            f"exactly {sorted(affected)}")
    for file_id, update in files.items():
        state = affected[file_id]
        if _same_ciphertext(state.file, update["blob"], owner):
            raise VaultError(f"'{file_id}' is unchanged -- the file was not re-encrypted")
        if bytes(update["sealed_dek"]) == bytes(state.sealed_dek):
            raise VaultError(f"'{file_id}' still has its old sealed DEK")

    table = dict(authority.attributes)
    table[attribute] = {"id": table[attribute]["id"], "version": table[attribute]["version"] + 1}
    authority.attributes = table
    authority.save()

    for name, wrapped in grants.items():
        grant = all_grants[name]
        if name == recipient:
            grant.attributes = remaining_for_target
        grant.wrapped_key = bytes(wrapped)
        grant.save()
    if not remaining_for_target:
        target.delete()

    for file_id, update in files.items():
        state = affected[file_id]
        _replace_blob(state.file, update["blob"], owner)
        state.sealed_dek = bytes(update["sealed_dek"])
        state.save()

    return {
        "attribute": attribute,
        "version": table[attribute]["version"],
        "keys_reissued": len(grants),
        "files_re_encrypted": len(files),
    }
