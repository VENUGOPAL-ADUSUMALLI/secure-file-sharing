"""
client_keystore.py -- where a user's OWN private keys live: on their device.

This is the piece that removes the last server-side secret.  Until now the
backend stored every user's RSA private key and Umbral secret key in its
database and the client scripts read them back out, as a stand-in for "a
client app that remembers its own key".  That stand-in is gone:

    * keys are generated HERE, on the user's machine       (create)
    * the private halves are written to a local file        (~/.vault-keys/)
    * only the PUBLIC halves are ever sent to the server    (public_material)

The server's database now contains no private key of any kind, so nothing it
stores can decrypt a naive or PRE file.

One file per user, `<directory>/<username>.json`, readable only by its owner
(mode 0600).  The directory is ~/.vault-keys by default and can be moved with
the VAULT_KEYSTORE_DIR environment variable -- which is also how you simulate
several separate devices on one machine: give each one its own directory.

The keys themselves come from the existing, unmodified modules: users.User
generates the RSA keypair and pre_sharing generates the Umbral one.

Scope note: the file is protected by file permissions, not by a passphrase.
Encrypting it under a passphrase is a hardening step for a real client; it
would not change anything the server sees.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.parse
from pathlib import Path

from cryptography.hazmat.primitives import serialization

import pre_sharing
from users import User

KEYSTORE_ENV = "VAULT_KEYSTORE_DIR"
DEFAULT_DIRECTORY = Path.home() / ".vault-keys"


class KeystoreError(Exception):
    """This device holds no key for that user, or already holds one."""


def directory() -> Path:
    """The keystore directory, read at call time so it can be redirected."""
    return Path(os.environ.get(KEYSTORE_ENV) or DEFAULT_DIRECTORY)


def path_for(username: str) -> Path:
    # Quoted so a username can never climb out of the keystore directory.
    return directory() / (urllib.parse.quote(username, safe="") + ".json")


def exists(username: str) -> bool:
    return path_for(username).is_file()


def usernames() -> list[str]:
    """Every user this device holds keys for."""
    if not directory().is_dir():
        return []
    return sorted(urllib.parse.unquote(p.stem) for p in directory().glob("*.json"))


def create(username: str) -> dict:
    """Generate a fresh identity for `username` and store it on this device.

    Returns the PUBLIC material to register with the server.  The private keys
    never leave this function except into the keystore file.
    """
    if exists(username):
        raise KeystoreError(f"this device already holds a key for '{username}'")

    user = User(username)  # <- real RSA-2048 keygen, from users.py
    umbral_sk, _ = pre_sharing.generate_recipient_keypair()

    record = {
        "username": username,
        "rsa_private_key_pem": user.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode(),
        "umbral_secret_key_b64": base64.b64encode(
            pre_sharing.secret_key_to_bytes(umbral_sk)).decode(),
    }

    directory().mkdir(parents=True, exist_ok=True)
    try:
        directory().chmod(0o700)
    except OSError:
        pass
    target = path_for(username)
    # Created 0600 from the start, so the key is never briefly world-readable.
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(record, handle)

    return public_material(username)


def delete(username: str) -> None:
    """Forget a user's keys on this device (e.g. after a failed registration)."""
    path_for(username).unlink(missing_ok=True)
    _abe_path(username).unlink(missing_ok=True)


def _record(username: str) -> dict:
    try:
        return json.loads(path_for(username).read_text())
    except FileNotFoundError:
        raise KeystoreError(
            f"this device holds no key for '{username}' "
            f"(looked in {directory()}) -- register first")


def load_user(username: str) -> User:
    """This user's own RSA keypair, as a genuine users.User.

    User.__init__ is bypassed via __new__ so we do not burn ~100ms generating
    a keypair only to overwrite it; wrap_key()/unwrap_key() are the original
    implementations either way.
    """
    private_key = serialization.load_pem_private_key(
        _record(username)["rsa_private_key_pem"].encode(), password=None)

    user = User.__new__(User)
    user.name = username
    user.private_key = private_key
    user.public_key = private_key.public_key()
    return user


def load_umbral_secret_key(username: str):
    """This user's own Umbral secret key."""
    return pre_sharing.secret_key_from_bytes(
        base64.b64decode(_record(username)["umbral_secret_key_b64"]))


def public_material(username: str) -> dict:
    """The PUBLIC halves of this user's keys -- all the server ever receives."""
    user = load_user(username)
    umbral_pk = load_umbral_secret_key(username).public_key()
    return {
        "public_key_pem": user.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode(),
        "umbral_public_key_b64": base64.b64encode(
            pre_sharing.public_key_to_bytes(umbral_pk)).decode(),
    }


# ===========================================================================
# ABE authority master key
# ===========================================================================
#
# A file owner who uses attribute-based encryption is the ABE authority for
# their own files (abe_sharing.py).  The authority's MASTER KEY can issue a key
# for any attribute, so it is as sensitive as a private key and is kept the
# same way: in a file on the owner's device, never sent to the server.


def _abe_path(username: str) -> Path:
    return directory() / (urllib.parse.quote(username, safe="") + ".abe")


def has_abe_master(username: str) -> bool:
    return _abe_path(username).is_file()


def save_abe_master(username: str, master_key: bytes) -> None:
    directory().mkdir(parents=True, exist_ok=True)
    target = _abe_path(username)
    target.unlink(missing_ok=True)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        json.dump({"username": username,
                   "abe_master_key_b64": base64.b64encode(master_key).decode()}, handle)


def load_abe_master(username: str) -> bytes:
    try:
        record = json.loads(_abe_path(username).read_text())
    except FileNotFoundError:
        raise KeystoreError(
            f"this device holds no ABE master key for '{username}' (looked in {directory()})")
    return base64.b64decode(record["abe_master_key_b64"])
