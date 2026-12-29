"""
abe_sharing.py

A fourth revocation mechanism: ATTRIBUTE-BASED ENCRYPTION (ciphertext-policy
ABE, the Bethencourt-Sahai-Waters scheme), alongside naive_revocation.py,
lkh_tree.py and pre_sharing.py.

The other three mechanisms all answer "who may read this file?" with a LIST OF
PEOPLE.  ABE answers with a RULE:

    naive / tree / PRE   "alice, bob and carol may read report.pdf"
    ABE                  "anyone who is (finance AND manager) may read it"

The file itself is encrypted exactly as before -- a DEK from
file_crypto.generate_dek(), used with file_crypto.encrypt_file().  What
changes is how the DEK is protected: it is encrypted ONCE, under a policy,
and anybody whose key carries attributes satisfying that policy can open it.
There is no per-recipient copy and no recipient list.

How it works
------------
1. An AUTHORITY runs setup() once, producing public parameters (published) and
   a master key (kept secret).  In this project a file's OWNER is the authority
   for their own files -- so there is no third party who could read everything,
   which is the usual objection to ABE (key escrow).

2. The authority gives each user a SECRET KEY for that user's attributes
   (issue_user_key).  Keys are bound to their holder: two users cannot pool
   their attributes to satisfy a policy neither satisfies alone.

3. To upload, the owner encrypts the DEK under a policy (seal_dek).  Only the
   public parameters are needed.

4. A reader opens it with their own attribute key (open_dek).  If their
   attributes do not satisfy the policy, decryption simply fails.

What ABE is good at, and what it is not
---------------------------------------
SHARING is where ABE wins.  One ciphertext serves every present and future
holder of the right attributes: give a newcomer the "finance" attribute once
and they can read every file whose policy they satisfy -- no per-file
operation, and the owner need not be online for each one.

REVOCATION is where it does not.  A key, once issued, cannot be taken back, so
this module revokes by ATTRIBUTE VERSIONING:

    * the attribute gets a new version       finance v1 -> finance v2
    * every OTHER holder is issued a new key (holders of that attribute - 1)
    * every file whose policy uses it is re-encrypted under the new version

So revoking one person from an attribute costs one key issuance per remaining
holder -- linear in the group, like the naive mechanism -- plus one
re-encryption per affected file.  The cost is paid once per ATTRIBUTE, though,
not once per file: if 500 files share a policy, the keys are still reissued
only once.

Like pre_sharing.py, everything here is a pure function; state lives in the
caller.  This module needs the `charm-crypto-framework` package, which in turn
needs the GMP and PBC system libraries -- see SETUP.md.  Nothing else in the
project depends on it, and the server never imports it: the server stores ABE
ciphertexts but performs no ABE operation.
"""

from __future__ import annotations

import contextlib
import hashlib
import io

from abe_policy import PolicyError, compile_policy, tokens_for
from file_crypto import decrypt_file, encrypt_file, generate_dek

try:
    from charm.core.engine.util import bytesToObject, objectToBytes
    from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
    from charm.toolbox.pairinggroup import GT, PairingGroup

    AVAILABLE = True
except ImportError:      # pragma: no cover - exercised only where charm is absent
    AVAILABLE = False

# A symmetric pairing group at roughly the 80-bit security level: the standard
# choice for the BSW07 scheme in Charm, and adequate for a study project.  A
# production system would pick a stronger curve.
CURVE = "SS512"

INSTALL_HINT = (
    "attribute-based encryption needs the 'charm-crypto-framework' package "
    "(and the GMP and PBC libraries) -- see SETUP.md"
)


class ABEUnavailable(RuntimeError):
    """charm-crypto is not installed on this machine."""


_state: dict = {}


def _scheme():
    if not AVAILABLE:
        raise ABEUnavailable(INSTALL_HINT)
    if not _state:
        _state["group"] = PairingGroup(CURVE)
        _state["cpabe"] = CPabe_BSW07(_state["group"])
    return _state["group"], _state["cpabe"]


@contextlib.contextmanager
def _quiet():
    # Charm prints a diagnostic line whenever a decryption is refused. That is
    # an expected outcome here, not an error worth a line on the terminal.
    with contextlib.redirect_stdout(io.StringIO()):
        yield


# Attribute names, versioned tokens and policy parsing live in abe_policy.py,
# which has no cryptography in it and is shared with the server.

# ===========================================================================
# Step 1: the authority
# ===========================================================================


def setup() -> tuple[bytes, bytes]:
    """Create an authority. Returns (public_params, master_key), serialized.

    The public parameters are published; anyone can encrypt with them.  The
    master key can issue a key for ANY attribute set, so whoever holds it can
    read everything encrypted under these parameters -- which is why, here,
    the authority is the file owner and not the storage server.
    """
    group, cpabe = _scheme()
    public, master = cpabe.setup()
    return objectToBytes(public, group), objectToBytes(master, group)


# ===========================================================================
# Step 2: issuing a user's key
# ===========================================================================


def issue_user_key(public_params: bytes, master_key: bytes, attribute_tokens: list[str]) -> bytes:
    """Issue a secret key carrying exactly these attributes.

    Every key gets fresh randomness of its own, which is what stops two users
    combining their keys: alice's "finance" and bob's "manager" do not add up
    to a key for "finance and manager".
    """
    group, cpabe = _scheme()
    key = cpabe.keygen(
        bytesToObject(public_params, group), bytesToObject(master_key, group),
        list(attribute_tokens))
    return objectToBytes(key, group)


# ===========================================================================
# Step 3: sealing a DEK under a policy
# ===========================================================================
#
# The scheme encrypts a random element of the pairing group, not arbitrary
# bytes.  So this is the usual hybrid construction: ABE-encrypt a random group
# element, hash it into an AES key, and use that key (with the unchanged
# file_crypto functions) to wrap the DEK.


def _wrapping_key(element, group) -> bytes:
    return hashlib.sha256(objectToBytes(element, group)).digest()


def seal_dek(public_params: bytes, dek: bytes, compiled_policy: str) -> bytes:
    """Encrypt a DEK so that any key satisfying the policy can open it.

    Needs only the PUBLIC parameters.  Returns one opaque blob; its size grows
    with the number of attributes in the policy, not with the number of
    people who can read the file.
    """
    group, cpabe = _scheme()
    element = group.random(GT)
    ciphertext = cpabe.encrypt(bytesToObject(public_params, group), element, compiled_policy)
    if not ciphertext:
        raise PolicyError(f"the scheme rejected the policy {compiled_policy!r}")
    header = objectToBytes(ciphertext, group)
    wrapped = encrypt_file(dek, _wrapping_key(element, group))
    return len(header).to_bytes(4, "big") + header + wrapped


# ===========================================================================
# Step 4: a reader opening it
# ===========================================================================


def open_dek(public_params: bytes, user_key: bytes, sealed: bytes) -> bytes | None:
    """Recover the DEK with a user's attribute key.

    Returns None when the key's attributes do not satisfy the policy -- the
    scheme refuses, there is nothing to brute-force and no partial result.
    """
    group, cpabe = _scheme()
    size = int.from_bytes(sealed[:4], "big")
    header, wrapped = sealed[4:4 + size], sealed[4 + size:]
    try:
        with _quiet():
            element = cpabe.decrypt(
                bytesToObject(public_params, group), bytesToObject(user_key, group),
                bytesToObject(header, group))
        if element is False or element is None:
            return None
        return decrypt_file(wrapped, _wrapping_key(element, group))
    except Exception:
        return None


# ===========================================================================
# Delivering a user's key to them
# ===========================================================================
#
# An ABE user key is a few hundred bytes -- too big to wrap directly with
# RSA-OAEP.  So it travels the same way a file does: under a fresh AES key,
# which is itself wrapped under the recipient's RSA PUBLIC key.  The server
# stores the result and cannot open it.

_RSA_WRAP_SIZE = 256      # RSA-2048 OAEP output, as produced by users.User.wrap_key


def seal_for(wrap_key, data: bytes) -> bytes:
    """Seal `data` for whoever holds the private half of `wrap_key`'s key.

    `wrap_key` is a users.User.wrap_key bound method (public key only).
    """
    transport_key = generate_dek()
    return wrap_key(transport_key) + encrypt_file(data, transport_key)


def open_sealed(unwrap_key, sealed: bytes) -> bytes:
    """Open something sealed with seal_for(), using our own private key."""
    transport_key = unwrap_key(sealed[:_RSA_WRAP_SIZE])
    return decrypt_file(sealed[_RSA_WRAP_SIZE:], transport_key)


if __name__ == "__main__":
    content = b"Quarterly financial report - confidential."

    public, master = setup()
    table = {"finance": {"id": 1, "version": 1}, "manager": {"id": 2, "version": 1},
             "auditor": {"id": 3, "version": 1}}
    policy = "finance and (manager or auditor)"

    dek = generate_dek()
    blob = encrypt_file(content, dek)
    sealed = seal_dek(public, dek, compile_policy(policy, table))
    print(f"[upload] DEK sealed under: {policy}   ({len(sealed)} bytes, no recipient list)")

    people = {"alice": ["finance", "manager"], "bob": ["finance"],
              "carol": ["finance", "auditor"], "dave": ["manager"]}
    keys = {name: issue_user_key(public, master, tokens_for(attrs, table))
            for name, attrs in people.items()}

    def try_read(name, sealed, blob):
        recovered = open_dek(public, keys[name], sealed)
        if recovered is None:
            print(f"[access] {name} {people[name]} -> DENIED")
        else:
            print(f"[access] {name} {people[name]} decrypted: {decrypt_file(blob, recovered)!r}")

    print("\n--- who satisfies the policy ---")
    for name in people:
        try_read(name, sealed, blob)

    print("\n--- revoking 'finance' from carol: bump the attribute's version ---")
    table["finance"]["version"] += 1
    people["carol"].remove("finance")
    reissued = 0
    for name, attrs in people.items():
        if "finance" in attrs:
            keys[name] = issue_user_key(public, master, tokens_for(attrs, table))
            reissued += 1
    new_dek = generate_dek()
    blob = encrypt_file(content, new_dek)
    sealed = seal_dek(public, new_dek, compile_policy(policy, table))
    print(f"[revoke-abe] reissued {reissued} keys (the remaining 'finance' holders), "
          f"re-encrypted 1 file")

    print("\n--- access after revocation (carol still holds her OLD key) ---")
    for name in people:
        try_read(name, sealed, blob)
