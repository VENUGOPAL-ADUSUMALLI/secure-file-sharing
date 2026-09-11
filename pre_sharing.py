"""
pre_sharing.py

A third revocation mechanism: PROXY RE-ENCRYPTION (Umbral), alongside
naive_revocation.py and key_tree.py.

The file itself is encrypted exactly as before -- a DEK from
file_crypto.generate_dek(), used with file_crypto.encrypt_file().  Nothing
about the file encryption changes.  What changes is how the DEK is shared and,
above all, how sharing is UNDONE:

    naive  revoke -> new DEK, re-encrypt the file, re-wrap for every survivor
    tree   revoke -> new DEK, re-encrypt the file, re-wrap once per branch
    PRE    revoke -> delete one kfrag.  Nothing is re-encrypted.  Nothing is
                     re-wrapped.  No key changes for anybody else.

How it works
------------
1. The owner encrypts the DEK under their OWN Umbral public key, producing a
   `capsule` (the encapsulated key) and a `ciphertext` (the encrypted DEK).
   At this point only the owner can open it.

2. To share with a recipient, the owner uses their own SECRET key plus the
   recipient's PUBLIC key to derive a re-encryption key fragment, a `kfrag`,
   and hands it to the server.  A kfrag is not a decryption key: on its own it
   reveals nothing about the DEK.

3. The server is the PROXY.  Given the capsule and a kfrag it computes a
   `cfrag` -- a transformed capsule fragment aimed at that one recipient.  This
   is the crucial property: server_reencrypt() below takes only a capsule and a
   kfrag.  It never sees the DEK, never sees a private key, and cannot itself
   decrypt anything.

4. The recipient combines the cfrag with their OWN secret key to recover the
   DEK, then decrypts the file with the existing file_crypto.decrypt_file().

5. Revocation deletes the recipient's kfrag.  Without it the proxy can no
   longer produce a cfrag for them, so they can no longer recover the DEK --
   and every other recipient's kfrag, the capsule, the DEK and the stored
   ciphertext are all completely untouched.

Note on module structure: key_tree.py keeps its state in module-level dicts.
Everything here is a pure function instead -- state lives in the caller (the
Django models, or the __main__ demo below).  That avoids the cross-request
state leakage that key_tree's globals forced services.py to work around.
"""

import umbral_pre as umbral

# Re-exported so callers can catch verification failures without importing
# umbral_pre themselves.
VerificationError = umbral.VerificationError


# ===========================================================================
# Keypairs
# ===========================================================================
#
# These are Umbral (secp256k1) keypairs, entirely separate from the RSA
# keypairs in users.py.  The naive mechanism wraps a DEK with RSA-OAEP; PRE
# encrypts it under an Umbral public key instead.


def generate_owner_keypair():
    """Umbral keypair for a file owner. Returns (secret_key, public_key)."""
    secret_key = umbral.SecretKey.random()
    return secret_key, secret_key.public_key()


def generate_recipient_keypair():
    """Umbral keypair for a recipient. Returns (secret_key, public_key).

    Identical construction to the owner's -- the distinction is purely about
    the role each key plays in the protocol below.
    """
    secret_key = umbral.SecretKey.random()
    return secret_key, secret_key.public_key()


# ===========================================================================
# Step 1: the owner encrypts the DEK for themselves
# ===========================================================================


def encrypt_dek_for_owner(dek: bytes, owner_pubkey):
    """Encrypt a DEK under the owner's own Umbral public key.

    Returns (capsule, ciphertext).  Only the owner's secret key can open this
    directly; everybody else needs a cfrag produced by the proxy.

    The `dek` is whatever file_crypto.generate_dek() produced -- this function
    does not care, and the file encryption itself is untouched.
    """
    capsule, ciphertext = umbral.encrypt(owner_pubkey, dek)
    return capsule, ciphertext


def owner_decrypt(capsule, ciphertext, owner_privkey) -> bytes:
    """The owner opening their own capsule directly, with no proxy involved."""
    return umbral.decrypt_original(owner_privkey, capsule, ciphertext)


# ===========================================================================
# Step 2: the owner delegates to a recipient (kfrag generation)
# ===========================================================================


def create_kfrags(owner_privkey, owner_pubkey, recipient_pubkey,
                  threshold: int = 1, shares: int = 1):
    """Derive re-encryption key fragments delegating from owner to recipient.

    This is the ONLY step that needs the owner's secret key, and it happens
    once per (file-owner, recipient) delegation.  The result is handed to the
    proxy; a kfrag lets the proxy TRANSFORM a capsule, not decrypt it.

    `threshold`/`shares` split the delegation across multiple proxies: with
    shares=N and threshold=T, a recipient needs cfrags from T distinct proxies.
    This project runs a single server, so the default is the degenerate 1-of-1
    case.  See BACKEND.md for why that choice weakens the trust story.

    Umbral signs each kfrag so that recipients can verify it really came from
    the owner.  We use the owner's own Umbral key as the signing key, which is
    why `owner_pubkey` doubles as the verifying key everywhere below.
    """
    signer = umbral.Signer(owner_privkey)
    assert public_key_to_bytes(signer.verifying_key()) == public_key_to_bytes(owner_pubkey), \
        "owner_pubkey must be the public half of owner_privkey"

    return umbral.generate_kfrags(
        owner_privkey,        # delegating_sk
        recipient_pubkey,     # receiving_pk
        signer,
        threshold,
        shares,
        True,                 # sign_delegating_key
        True,                 # sign_receiving_key
    )


# ===========================================================================
# Step 3: the PROXY step -- what the server does
# ===========================================================================


def server_reencrypt(capsule, kfrag, *,
                     verifying_pk=None, delegating_pk=None, receiving_pk=None):
    """Transform a capsule into a cfrag for one recipient. THE PROXY STEP.

    Look at what this function does and does not receive:

        receives:  a capsule, a kfrag, and optionally some PUBLIC keys
        does NOT receive:  the DEK, the file, the owner's secret key, or the
                           recipient's secret key

    There is no argument through which a private key or a plaintext could
    arrive.  The proxy genuinely cannot decrypt what it is re-encrypting; this
    is the defining property of proxy re-encryption and the reason the server
    can be storage-plus-a-little rather than a trusted party.

    The optional public keys let the proxy VERIFY the kfrag was honestly formed
    before using it (Umbral signs kfrags).  They are public, so passing them
    costs nothing.  Without them we fall back to skip_verification(), which is
    what a proxy that has not been told the parties' identities must do.
    """
    if isinstance(kfrag, umbral.VerifiedKeyFrag):
        verified = kfrag
    elif verifying_pk is not None:
        # Verification uses PUBLIC keys only.
        verified = kfrag.verify(verifying_pk, delegating_pk, receiving_pk)
    else:
        verified = kfrag.skip_verification()

    return umbral.reencrypt(capsule, verified)


# ===========================================================================
# Step 4: the recipient recovers the DEK
# ===========================================================================


def recipient_decrypt(capsule, cfrags, ciphertext, recipient_privkey, owner_pubkey) -> bytes:
    """Recover the DEK from cfrags, using the recipient's OWN secret key.

    This happens on the recipient's machine.  `cfrags` may be raw CapsuleFrags
    (which we verify here) or already-verified ones.  With the default 1-of-1
    delegation a single cfrag is enough.

    Returns the original DEK, ready to hand to file_crypto.decrypt_file().
    """
    receiving_pk = recipient_privkey.public_key()

    verified = []
    for cfrag in cfrags:
        if isinstance(cfrag, umbral.VerifiedCapsuleFrag):
            verified.append(cfrag)
        else:
            # owner_pubkey is both the delegating key and the verifying key --
            # see the note in create_kfrags.
            verified.append(cfrag.verify(capsule, owner_pubkey, owner_pubkey, receiving_pk))

    return umbral.decrypt_reencrypted(
        recipient_privkey, owner_pubkey, capsule, verified, ciphertext
    )


# ===========================================================================
# Revocation
# ===========================================================================


def revoke(grants: dict, recipient: str) -> bool:
    """Revoke `recipient` by deleting their kfrag. THAT IS THE WHOLE OPERATION.

    `grants` maps recipient name -> kfrag.  Returns True if someone was
    actually revoked.

    Deliberately note what is NOT here: no generate_dek, no encrypt_file, no
    umbral.encrypt, no generate_kfrags, no reencrypt.  Not one cryptographic
    operation.  The file's ciphertext, its DEK, the capsule and every other
    recipient's kfrag are all left exactly as they were.

    That is the entire efficiency claim of this mechanism, and it is O(1) in
    the size of the group -- compare naive_revocation.naive_revoke (O(users))
    and key_tree.revoke_bob (O(branches)).  There is a test that patches every
    crypto entry point and asserts none of them is called during a revocation.
    """
    return grants.pop(recipient, None) is not None


# ===========================================================================
# Serialization -- everything above travels over HTTP / into SQLite as bytes
# ===========================================================================
#
# Kept here rather than in the Django layer because knowing which umbral type
# round-trips through which constructor is library knowledge, not web
# knowledge. The Django services layer only base64s whatever these return.

def capsule_to_bytes(capsule) -> bytes:
    return bytes(capsule)


def capsule_from_bytes(raw: bytes):
    return umbral.Capsule.from_bytes(raw)


def kfrag_to_bytes(kfrag) -> bytes:
    """Serialize a (verified or unverified) kfrag."""
    return bytes(kfrag)


def kfrag_from_bytes(raw: bytes):
    """Deserialize to an UNVERIFIED KeyFrag -- verification needs public keys."""
    return umbral.KeyFrag.from_bytes(raw)


def cfrag_to_bytes(cfrag) -> bytes:
    return bytes(cfrag)


def cfrag_from_bytes(raw: bytes):
    """Deserialize to an UNVERIFIED CapsuleFrag; recipient_decrypt verifies it."""
    return umbral.CapsuleFrag.from_bytes(raw)


def public_key_to_bytes(public_key) -> bytes:
    return public_key.to_compressed_bytes()


def public_key_from_bytes(raw: bytes):
    return umbral.PublicKey.from_compressed_bytes(raw)


def secret_key_to_bytes(secret_key) -> bytes:
    return bytes(secret_key.to_be_bytes())


def secret_key_from_bytes(raw: bytes):
    return umbral.SecretKey.from_be_bytes(raw)


if __name__ == "__main__":
    from file_crypto import generate_dek, encrypt_file, decrypt_file

    content = b"Quarterly financial report - confidential."

    # --- the owner encrypts the file exactly as the other mechanisms do -----
    dek = generate_dek()
    blob = encrypt_file(content, dek)

    owner_sk, owner_pk = generate_owner_keypair()
    capsule, dek_ciphertext = encrypt_dek_for_owner(dek, owner_pk)
    print(f"[upload] file encrypted with a DEK; DEK sealed in a {len(bytes(capsule))}-byte capsule")

    # --- share with three people -------------------------------------------
    people = {}
    grants = {}
    for name in ["bob", "carol", "dave"]:
        sk, pk = generate_recipient_keypair()
        people[name] = (sk, pk)
        grants[name] = create_kfrags(owner_sk, owner_pk, pk)[0]
    print(f"[share] kfrags stored on the server for: {sorted(grants)}")

    def try_read(name):
        """Everything a recipient does, end to end."""
        sk, pk = people[name]
        kfrag = grants.get(name)
        if kfrag is None:
            print(f"[access] {name} has no kfrag -> DENIED")
            return None
        # server side: capsule + kfrag only
        cfrag = server_reencrypt(capsule, kfrag,
                                 verifying_pk=owner_pk, delegating_pk=owner_pk, receiving_pk=pk)
        # recipient side: their own secret key
        recovered_dek = recipient_decrypt(capsule, [cfrag], dek_ciphertext, sk, owner_pk)
        plaintext = decrypt_file(blob, recovered_dek)
        print(f"[access] {name} decrypted: {plaintext!r}")
        return plaintext

    print("\n--- everyone has access ---")
    for name in ["bob", "carol", "dave"]:
        try_read(name)

    print("\n--- revoking bob ---")
    blob_before = blob
    revoke(grants, "bob")
    print(f"[revoke-pre] deleted 1 kfrag; 0 crypto operations; "
          f"file re-encrypted: {blob is not blob_before}")

    print("\n--- access after revocation ---")
    for name in ["bob", "carol", "dave"]:
        try_read(name)
