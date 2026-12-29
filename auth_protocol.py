"""
auth_protocol.py -- how a user proves who they are, shared by client and server.

Before this existed the API trusted whatever name a request carried
(`owner=alice`, `?as_user=bob`).  Now a caller must prove they hold the secret
key that belongs to the name they claim:

    1. client -> server   "I am alice"                  POST /api/auth/challenge/
    2. server -> client   a fresh random nonce
    3. client             signs (name, nonce) with its OWN secret key -- locally
    4. client -> server   the signature                 POST /api/auth/token/
    5. server             verifies it with alice's PUBLIC key, issues a token

The server never sees a secret key: it holds public keys only, and verifying a
signature needs nothing else.  The token then travels in the Authorization
header of every later request, and the server takes the caller's identity from
it -- never from the request body.

The signing key is the user's Umbral key.  That key already signs things: an
owner signs every kfrag with it (see pre_sharing.create_kfrags), so using it to
sign a login challenge adds no new role to it.  The RSA key stays what it was,
a key-wrapping key and nothing else.

This module holds only the two halves of step 3/5 and the message format, so
that the client and the server cannot drift apart on what is being signed.
"""

import umbral_pre as umbral

# Domain separation: a login signature can never be mistaken for, or replayed
# as, a signature over anything else this key signs.
_PREFIX = b"secure-file-sharing/login/v1\n"


def login_message(username: str, nonce: str) -> bytes:
    """The exact bytes that get signed for one login attempt."""
    return _PREFIX + username.encode() + b"\n" + nonce.encode()


def sign_login(secret_key, username: str, nonce: str) -> bytes:
    """CLIENT SIDE. Sign a challenge with the user's own Umbral secret key."""
    return umbral.Signer(secret_key).sign(login_message(username, nonce)).to_be_bytes()


def verify_login(public_key, username: str, nonce: str, signature: bytes) -> bool:
    """SERVER SIDE. Check a signature using the user's PUBLIC key only."""
    try:
        parsed = umbral.Signature.from_be_bytes(bytes(signature))
    except Exception:
        return False
    return bool(parsed.verify(public_key, login_message(username, nonce)))
