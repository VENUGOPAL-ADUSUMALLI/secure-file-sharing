"""
Authentication for the vault API: prove you hold the key, get a token.

See auth_protocol.py (repo root) for the protocol.  This module is the server's
half: it hands out nonces, verifies signatures with PUBLIC keys, issues tokens
and turns the Authorization header of a request into "who is calling".

Nothing here touches a private key -- the server does not have any.
"""

import hashlib
import secrets
from datetime import timedelta

from django.utils import timezone
from rest_framework import authentication, exceptions

import auth_protocol
import pre_sharing

from .models import AuthToken, LoginChallenge, UserAccount

# A nonce must be answered promptly, and exactly once.
CHALLENGE_LIFETIME = timedelta(minutes=2)
TOKEN_LIFETIME = timedelta(hours=12)


class AuthError(Exception):
    """A login attempt that must be refused. Views answer 401."""


class Principal:
    """The authenticated caller. What views see as `request.user`."""

    is_authenticated = True
    is_anonymous = False

    def __init__(self, username: str):
        self.username = username

    def __str__(self):
        return self.username


def _digest(token: str) -> str:
    # Only a hash of the token is stored, so a database dump holds no
    # credential that could be replayed.
    return hashlib.sha256(token.encode()).hexdigest()


def issue_challenge(username: str) -> str:
    """Step 2: a fresh nonce for `username` to sign."""
    if not UserAccount.objects.filter(username=username).exists():
        raise AuthError(f"unknown user '{username}'")

    # Housekeeping: expired challenges are useless, drop them.
    LoginChallenge.objects.filter(
        created_at__lt=timezone.now() - CHALLENGE_LIFETIME).delete()

    nonce = secrets.token_urlsafe(32)
    LoginChallenge.objects.create(username=username, nonce=nonce)
    return nonce


def redeem_challenge(username: str, nonce: str, signature: bytes) -> str:
    """Step 5: verify the signature with the PUBLIC key, then issue a token."""
    challenge = LoginChallenge.objects.filter(username=username, nonce=nonce).first()
    if challenge is None:
        raise AuthError("no such login challenge -- request a new one")

    # Single use, whatever happens next: a nonce can never be answered twice.
    challenge.delete()
    if challenge.created_at < timezone.now() - CHALLENGE_LIFETIME:
        raise AuthError("that login challenge has expired -- request a new one")

    account = UserAccount.objects.filter(username=username).first()
    if account is None or not account.umbral_public_key:
        raise AuthError(f"unknown user '{username}'")

    public_key = pre_sharing.public_key_from_bytes(bytes(account.umbral_public_key))
    if not auth_protocol.verify_login(public_key, username, nonce, signature):
        raise AuthError(f"the signature does not prove you are '{username}'")

    token = secrets.token_hex(32)
    AuthToken.objects.create(digest=_digest(token), user=account)
    return token


class VaultTokenAuthentication(authentication.BaseAuthentication):
    """`Authorization: Token <token>` -> the caller's identity."""

    keyword = "Token"

    def authenticate_header(self, request):
        # Makes DRF answer 401 (not 403) when credentials are missing.
        return self.keyword

    def authenticate(self, request):
        header = authentication.get_authorization_header(request).decode(errors="replace")
        if not header:
            return None
        parts = header.split()
        if len(parts) != 2 or parts[0] != self.keyword:
            raise exceptions.AuthenticationFailed("malformed Authorization header")

        record = AuthToken.objects.filter(digest=_digest(parts[1])).select_related("user").first()
        if record is None:
            raise exceptions.AuthenticationFailed("invalid token")
        if record.created_at < timezone.now() - TOKEN_LIFETIME:
            record.delete()
            raise exceptions.AuthenticationFailed("token expired -- log in again")

        return Principal(record.user.username), record
