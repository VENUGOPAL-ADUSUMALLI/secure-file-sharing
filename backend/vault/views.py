"""
HTTP layer for the vault API.

Every view here is thin on purpose: validate input, look up the File row, call
into services.py, turn the result into a response.  There is no cryptography
in this file.

WHO IS CALLING is always `request.user.username`, established by the caller's
login token (vault/auth.py).  No view reads an identity from a request body or
a query string -- there is no `owner` field and no `?as_user=` any more.

Endpoint map
------------
Open (no login needed):
POST /api/users/                      register a username with its PUBLIC keys
GET  /api/users/                      list registered usernames
GET  /api/users/<name>/public-key/    the public key directory
POST /api/users/public-keys/          the same, for many users in one request
POST /api/auth/challenge/             login step 1: get a nonce to sign
POST /api/auth/token/                 login step 2: signed nonce -> token

Everything below requires `Authorization: Token <token>`:
GET  /api/files/                      list uploaded files and who can read them
GET  /api/files/<file_id>/            the same, for one file

Uploading and sharing -- computed on the OWNER'S machine by owner_client.py:
POST /api/naive/upload/               store ciphertext + one wrapped DEK per recipient
POST /api/naive/share/                store one more wrapped copy of the same DEK
POST /api/tree/upload/                store ciphertext + a key tree of ciphertexts
POST /api/tree/share/                 connect one newcomer to the key tree
POST /api/pre/upload/                 store ciphertext + the sealed DEK (capsule)
POST /api/pre/share/                  store a kfrag (verified with public keys)
POST /api/pre/revoke/                 delete a kfrag. No crypto.
POST /api/pre/proxy/<n>/kfrag/        T-of-N: store proxy n's kfrag fragment
GET  /api/pre/proxy/<n>/cfrag/<id>/   T-of-N: proxy n re-encrypts for the caller
POST /api/pre/proxy/<n>/revoke/       T-of-N: proxy n deletes its fragment
POST /api/abe/authority/              publish ABE public parameters
GET  /api/abe/authority/<owner>/      public parameters + attribute table
POST /api/abe/grant/                  store a user's attribute key (sealed for them)
POST /api/abe/upload/                 store ciphertext + a DEK sealed under a policy
POST /api/abe/commit-revoke/          store an attribute revocation

Reading and revoking:
GET  /api/<mechanism>/file/<file_id>/ hand the CALLER their own key material
                                      and the ciphertext. Read-only. Used by
                                      recipient_client.py (to decrypt locally)
                                      and owner_client.py (to revoke).
POST /api/<mechanism>/commit-revoke/  store what the owner computed locally.

Large files (their CIPHERTEXT is too big to ride inside a JSON request):
POST   /api/blobs/                    open an upload session
PUT    /api/blobs/<id>/parts/<n>/     send part n of the ciphertext, raw bytes,
                                      checked against its X-Content-SHA256
POST   /api/blobs/<id>/complete/      confirm that every part arrived
DELETE /api/blobs/<id>/               abandon a session
GET    /api/blobs/file/<file_id>/     stream a file's CIPHERTEXT to a caller
                                      who may read it

There is deliberately NO download endpoint that returns plaintext, and the
server-side "demo shortcut" endpoints are gone: with no private keys on the
server there is nothing left that could decrypt a naive or PRE file here.
"""

from django.db import transaction
from django.http import StreamingHttpResponse
from rest_framework import status
from rest_framework.decorators import api_view, parser_classes, permission_classes
from rest_framework.parsers import BaseParser
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from . import auth, blobs, services
from .models import AuthToken, File, UserAccount
from .serializers import (
    ABEAuthoritySerializer,
    ABECommitRevokeSerializer,
    ABEGrantSerializer,
    ABEUploadSerializer,
    AuthChallengeSerializer,
    AuthTokenSerializer,
    BlobCompleteSerializer,
    KeyBundleSerializer,
    NaiveCommitRevokeSerializer,
    NaiveShareSerializer,
    NaiveUploadSerializer,
    PRERevokeSerializer,
    PREShareSerializer,
    PREUploadSerializer,
    PublicKeysSerializer,
    TreeCommitRevokeSerializer,
    TreeShareSerializer,
    TreeUploadSerializer,
    UserAccountSerializer,
    UserRegisterSerializer,
)


def _file_summary(file: File) -> dict:
    """Shared response shape for a File, including who currently holds a key."""
    rows = list(file.wrapped_keys.all())
    summary = {
        "file_id": file.file_id,
        "owner": file.owner_username,
        "mechanism": file.mechanism,
        "storage_path": file.storage_path,
        "created_at": file.created_at,
        # Size of the stored CIPHERTEXT, in bytes.
        "size": file.blob_size,
        # naive: one entry per user. tree/pre: filled in below or left empty.
        "recipients": sorted(r.recipient_username for r in rows),
        # tree only: the members of the key tree.
        "authorized": None,
    }
    if file.mechanism == File.TREE:
        state = file.tree_state
        summary["authorized"] = sorted(state.members)
        # The tree's shape -- not a secret. A member holds `height` + 1 keys.
        summary["tree_height"] = state.height
    if file.mechanism == File.ABE:
        # ABE has no recipient list. These are the users whose attribute NAMES
        # currently satisfy the policy -- derived, and able to change without
        # the file being touched.
        summary["policy"] = file.abe_state.policy
        summary["recipients"] = services.abe_readers(file)
    if file.mechanism == File.PRE:
        # PRE: access IS the set of stored kfrags -- one row per recipient.
        # With a T-of-N split a recipient counts only while at least T proxies
        # still hold a fragment for them.
        summary["recipients"] = services.pre_readers(file)
        summary["grants"] = file.pre_grants.count()
        summary["threshold"] = file.pre_state.threshold
        summary["shares"] = file.pre_state.shares
    return summary


def _bad_request(exc: Exception):
    return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


def _caller(request) -> str:
    """The authenticated username. The ONLY source of identity in this API."""
    return request.user.username


# ===========================================================================
# User registry and login -- the open endpoints
# ===========================================================================


@api_view(["GET", "POST"])
@permission_classes([AllowAny])
def users(request):
    """GET lists usernames; POST registers one with its PUBLIC keys.

    The keypairs are generated on the user's own device; this endpoint is told
    the public halves only.  The server stores no private key.
    """
    if request.method == "GET":
        return Response(UserAccountSerializer(UserAccount.objects.all(), many=True).data)

    serializer = UserRegisterSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    try:
        with transaction.atomic():
            account = services.register_user(
                data["username"], data["public_key_pem"], data["umbral_public_key_b64"])
            if "key_bundle" in data:
                # All or nothing: a web account without its bundle could never
                # be signed in to.
                services.set_key_bundle(account.username, data["key_bundle"])
    except services.VaultError as exc:
        return _bad_request(exc)
    return Response(UserAccountSerializer(account).data, status=status.HTTP_201_CREATED)


@api_view(["GET"])
@permission_classes([AllowAny])
def key_bundle(request, username):
    """GET /api/users/<username>/key-bundle/ -- the user's ENCRYPTED keys.

    Open, because it is needed before login: the browser fetches the bundle,
    unlocks it with the password locally, and only then can sign a challenge.
    What is served is ciphertext under a password-derived key the server never
    had.  The cost of serving it openly is that anyone can try passwords
    against it offline -- which is why the client uses a slow KDF and the app
    asks for a strong password.
    """
    try:
        bundle = services.key_bundle(username)
    except services.VaultError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_404_NOT_FOUND)
    return Response({"username": username, "key_bundle": bundle})


@api_view(["GET", "PUT"])
def account(request):
    """GET /api/account/ -- who the token belongs to.
    PUT /api/account/ {"key_bundle": ...} -- replace the caller's encrypted
    bundle (a password change re-locks the same keys under a new password)."""
    caller = _caller(request)
    if request.method == "PUT":
        serializer = KeyBundleSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            services.set_key_bundle(caller, serializer.validated_data["key_bundle"])
        except services.VaultError as exc:
            return _bad_request(exc)
    record = UserAccount.objects.get(username=caller)
    return Response({
        "username": caller,
        "created_at": record.created_at,
        "has_key_bundle": bool(record.key_bundle),
        "sessions": AuthToken.objects.filter(user=record).count(),
    })


@api_view(["POST"])
def auth_logout(request):
    """POST /api/auth/logout/ {"everywhere": bool} -- discard the caller's token(s)."""
    if request.data.get("everywhere"):
        AuthToken.objects.filter(user_id=_caller(request)).delete()
    else:
        request.auth.delete()
    return Response(status=status.HTTP_204_NO_CONTENT)


@api_view(["GET"])
@permission_classes([AllowAny])
def public_key(request, username):
    """GET /api/users/<username>/public-key/

    The key directory.  To wrap a DEK or mint a kfrag for someone, an owner's
    client needs their PUBLIC keys -- and public keys are not secret, so this
    is open.
    """
    try:
        pem = services.public_key_pem(username)
    except services.VaultError as exc:
        return _bad_request(exc)
    return Response({
        "username": username,
        "public_key_pem": pem,
        "umbral_public_key_b64": services.umbral_public_key_b64(username),
    })


@api_view(["POST"])
@permission_classes([AllowAny])
def public_keys(request):
    """POST /api/users/public-keys/  {"usernames": [...]}

    The key directory, for many users at once.  An owner wrapping a key for a
    whole group needs every member's public key; this answers in one request
    instead of one per member.  Public keys only, so it is open like the
    single lookup.  (POST because a thousand names do not fit in a URL.)
    """
    serializer = PublicKeysSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        keys = services.public_keys(serializer.validated_data["usernames"])
    except services.VaultError as exc:
        return _bad_request(exc)
    return Response({"keys": keys})


@api_view(["POST"])
@permission_classes([AllowAny])
def auth_challenge(request):
    """Login step 1: hand out a fresh nonce for the named user to sign."""
    serializer = AuthChallengeSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    username = serializer.validated_data["username"]
    try:
        nonce = auth.issue_challenge(username)
    except auth.AuthError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_401_UNAUTHORIZED)
    return Response({"username": username, "nonce": nonce})


@api_view(["POST"])
@permission_classes([AllowAny])
def auth_token(request):
    """Login step 2: verify the signed nonce with the user's PUBLIC key.

    The signature was made on the user's own device with their secret key.
    This view never sees that key; it checks the signature against the public
    key in the registry and, if it holds, issues a token.
    """
    serializer = AuthTokenSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    try:
        token = auth.redeem_challenge(data["username"], data["nonce"], data["signature_b64"])
    except auth.AuthError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_401_UNAUTHORIZED)
    return Response({"username": data["username"], "token": token})


@api_view(["GET"])
def files(request):
    """Inspection endpoint: every file's metadata, minus secrets. Login required."""
    return Response([_file_summary(f) for f in File.objects.all()])


@api_view(["GET"])
def file_metadata(request, file_id):
    """GET /api/files/<file_id>/ -- one file's metadata, minus secrets.

    What a client asks before acting on a file it only knows by name: which
    mechanism it uses (and, for PRE, how it is split).  Asking about one file
    costs the same however many files the server holds.
    """
    file = File.objects.filter(file_id=file_id).first()
    if file is None:
        return Response({"detail": f"no such file '{file_id}'"},
                        status=status.HTTP_404_NOT_FOUND)
    return Response(_file_summary(file))


# ===========================================================================
# Mechanism 1: naive
# ===========================================================================


@api_view(["POST"])
def naive_upload(request):
    """Store a file the caller's client ALREADY ENCRYPTED. The caller owns it."""
    serializer = NaiveUploadSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    try:
        with transaction.atomic():
            file = services.naive_store_upload(
                file_id=data["file_id"],
                owner=_caller(request),
                blob=data["blob"],
                wrapped_keys=data["wrapped_keys"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    return Response(_file_summary(file), status=status.HTTP_201_CREATED)


@api_view(["POST"])
def naive_share(request):
    """POST /api/naive/share/ -- add one recipient after upload. Owner only."""
    serializer = NaiveShareSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    file, error = _require_file(data["file_id"], File.NAIVE)
    if error is not None:
        return error

    try:
        with transaction.atomic():
            services.naive_store_share(
                file, _caller(request), data["recipient"], data["wrapped_key_b64"])
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["shared_with"] = data["recipient"]
    return Response(summary, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def naive_file(request, file_id):
    """GET /api/naive/file/<file_id>/ -- the caller's own view of a file.

    Read-only.  Hands the caller the ciphertext blob and THEIR OWN wrapped key
    (plus, for the owner, the current recipient list).  No other user's key
    material is ever included.
    """
    return _file_detail(request, file_id, File.NAIVE, services.naive_file_payload)


@api_view(["POST"])
def naive_commit_revoke(request):
    """POST /api/naive/commit-revoke/ -- store a revocation computed locally.

    The owner's client has already unwrapped its DEK, decrypted the file,
    generated a new DEK, re-encrypted, and re-wrapped for everyone who keeps
    access.  This view validates the recipient set and writes the bytes down.
    """
    serializer = NaiveCommitRevokeSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    file, error = _require_file(data["file_id"], File.NAIVE)
    if error is not None:
        return error

    try:
        with transaction.atomic():
            services.naive_commit_revoke(
                file=file,
                owner=_caller(request),
                revoked=data["revoked"],
                blob=data["blob"],
                wrapped_keys=data["wrapped_keys"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["revoked"] = data["revoked"]
    return Response(summary)


# ===========================================================================
# Mechanism 2: key tree
# ===========================================================================


@api_view(["POST"])
def tree_upload(request):
    """Store a tree file, and its key tree, that the caller's client built."""
    serializer = TreeUploadSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    try:
        with transaction.atomic():
            file = services.tree_store_upload(
                file_id=data["file_id"],
                owner=_caller(request),
                blob=data["blob"],
                height=data["height"],
                members=data["members"],
                versions=data["versions"],
                links=data["links"],
                leaf_wraps=data["leaf_wraps"],
                wrapped_dek=data["wrapped_dek_b64"],
                manager_secret=data["manager_secret_b64"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    return Response(_file_summary(file), status=status.HTTP_201_CREATED)


@api_view(["POST"])
def tree_share(request):
    """POST /api/tree/share/ -- add one member after upload. Owner only.

    The owner's client placed the newcomer at a free leaf and connected it to
    the keys the tree already uses.  Nothing is rotated and the file is not
    re-encrypted.
    """
    serializer = TreeShareSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    file, error = _require_file(data["file_id"], File.TREE)
    if error is not None:
        return error

    try:
        with transaction.atomic():
            services.tree_store_share(
                file, _caller(request), data["recipient"],
                height=data["height"], leaf=data["leaf"],
                versions=data["versions"], links=data["links"],
                leaf_wrap=data["leaf_wrap_b64"],
                wrapped_dek=data.get("wrapped_dek_b64"),
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["shared_with"] = data["recipient"]
    return Response(summary, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def tree_file(request, file_id):
    """GET /api/tree/file/<file_id>/ -- the caller's own view of a tree file.

    Read-only.  A member gets the blob and the ciphertexts on their own path
    through the key tree.  The owner additionally gets the wrapped tree secret
    and the tree's shape, because in a key-tree scheme the owner is the group
    manager.  Nothing in either response is a usable key.
    """
    return _file_detail(request, file_id, File.TREE, services.tree_file_payload)


@api_view(["POST"])
def tree_commit_revoke(request):
    """POST /api/tree/commit-revoke/ -- store a tree revocation computed locally."""
    serializer = TreeCommitRevokeSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    file, error = _require_file(data["file_id"], File.TREE)
    if error is not None:
        return error

    try:
        with transaction.atomic():
            services.tree_commit_revoke(
                file=file,
                owner=_caller(request),
                revoked=data["revoked"],
                blob=data["blob"],
                versions=data["versions"],
                links=data["links"],
                drop=data["drop"],
                wrapped_dek=data["wrapped_dek_b64"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["revoked"] = data["revoked"]
    return Response(summary)


# ===========================================================================
# Mechanism 3: proxy re-encryption
# ===========================================================================


@api_view(["POST"])
def pre_upload(request):
    """Store a PRE file the caller's client ALREADY ENCRYPTED and sealed."""
    serializer = PREUploadSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    try:
        with transaction.atomic():
            file = services.pre_store_upload(
                file_id=data["file_id"],
                owner=_caller(request),
                blob=data["blob"],
                capsule=data["capsule_b64"],
                dek_ciphertext=data["dek_ciphertext_b64"],
                owner_public_key=data["owner_public_key_b64"],
                threshold=data["threshold"],
                shares=data["shares"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    return Response(_file_summary(file), status=status.HTTP_201_CREATED)


@api_view(["POST"])
def pre_share(request):
    """Grant one recipient access by storing a kfrag the owner's client minted.

    Sharing is purely additive: it writes one row and touches nothing else.
    The kfrag's signature is verified against public keys before it is stored.
    """
    serializer = PREShareSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    return _store_kfrag(request, data, proxy_id=0)


def _store_kfrag(request, data, proxy_id):
    file, error = _require_file(data["file_id"], File.PRE)
    if error is not None:
        return error

    try:
        with transaction.atomic():
            services.pre_store_grant(
                file, _caller(request), data["recipient"], data["kfrag_b64"], proxy_id)
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["shared_with"] = data["recipient"]
    summary["proxy"] = proxy_id
    return Response(summary, status=status.HTTP_201_CREATED)


@api_view(["POST"])
def pre_revoke(request):
    """Revoke one recipient by DELETING THEIR KFRAG. That is the whole thing.

    !!  THIS VIEW PERFORMS NO CRYPTOGRAPHIC OPERATIONS.  !!

    It does not re-encrypt the file, does not mint a new DEK and does not
    re-wrap anything for anybody.  The blob on disk, the capsule, the encrypted
    DEK and every other recipient's kfrag are left byte-for-byte identical.
    That is the entire efficiency claim of proxy re-encryption -- O(1) in group
    size -- and it is enforced by a test that patches every crypto entry point
    to raise and then calls this endpoint.
    """
    serializer = PRERevokeSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    return _delete_kfrag(request, data, proxy_id=0)


def _delete_kfrag(request, data, proxy_id):
    file, error = _require_file(data["file_id"], File.PRE)
    if error is not None:
        return error

    try:
        with transaction.atomic():
            services.pre_revoke(file, _caller(request), data["revoke"], proxy_id)
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["revoked"] = data["revoke"]
    summary["proxy"] = proxy_id
    summary["crypto_operations"] = 0
    return Response(summary)


# --- T-of-N: the same three operations, addressed to ONE proxy --------------
#
# A threshold file's delegation is split across several proxies.  Each of the
# endpoints below speaks for a single proxy and touches only that proxy's
# fragments.  (All the proxies run in this one process here; see the note on
# PRE_PROXY_COUNT in settings.py.)


@api_view(["POST"])
def pre_proxy_kfrag(request, proxy_id):
    """POST /api/pre/proxy/<n>/kfrag/ -- hand proxy n its fragment for a recipient."""
    serializer = PREShareSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    return _store_kfrag(request, serializer.validated_data, proxy_id)


@api_view(["POST"])
def pre_proxy_revoke(request, proxy_id):
    """POST /api/pre/proxy/<n>/revoke/ -- ask proxy n to delete its fragment. No crypto."""
    serializer = PRERevokeSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    return _delete_kfrag(request, serializer.validated_data, proxy_id)


@api_view(["GET"])
def pre_proxy_cfrag(request, proxy_id, file_id):
    """GET /api/pre/proxy/<n>/cfrag/<file_id>/ -- proxy n's cfrag for the caller.

    One proxy's re-encryption.  The caller needs cfrags from `threshold`
    different proxies before they can recover the DEK.
    """
    file, error = _require_file(file_id, File.PRE)
    if error is not None:
        return error
    try:
        payload = services.pre_proxy_cfrag(file, _caller(request), proxy_id)
    except services.VaultError as exc:
        return _bad_request(exc)
    if payload is None:
        return Response(
            {"detail": f"proxy {proxy_id} holds no kfrag for '{_caller(request)}' on '{file_id}'"},
            status=status.HTTP_403_FORBIDDEN)
    return Response(payload)


@api_view(["GET"])
def pre_file(request, file_id):
    """GET /api/pre/file/<file_id>/ -- read-only. THE PROXY STEP.

    If the caller holds a kfrag, the server transforms the file's capsule into
    a cfrag aimed at them -- using only the capsule, the kfrag and public keys.
    It cannot decrypt anything, before or after.
    """
    return _file_detail(request, file_id, File.PRE, services.pre_file_payload)


# ===========================================================================
# Mechanism 4: attribute-based encryption
# ===========================================================================


@api_view(["POST"])
def abe_authority(request):
    """POST /api/abe/authority/ -- become an ABE authority for your own files.

    Stores the caller's ABE PUBLIC parameters.  The master key was generated
    on, and stays on, the caller's device.
    """
    serializer = ABEAuthoritySerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        with transaction.atomic():
            services.abe_create_authority(
                _caller(request), serializer.validated_data["public_params_b64"])
    except services.VaultError as exc:
        return _bad_request(exc)
    return Response(services.abe_authority_payload(_caller(request), _caller(request)),
                    status=status.HTTP_201_CREATED)


@api_view(["GET"])
def abe_authority_detail(request, owner):
    """GET /api/abe/authority/<owner>/ -- public parameters and attribute table."""
    try:
        return Response(services.abe_authority_payload(owner, _caller(request)))
    except services.VaultError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_404_NOT_FOUND)


@api_view(["POST"])
def abe_grant(request):
    """POST /api/abe/grant/ -- give a user attributes in the caller's domain.

    The caller issued the user's key with their master key, locally, and sealed
    it under the user's RSA public key.  This stores the sealed key.
    """
    serializer = ABEGrantSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    try:
        with transaction.atomic():
            grant = services.abe_store_grant(
                _caller(request), data["recipient"], data["attributes"],
                data["new_attributes"], data["key_wrap_b64"])
    except services.VaultError as exc:
        return _bad_request(exc)
    return Response({"owner": _caller(request), "recipient": grant.recipient_username,
                     "attributes": grant.attributes}, status=status.HTTP_201_CREATED)


@api_view(["POST"])
def abe_upload(request):
    """Store an ABE file: ciphertext plus a DEK sealed under a policy."""
    serializer = ABEUploadSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    try:
        with transaction.atomic():
            file = services.abe_store_upload(
                file_id=data["file_id"], owner=_caller(request), blob=data["blob"],
                policy=data["policy"], sealed_dek=data["sealed_dek_b64"])
    except services.VaultError as exc:
        return _bad_request(exc)
    return Response(_file_summary(file), status=status.HTTP_201_CREATED)


@api_view(["GET"])
def abe_file(request, file_id):
    """GET /api/abe/file/<file_id>/ -- the caller's own view of an ABE file."""
    return _file_detail(request, file_id, File.ABE, services.abe_file_payload)


@api_view(["POST"])
def abe_commit_revoke(request):
    """POST /api/abe/commit-revoke/ -- take one attribute away from one user.

    The caller's client bumped the attribute's version, reissued every other
    holder's key and re-encrypted every file that uses the attribute.  This
    view checks nobody and nothing was left behind, and stores the result.
    """
    serializer = ABECommitRevokeSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    try:
        with transaction.atomic():
            result = services.abe_commit_revoke(
                owner=_caller(request), recipient=data["recipient"],
                attribute=data["attribute"], grants=data["grants"],
                files={file_id: {"blob": update["blob"], "sealed_dek": update["sealed_dek_b64"]}
                       for file_id, update in data["files"].items()})
    except services.VaultError as exc:
        return _bad_request(exc)
    result["revoked"] = data["recipient"]
    return Response(result)


# ===========================================================================
# Shared helpers
# ===========================================================================


def _require_file(file_id: str, mechanism: str):
    """Look up a file and check it uses the mechanism this endpoint handles.

    Returns (file, None) on success or (None, error_response) on failure, so
    callers can `if error is not None: return error`.
    """
    file = File.objects.filter(file_id=file_id).first()
    if file is None:
        return None, Response({"detail": f"no such file '{file_id}'"},
                              status=status.HTTP_404_NOT_FOUND)
    if file.mechanism != mechanism:
        return None, Response(
            {"detail": f"'{file.file_id}' uses the '{file.mechanism}' mechanism; "
                       f"use the /api/{file.mechanism}/ endpoints"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    return file, None


def _file_detail(request, file_id, mechanism, payload_builder):
    """Shared body of the read-only .../file/<id>/ endpoints.

    The payload is built for the AUTHENTICATED caller and nobody else.  If the
    caller holds no key for this file the builder returns None and we answer
    403.
    """
    file, error = _require_file(file_id, mechanism)
    if error is not None:
        return error

    caller = _caller(request)
    payload = payload_builder(file, caller)
    if payload is None:
        return Response({"detail": f"'{caller}' holds no key for '{file_id}'"},
                        status=status.HTTP_403_FORBIDDEN)
    return Response(payload)


# ===========================================================================
# Large ciphertexts -- upload sessions and streamed download
# ===========================================================================
#
# These endpoints move CIPHERTEXT only.  They exist because a large file cannot
# travel as base64 inside JSON; what they carry is exactly what `blob_b64`
# carries for a small file, and the server can open neither.


class RawBodyParser(BaseParser):
    """Accept any body WITHOUT reading it, so a part can be streamed to storage."""

    media_type = "*/*"

    def parse(self, stream, media_type=None, parser_context=None):
        return {}


def _blob_error(exc: blobs.BlobError):
    return Response({"detail": str(exc), **exc.extra}, status=exc.status)


def _upload_summary(upload) -> dict:
    return {
        "upload_id": upload.upload_id,
        "parts": upload.parts,
        "size": upload.size,
        "completed": upload.completed,
        **blobs.limits(),
    }


@api_view(["POST"])
def blob_start(request):
    """POST /api/blobs/ -- open an upload session owned by the caller."""
    try:
        upload = blobs.start_upload(_caller(request))
    except blobs.BlobError as exc:
        return _blob_error(exc)
    return Response(_upload_summary(upload), status=status.HTTP_201_CREATED)


@api_view(["PUT"])
@parser_classes([RawBodyParser])
def blob_part(request, upload_id, number):
    """PUT /api/blobs/<id>/parts/<n>/ -- one part of a ciphertext, raw bytes.

    The body is streamed straight into storage; it is never parsed and never
    held in memory whole.  It is hashed on the way and must match the SHA-256
    the client sent in X-Content-SHA256, or the part is refused.
    """
    declared = request.META.get("CONTENT_LENGTH")
    try:
        with transaction.atomic():
            upload = blobs.store_part(
                upload_id, _caller(request), number, request.stream,
                request.META.get("HTTP_X_CONTENT_SHA256", ""),
                int(declared) if str(declared or "").isdigit() else None)
    except blobs.BlobError as exc:
        return _blob_error(exc)
    return Response(_upload_summary(upload))


@api_view(["POST"])
def blob_complete(request, upload_id):
    """POST /api/blobs/<id>/complete/ -- confirm every part arrived. Reads nothing back."""
    serializer = BlobCompleteSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    try:
        with transaction.atomic():
            upload = blobs.complete_upload(
                upload_id, _caller(request), data["parts"], data["size"], data["sha256"])
    except blobs.BlobError as exc:
        return _blob_error(exc)
    return Response(_upload_summary(upload))


@api_view(["DELETE"])
def blob_abort(request, upload_id):
    """DELETE /api/blobs/<id>/ -- abandon a session and delete its parts."""
    try:
        with transaction.atomic():
            blobs.abort_upload(upload_id, _caller(request))
    except blobs.BlobError as exc:
        return _blob_error(exc)
    return Response(status=status.HTTP_204_NO_CONTENT)


_PAYLOAD_BUILDERS = {
    File.NAIVE: services.naive_file_payload,
    File.TREE: services.tree_file_payload,
    File.PRE: services.pre_file_payload,
    File.ABE: services.abe_file_payload,
}


@api_view(["GET"])
def blob_download(request, file_id):
    """GET /api/blobs/file/<file_id>/ -- stream a file's CIPHERTEXT.

    Who may fetch it is decided by the SAME rule as the mechanism's own
    /file/ endpoint: if that endpoint would refuse this caller, so does this
    one.  What is streamed is ciphertext; without a key from the mechanism it
    is noise.
    """
    file = File.objects.filter(file_id=file_id).first()
    if file is None:
        return Response({"detail": f"no such file '{file_id}'"},
                        status=status.HTTP_404_NOT_FOUND)
    if _PAYLOAD_BUILDERS[file.mechanism](file, _caller(request)) is None:
        return Response(
            {"detail": f"'{_caller(request)}' has no access to '{file_id}'"},
            status=status.HTTP_403_FORBIDDEN)

    blobs.digest_of(file)        # makes sure blob_size is known
    response = StreamingHttpResponse(
        blobs.iterate_file(file), content_type="application/octet-stream")
    response["Content-Length"] = str(file.blob_size)
    return response
