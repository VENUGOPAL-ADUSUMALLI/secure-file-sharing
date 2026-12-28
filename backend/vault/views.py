"""
HTTP layer for the vault API.

Every view here is thin on purpose: validate input, look up the File row, call
into services.py (which calls the ORIGINAL crypto modules), turn the result
into a response.  There is no cryptography in this file.

Endpoint map
------------
POST /api/users/                      register a username + generate its keypair
GET  /api/users/                      list registered usernames
GET  /api/files/                      list uploaded files and who can read them
GET  /api/users/<name>/public-key/    the public key directory
GET  /api/files/                      list uploaded files and who can read them

Uploading and sharing -- computed on the OWNER'S machine by owner_client.py:
POST /api/naive/upload/               store ciphertext + one wrapped DEK per recipient
POST /api/naive/share/                store one more wrapped copy of the same DEK
POST /api/tree/upload/                store ciphertext + per-branch wrapped DEKs
POST /api/pre/upload/                 store ciphertext + the sealed DEK (capsule)
POST /api/pre/share/                  store a kfrag (verified with public keys)
POST /api/pre/revoke/                 delete a kfrag. No crypto.
                                      None of these accepts a plaintext file and
                                      none of them encrypts, wraps or loads a
                                      private key.

Reading and revoking -- the real, client-side paths:
GET  /api/<mechanism>/file/<file_id>/?as_user=NAME
                                      hand the caller their OWN key material
                                      and the ciphertext. Read-only. Used by
                                      BOTH recipient_client.py (to decrypt
                                      locally) and owner_client.py (to revoke).
POST /api/<mechanism>/commit-revoke/  store what the owner computed locally.
                                      NO crypto runs here and no plaintext is
                                      ever accepted.

There is deliberately NO plain /api/download/ endpoint: decrypting a file is
the recipient's job, not the server's. See recipient_client.py.

The demo shortcuts, NOT the design -- server-side crypto, for curl only:
POST /api/<mechanism>/demo-revoke-shortcut/
GET  /api/<mechanism>/demo-download-shortcut/<file_id>/?as_user=NAME
"""

import base64

from django.db import transaction
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from . import services
from .models import File, UserAccount
from .serializers import (
    DemoRevokeShortcutSerializer,
    PRERevokeSerializer,
    PREShareSerializer,
    PREUploadSerializer,
    NaiveCommitRevokeSerializer,
    NaiveShareSerializer,
    NaiveUploadSerializer,
    TreeCommitRevokeSerializer,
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
        # naive: one entry per user. tree/pre: filled in below or left empty.
        "recipients": sorted(r.recipient_username for r in rows if r.recipient_username),
        # tree: ["n1", "n2"]. naive/pre: empty.
        "branches": sorted(r.branch_id for r in rows if r.branch_id),
        # tree only: users that still have a path down to a branch key.
        "authorized": (
            sorted(file.tree_state.known_paths) if file.mechanism == File.TREE else None
        ),
    }
    if file.mechanism == File.PRE:
        # PRE: access IS the set of stored kfrags -- one row per recipient.
        # Revoking deletes one of these rows and changes nothing else.
        summary["recipients"] = sorted(
            file.pre_grants.values_list("recipient_username", flat=True))
        summary["grants"] = len(summary["recipients"])
    return summary


def _bad_request(exc: Exception):
    return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


# ===========================================================================
# User registry
# ===========================================================================


@api_view(["GET", "POST"])
def users(request):
    """GET lists usernames; POST registers one.

    Registration is where users.User's real RSA-2048 keygen happens.  A user
    must exist before they can be a recipient of a NAIVE upload, because the
    naive mechanism wraps the DEK with their public key.  Tree uploads do not
    need registration -- the tree grants access by node key, not by RSA key.
    """
    if request.method == "GET":
        return Response(UserAccountSerializer(UserAccount.objects.all(), many=True).data)

    serializer = UserRegisterSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        account = services.register_user(serializer.validated_data["username"])
    except services.VaultError as exc:
        return _bad_request(exc)
    return Response(UserAccountSerializer(account).data, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def public_key(request, username):
    """GET /api/users/<username>/public-key/

    The key directory.  An owner revoking someone has to re-wrap the new DEK
    for everyone who keeps access, which needs their PUBLIC keys -- and public
    keys are not secret, so this is open.  owner_client.py uses this to build
    wrap-only User objects, so the owner's machine never touches anyone else's
    private key.
    """
    try:
        pem = services.public_key_pem(username)
    except services.VaultError as exc:
        return _bad_request(exc)
    return Response({
        "username": username,
        "public_key_pem": pem,
        # The PRE half of the directory: owner_client.share_pre() needs the
        # recipient's Umbral PUBLIC key to mint a kfrag on the owner's machine.
        "umbral_public_key_b64": services.umbral_public_key_b64(username),
    })


@api_view(["GET"])
def files(request):
    """Debug/inspection endpoint: everything the server knows, minus secrets."""
    return Response([_file_summary(f) for f in File.objects.all()])


# ===========================================================================
# Mechanism 1: naive
# ===========================================================================


@api_view(["POST"])
def naive_upload(request):
    """Store a file the owner's client ALREADY ENCRYPTED. Runs no crypto.

    owner_client.upload_naive() ran naive_revocation.upload_and_share() on the
    owner's machine.  This view receives the ciphertext and one wrapped DEK per
    recipient; the blob goes to media/naive/<uuid>.bin and one WrappedKey row
    is written per recipient.  There is no `file` field any more -- a plaintext
    upload is rejected by the serializer.
    """
    serializer = NaiveUploadSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    try:
        with transaction.atomic():
            file = services.naive_store_upload(
                file_id=data["file_id"],
                owner=data["owner"],
                blob=data["blob_b64"],
                wrapped_keys=data["wrapped_keys"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    return Response(_file_summary(file), status=status.HTTP_201_CREATED)


@api_view(["POST"])
def naive_share(request):
    """POST /api/naive/share/ -- add one recipient after upload. Runs no crypto.

    The owner's client unwrapped the DEK with the owner's own key and wrapped
    it for the new recipient's public key.  This stores that one wrapped key;
    the file, the DEK and everyone else's keys are untouched.
    """
    serializer = NaiveShareSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    file, error = _require_file(data["file_id"], File.NAIVE)
    if error is not None:
        return error

    try:
        with transaction.atomic():
            services.naive_store_share(
                file, data["owner"], data["recipient"], data["wrapped_key_b64"])
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["shared_with"] = data["recipient"]
    return Response(summary, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def naive_file(request, file_id):
    """GET /api/naive/file/<file_id>/?as_user=NAME  -- step 1 of a revocation.

    Read-only.  Hands the caller the ciphertext blob and THEIR OWN wrapped key
    (plus, for the owner, the current recipient list).  No other user's key
    material is ever included, and no plaintext exists anywhere in the
    response -- the caller is the only party that can unwrap it.
    """
    return _file_detail(request, file_id, File.NAIVE, services.naive_file_payload)


@api_view(["POST"])
def naive_commit_revoke(request):
    """POST /api/naive/commit-revoke/  -- step 2 of a revocation.

    The owner's client has already, on its own machine: unwrapped its DEK,
    decrypted the file, generated a new DEK, re-encrypted, and re-wrapped that
    new DEK for everyone who keeps access.  This view just stores the result.

    It does NOT call naive_revoke().  It does not receive plaintext -- there is
    no field for it.  It does not unwrap or decrypt anything.  It validates
    that the submitted recipient set is exactly "who had access, minus the
    revoked user" and writes the bytes down.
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
                owner=data["owner"],
                revoked=data["revoked"],
                blob=data["blob_b64"],
                wrapped_keys=data["wrapped_keys"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["revoked"] = data["revoked"]
    return Response(summary)


@api_view(["POST"])
def naive_demo_revoke_shortcut(request):
    """POST /api/naive/demo-revoke-shortcut/

    !!  NOT PART OF THE REAL DESIGN.  DO NOT USE IN CORRECTNESS TESTS.
    !!
    !!  This makes the SERVER decrypt the file (using a private key it should
    !!  never have held), run naive_revoke() in its own memory, and re-encrypt.
    !!  Plaintext therefore exists server-side for the duration of the call.
    !!
    !!  It is here purely so that a revocation can be demonstrated with one
    !!  curl, without running owner_client.py.  The genuine path is
    !!  GET /api/naive/file/<id>/ followed by POST /api/naive/commit-revoke/,
    !!  where plaintext never leaves the owner's machine.
    """
    return _demo_revoke_shortcut(request, File.NAIVE, services.naive_revoke_user)


# ===========================================================================
# Mechanism 2: key tree
# ===========================================================================


@api_view(["POST"])
def tree_upload(request):
    """Store a tree file the owner's client ALREADY ENCRYPTED. Runs no crypto.

    owner_client.upload_tree() generated this file's node keys and ran
    key_tree.upload_with_tree() on the owner's machine.  Members must be tree
    members (alice/bob/carol/dave); each file carries its own branch keys so
    that rotating a branch later only affects this file.
    """
    serializer = TreeUploadSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    try:
        with transaction.atomic():
            file = services.tree_store_upload(
                file_id=data["file_id"],
                owner=data["owner"],
                blob=data["blob_b64"],
                wrapped_for_branch=data["wrapped_for_branch"],
                branch_keys=data["branch_keys"],
                known_paths=data["known_paths"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    return Response(_file_summary(file), status=status.HTTP_201_CREATED)


@api_view(["GET"])
def tree_file(request, file_id):
    """GET /api/tree/file/<file_id>/?as_user=NAME  -- step 1 of a revocation.

    Read-only.  Every member gets the blob and the DEK wrapped under their own
    branch.  The OWNER additionally gets the branch keys and the tree topology,
    because in a key-tree scheme the owner is the group manager and rotating a
    branch requires re-wrapping under every branch key.  Per-user leaf keys are
    never handed out.  No plaintext is in the response.
    """
    return _file_detail(request, file_id, File.TREE, services.tree_file_payload)


@api_view(["POST"])
def tree_commit_revoke(request):
    """POST /api/tree/commit-revoke/  -- step 2 of a revocation.

    key_tree.revoke_bob() already ran on the OWNER'S machine: it rotated the
    branch key, re-encrypted the file under a new DEK, re-wrapped that DEK per
    branch and dropped the revoked user's path.  This view stores that result.

    It does NOT call revoke_bob().  It receives no plaintext.  It touches no
    key material beyond persisting the bytes it was handed.
    """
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
                owner=data["owner"],
                revoked=data["revoked"],
                blob=data["blob_b64"],
                wrapped_for_branch=data["wrapped_for_branch"],
                branch_keys=data["branch_keys"],
                known_paths=data["known_paths"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["revoked"] = data["revoked"]
    return Response(summary)


@api_view(["POST"])
def tree_demo_revoke_shortcut(request):
    """POST /api/tree/demo-revoke-shortcut/

    !!  NOT PART OF THE REAL DESIGN.  DO NOT USE IN CORRECTNESS TESTS.
    !!  Server-side decrypt + revoke_bob() + re-encrypt, exactly as described
    !!  on naive_demo_revoke_shortcut.  Use owner_client.py instead.
    """
    return _demo_revoke_shortcut(request, File.TREE, services.tree_revoke_user)


# ===========================================================================
# Mechanism 3: proxy re-encryption
# ===========================================================================


@api_view(["POST"])
def pre_upload(request):
    """Store a PRE file the owner's client ALREADY ENCRYPTED. Runs no crypto.

    The file encryption is identical to the other mechanisms (file_crypto),
    and it happened on the owner's machine.  The difference is the DEK: instead
    of N RSA-wrapped copies (naive) or one per branch (tree), there is a single
    capsule that never has to be rewritten -- not when someone is added, and
    not when someone is revoked.  The server stores that capsule; it cannot
    open it.
    """
    serializer = PREUploadSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    try:
        with transaction.atomic():
            file = services.pre_store_upload(
                file_id=data["file_id"],
                owner=data["owner"],
                blob=data["blob_b64"],
                capsule=data["capsule_b64"],
                dek_ciphertext=data["dek_ciphertext_b64"],
                owner_public_key=data["owner_public_key_b64"],
            )
    except services.VaultError as exc:
        return _bad_request(exc)

    return Response(_file_summary(file), status=status.HTTP_201_CREATED)


@api_view(["POST"])
def pre_share(request):
    """Grant one recipient access by storing a kfrag the owner's client minted.

    Sharing is purely additive: it writes one row and touches nothing else --
    not the file, not the DEK, not the capsule, not anyone else's grant.

    The kfrag is generated on the OWNER'S machine (owner_client.share_pre),
    because minting one needs the owner's Umbral SECRET key.  This view loads
    no secret key at all: it verifies the kfrag's signature against public
    keys and stores it.
    """
    serializer = PREShareSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    file, error = _require_file(data["file_id"], File.PRE)
    if error is not None:
        return error

    try:
        with transaction.atomic():
            services.pre_store_grant(
                file, data["owner"], data["recipient"], data["kfrag_b64"])
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["shared_with"] = data["recipient"]
    return Response(summary, status=status.HTTP_201_CREATED)


@api_view(["POST"])
def pre_revoke(request):
    """Revoke one recipient by DELETING THEIR KFRAG. That is the whole thing.

    !!  THIS VIEW PERFORMS NO CRYPTOGRAPHIC OPERATIONS.  !!

    It does not re-encrypt the file, does not mint a new DEK, does not re-wrap
    anything for anybody, and does not call into pre_sharing, umbral_pre or
    file_crypto at all.  The blob on disk, the capsule, the encrypted DEK and
    every other recipient's kfrag are left byte-for-byte identical.

    That is the entire efficiency claim of proxy re-encryption -- O(1) in group
    size, versus O(users) for naive and O(branches) for the tree.  It is
    enforced by a test that patches every crypto entry point to raise and then
    calls this endpoint.

    Note there is no demo-revoke-shortcut for PRE: the shortcut existed because
    naive/tree revocation needed plaintext server-side. PRE never does.
    """
    serializer = PRERevokeSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    file, error = _require_file(data["file_id"], File.PRE)
    if error is not None:
        return error
    if data["owner"] != file.owner_username:
        return Response({"detail": f"only the owner ('{file.owner_username}') may revoke"},
                        status=status.HTTP_400_BAD_REQUEST)

    try:
        with transaction.atomic():
            services.pre_revoke(file, data["revoke"])
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["revoked"] = data["revoke"]
    summary["crypto_operations"] = 0
    return Response(summary)


@api_view(["GET"])
def pre_file(request, file_id):
    """GET /api/pre/file/<file_id>/?as_user=NAME -- read-only. THE PROXY STEP.

    If the caller still holds a kfrag, the server transforms the capsule into a
    cfrag for them (pre_sharing.server_reencrypt) and returns it with the
    ciphertext.  The server cannot decrypt any of it: making the cfrag needs no
    private key, and using the cfrag needs the recipient's, which never leaves
    their machine.

    If their kfrag was deleted by a revocation there is nothing to transform,
    and we answer 403.  That 403 is the revocation taking effect -- no key was
    rotated and no file was re-encrypted to produce it.
    """
    return _file_detail(request, file_id, File.PRE, services.pre_file_payload)


@api_view(["GET"])
def pre_demo_download_shortcut(request, file_id):
    """GET /api/pre/demo-download-shortcut/<file_id>/?as_user=NAME

    !!  NOT PART OF THE REAL DESIGN.  DO NOT USE IN CORRECTNESS TESTS.
    !!  Finishes the recipient's half of the PRE protocol server-side, using an
    !!  Umbral secret key the server should not hold, and returns the PLAINTEXT
    !!  over HTTP.  Use pre_recipient_client.py instead.
    """
    return _demo_download_shortcut(request, file_id, File.PRE)


# ===========================================================================
# Shared download / access check
# ===========================================================================


@api_view(["GET"])
def naive_demo_download_shortcut(request, file_id):
    """GET /api/naive/demo-download-shortcut/<file_id>/?as_user=NAME

    !!  NOT PART OF THE REAL DESIGN.  DO NOT USE IN CORRECTNESS TESTS.
    !!
    !!  This makes the SERVER decrypt the file (using a private key it should
    !!  never have held) and return the PLAINTEXT over HTTP.  Plaintext both
    !!  exists server-side and crosses the network on this path.
    !!
    !!  It is here purely so the access check can be demonstrated with one
    !!  curl.  The genuine path is recipient_client.py: fetch ciphertext plus
    !!  your own wrapped key from GET /api/naive/file/<id>/, then unwrap and
    !!  decrypt locally -- nothing decrypted ever touches the network.
    """
    return _demo_download_shortcut(request, file_id, File.NAIVE)


@api_view(["GET"])
def tree_demo_download_shortcut(request, file_id):
    """GET /api/tree/demo-download-shortcut/<file_id>/?as_user=NAME

    !!  NOT PART OF THE REAL DESIGN.  DO NOT USE IN CORRECTNESS TESTS.
    !!  Server-side decryption with the plaintext returned over the wire,
    !!  exactly as described on naive_demo_download_shortcut.  Use
    !!  recipient_client.py instead.
    """
    return _demo_download_shortcut(request, file_id, File.TREE)


# ===========================================================================
# Small helpers shared by the views
# ===========================================================================


def _get_file_or_none(file_id: str) -> File | None:
    return File.objects.filter(file_id=file_id).first()


def _require_file(file_id: str, mechanism: str):
    """Look up a file and check it uses the mechanism this endpoint handles.

    Returns (file, None) on success or (None, error_response) on failure, so
    callers can `if error is not None: return error`.
    """
    file = _get_file_or_none(file_id)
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
    """Shared body of the two read-only .../file/<id>/ endpoints.

    Access is decided the same way as a download: if the caller holds no key
    for this file the payload builder returns None and we answer 403.
    """
    as_user = request.query_params.get("as_user")
    if not as_user:
        return Response({"detail": "missing required query parameter 'as_user'"},
                        status=status.HTTP_400_BAD_REQUEST)

    file, error = _require_file(file_id, mechanism)
    if error is not None:
        return error

    payload = payload_builder(file, as_user)
    if payload is None:
        return Response({"detail": f"'{as_user}' holds no key for '{file_id}'"},
                        status=status.HTTP_403_FORBIDDEN)
    return Response(payload)


def _demo_revoke_shortcut(request, mechanism, revoke_fn):
    """Shared body of the two demo-revoke-shortcut endpoints.

    !!  This is the ONLY place in the codebase where the server obtains
    !!  plaintext during a revocation, and it is deliberately quarantined here
    !!  behind an endpoint whose name says what it is.  See services.recover_
    !!  plaintext for the full warning.
    """
    serializer = DemoRevokeShortcutSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    file, error = _require_file(data["file_id"], mechanism)
    if error is not None:
        return error

    try:
        with transaction.atomic():
            plaintext = services.recover_plaintext(file)
            elapsed = revoke_fn(file, data["revoke"], plaintext)
    except services.VaultError as exc:
        return _bad_request(exc)

    summary = _file_summary(file)
    summary["revoked"] = data["revoke"]
    summary["elapsed_ms"] = round(elapsed * 1000, 3)
    summary["warning"] = (
        "performed server-side with plaintext in server memory -- demo only, "
        "not the system's real revocation path (see owner_client.py)"
    )
    return Response(summary)


def _demo_download_shortcut(request, file_id, mechanism):
    """Shared body of the two demo-download-shortcut endpoints.

    !!  Together with _demo_revoke_shortcut, this is one of only two places
    !!  where the server handles plaintext.  Both are quarantined behind
    !!  endpoints whose names say what they are.

    The access decision itself is honest: we do not consult an ACL, we hand the
    request to the mechanism's own try_decrypt function and let the
    cryptography decide.  What makes this a shortcut is only WHERE that
    decryption runs -- here, instead of on the recipient's machine.
    """
    as_user = request.query_params.get("as_user")
    if not as_user:
        return Response({"detail": "missing required query parameter 'as_user'"},
                        status=status.HTTP_400_BAD_REQUEST)

    file, error = _require_file(file_id, mechanism)
    if error is not None:
        return error

    try:
        plaintext = services.decrypt_for(file, as_user)
    except services.VaultError as exc:
        return _bad_request(exc)

    if plaintext is None:
        # Denied. Note the wording: the server is not refusing to serve the
        # bytes, it genuinely cannot produce them for this user.
        return Response(
            {"detail": f"'{as_user}' cannot decrypt '{file_id}' -- no valid key",
             "mechanism": file.mechanism},
            status=status.HTTP_403_FORBIDDEN,
        )

    try:
        as_text = plaintext.decode()
    except UnicodeDecodeError:
        as_text = None

    return Response({
        "file_id": file.file_id,
        "as_user": as_user,
        "mechanism": file.mechanism,
        # The plaintext, decrypted by the server. This field is the problem.
        "content_utf8": as_text,
        "content_b64": base64.b64encode(plaintext).decode(),
        "warning": (
            "decrypted server-side and returned over the network -- demo only, "
            "not the system's real download path (see recipient_client.py)"
        ),
    })
