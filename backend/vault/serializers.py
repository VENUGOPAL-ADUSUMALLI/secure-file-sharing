"""
Request validation for the vault API.

These serializers only shape and check INPUT.  Two things are deliberately
absent from every one of them:

  * a field that could carry a plaintext file -- uploads and revocations carry
    ciphertext that the client already produced;
  * a field naming WHO IS CALLING -- there is no `owner` and no `as_user`.
    The caller's identity comes from their login token (vault/auth.py), so a
    request cannot claim to be somebody else.  (DRF ignores unknown fields, so
    a client that still sends `owner` simply has it disregarded.)
"""

from rest_framework import serializers

from .models import File, UserAccount


class Base64Field(serializers.CharField):
    """A base64 string on the wire, decoded to bytes for the service layer."""

    def to_internal_value(self, data):
        import base64
        import binascii

        value = super().to_internal_value(data)
        try:
            return base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise serializers.ValidationError("not valid base64")


class InlineBlobField(Base64Field):
    """A file's ciphertext sent inline.  Only for SMALL ciphertexts.

    Base64 in JSON has to be held in memory whole, several times over, so a
    large ciphertext is refused here and must be sent through an upload
    session instead (see vault/blobs.py).
    """

    def to_internal_value(self, data):
        from django.conf import settings

        limit = settings.VAULT_INLINE_BLOB_BYTES
        if isinstance(data, str) and len(data) > (limit * 4) // 3 + 4:
            raise serializers.ValidationError(
                f"too large to send inline (limit {limit} bytes) -- upload it through "
                f"/api/blobs/ and send blob_upload instead")
        return super().to_internal_value(data)


class BlobFieldsMixin(serializers.Serializer):
    """The two ways a request can deliver a file's ciphertext.

        blob_b64      the ciphertext itself, base64  (small files)
        blob_upload   the id of a completed upload session (large files)

    Exactly one must be present.  Either way it is ciphertext: validation puts
    it in `blob` as bytes or as a StagedBlob for the service layer.
    """

    blob_b64 = InlineBlobField(required=False)
    blob_upload = serializers.RegexField(r"^[0-9a-f]{32}$", required=False)

    def to_internal_value(self, data):
        from .blobs import StagedBlob

        # Reported alongside any other field errors, so a request with no
        # ciphertext at all is always told so by name.
        errors, attrs = {}, {}
        try:
            attrs = super().to_internal_value(data)
        except serializers.ValidationError as exc:
            errors = dict(exc.detail)
        inline, staged = attrs.pop("blob_b64", None), attrs.pop("blob_upload", None)
        if "blob_b64" not in errors and "blob_upload" not in errors \
                and (inline is None) == (staged is None):
            errors["blob_b64"] = [
                "send exactly one of blob_b64 (small files) or blob_upload (large files)"]
        if errors:
            raise serializers.ValidationError(errors)
        attrs["blob"] = StagedBlob(staged) if staged is not None else inline
        return attrs


class Base64MapField(serializers.DictField):
    """A {name: base64} mapping, decoded to {name: bytes}."""

    child = Base64Field()


class Base64TextField(serializers.CharField):
    """Base64 that is checked but KEPT as text.

    For ciphertexts the server only stores and hands back -- the key tree's
    links and wrapped leaf keys.  It has no reason ever to hold them as bytes.
    """

    def to_internal_value(self, data):
        import base64
        import binascii

        value = super().to_internal_value(data)
        try:
            base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise serializers.ValidationError("not valid base64")
        return value


class TreeLinksField(serializers.DictField):
    """{node: {child: base64}} -- node keys encrypted under child keys."""

    child = serializers.DictField(child=Base64TextField())


class TreeVersionsField(serializers.DictField):
    """{node: version} -- how many times each node's key has been replaced."""

    child = serializers.IntegerField(min_value=1)


# ===========================================================================
# Users and login
# ===========================================================================


class UserRegisterSerializer(serializers.Serializer):
    """POST /api/users/ -- register a username with its PUBLIC keys.

    The keypairs were generated on the user's own device (client_keystore.py).
    There is no field here for a private key, and the service layer refuses
    one if it is sent in the public-key field by mistake.
    """

    username = serializers.CharField(max_length=150)

    # RSA public key (PEM) -- what the naive mechanism wraps a DEK under.
    public_key_pem = serializers.CharField()

    # Umbral public key -- used by PRE, and to verify this user's logins.
    umbral_public_key_b64 = Base64Field()

    # Web app only: the private keys, encrypted in the browser under the
    # user's password.  Opaque to the server (see services.set_key_bundle).
    key_bundle = serializers.JSONField(required=False)


class KeyBundleSerializer(serializers.Serializer):
    """PUT /api/account/key-bundle/ -- replace the caller's encrypted bundle."""

    key_bundle = serializers.JSONField()


class PublicKeysSerializer(serializers.Serializer):
    """POST /api/users/public-keys/ -- whose public keys the caller wants."""

    usernames = serializers.ListField(
        child=serializers.CharField(max_length=150), allow_empty=False, max_length=10000)


class UserAccountSerializer(serializers.ModelSerializer):
    """Read-only view of the registry."""

    class Meta:
        model = UserAccount
        fields = ["username", "created_at"]


class AuthChallengeSerializer(serializers.Serializer):
    """POST /api/auth/challenge/ -- "I am <username>, give me a nonce"."""

    username = serializers.CharField(max_length=150)


class AuthTokenSerializer(serializers.Serializer):
    """POST /api/auth/token/ -- the signed nonce, in exchange for a token."""

    username = serializers.CharField(max_length=150)
    nonce = serializers.CharField(max_length=64)

    # Signature over (username, nonce), made with the user's own secret key.
    signature_b64 = Base64Field()


# ===========================================================================
# Uploads -- ciphertext only
# ===========================================================================


class UploadSerializer(BlobFieldsMixin):
    """Shared fields of the three upload endpoints.

    An upload carries CIPHERTEXT.  owner_client.py encrypted the file on the
    owner's machine before this request was built.  The owner is whoever is
    logged in.
    """

    # Logical id used in every later URL.
    file_id = serializers.CharField(max_length=255)

    # The file, already encrypted under a DEK the server never sees, arrives
    # as blob_b64 or blob_upload -- see BlobFieldsMixin.

    def validate_file_id(self, value):
        if File.objects.filter(file_id=value).exists():
            raise serializers.ValidationError(f"file_id '{value}' already exists")
        return value


class NaiveUploadSerializer(UploadSerializer):
    """Body of /api/naive/upload/."""

    # {username: base64 RSA-OAEP-wrapped DEK}, one per recipient incl. the owner.
    wrapped_keys = Base64MapField(allow_empty=False)


class NaiveShareSerializer(serializers.Serializer):
    """Body of /api/naive/share/ -- one more wrapped copy of the SAME DEK.

    No ciphertext travels: sharing does not re-encrypt the file.
    """

    file_id = serializers.CharField(max_length=255)
    recipient = serializers.CharField(max_length=150)

    # The existing DEK, wrapped by the owner under the recipient's public key.
    wrapped_key_b64 = Base64Field()


class TreeUploadSerializer(UploadSerializer):
    """Body of /api/tree/upload/ -- a whole key tree, every key encrypted.

    Built by lkh_tree.py on the owner's machine.  Nothing here is a usable key:
    see vault.models.TreeState for what each piece is encrypted under.
    """

    height = serializers.IntegerField(min_value=0)

    # {username: leaf index}
    members = serializers.DictField(child=serializers.IntegerField(min_value=0), allow_empty=False)

    versions = TreeVersionsField()
    links = TreeLinksField()

    # {username: base64} -- each member's leaf key under THEIR RSA public key.
    leaf_wraps = serializers.DictField(child=Base64TextField(), allow_empty=False)

    # The DEK under the root key.
    wrapped_dek_b64 = Base64Field()

    # The tree secret under the OWNER'S RSA public key.
    manager_secret_b64 = Base64Field()


class TreeShareSerializer(serializers.Serializer):
    """Body of /api/tree/share/ -- one newcomer, connected to the existing tree.

    No ciphertext of the file travels: joining does not re-encrypt it.
    """

    file_id = serializers.CharField(max_length=255)
    recipient = serializers.CharField(max_length=150)

    # The tree's height after the join (one more than before if it had to grow).
    height = serializers.IntegerField(min_value=0)

    # The leaf the newcomer was given.
    leaf = serializers.IntegerField(min_value=0)

    versions = TreeVersionsField()
    links = TreeLinksField()

    # The newcomer's leaf key under THEIR RSA public key.
    leaf_wrap_b64 = Base64TextField()

    # Only when the tree grew: the DEK re-wrapped under the new root key.
    wrapped_dek_b64 = Base64Field(required=False)


# ===========================================================================
# Revocation commits -- ciphertext only
# ===========================================================================


class CommitRevokeSerializer(BlobFieldsMixin):
    """Shared fields of both commit-revoke endpoints.

    Everything here is CIPHERTEXT or a WRAPPED key produced on the owner's
    machine by owner_client.py.
    """

    file_id = serializers.CharField(max_length=255)

    # Who lost access.
    revoked = serializers.CharField(max_length=150)

    # The re-encrypted file, encrypted under a brand-new DEK by the client,
    # arrives as blob_b64 or blob_upload -- see BlobFieldsMixin.


class NaiveCommitRevokeSerializer(CommitRevokeSerializer):
    """Body of /api/naive/commit-revoke/."""

    # {username: base64 RSA-OAEP-wrapped new DEK}, one per remaining recipient.
    wrapped_keys = Base64MapField(allow_empty=False)


class TreeCommitRevokeSerializer(CommitRevokeSerializer):
    """Body of /api/tree/commit-revoke/ -- a PATCH to the key tree.

    Only what changed: the keys on the revoked member's path.  O(log n) entries
    however large the group is, plus the re-encrypted file.
    """

    # New versions of the nodes whose keys were replaced.
    versions = TreeVersionsField()

    # The replaced keys, encrypted for the children that remain.
    links = TreeLinksField(required=False, default=dict)

    # Links to forget: "node" (all of a node's links) or "node>child" (one).
    drop = serializers.ListField(child=serializers.CharField(), required=False, default=list)

    # The new DEK under the new root key.
    wrapped_dek_b64 = Base64Field()


# ===========================================================================
# Mechanism 3: proxy re-encryption
# ===========================================================================


class PREUploadSerializer(UploadSerializer):
    """Body of /api/pre/upload/.

    The DEK arrives sealed: a capsule plus the DEK encrypted under the owner's
    own Umbral public key, both produced on the owner's machine.
    """

    capsule_b64 = Base64Field()
    dek_ciphertext_b64 = Base64Field()

    # The owner's Umbral PUBLIC key; must match the one in the key directory.
    owner_public_key_b64 = Base64Field()

    # How each delegation is split across proxies: a reader needs cfrags from
    # `threshold` of `shares` proxies. Defaults to the single-proxy 1-of-1.
    threshold = serializers.IntegerField(min_value=1, required=False, default=1)
    shares = serializers.IntegerField(min_value=1, required=False, default=1)


class PREShareSerializer(serializers.Serializer):
    """Body of /api/pre/share/ -- grant one recipient access to one file."""

    file_id = serializers.CharField(max_length=255)

    # The person being granted access.
    recipient = serializers.CharField(max_length=150)

    # The re-encryption key fragment, minted on the OWNER'S machine with the
    # owner's secret key. The server only verifies and stores it.
    kfrag_b64 = Base64Field()


class PRERevokeSerializer(serializers.Serializer):
    """Body of /api/pre/revoke/ -- remove one recipient's kfrag.

    Note how little this carries. There is no ciphertext, no re-wrapped keys,
    no plaintext: a revocation under PRE is a delete, so the request needs
    nothing except who is losing access.
    """

    file_id = serializers.CharField(max_length=255)
    revoke = serializers.CharField(max_length=150)


# ===========================================================================
# Mechanism 4: attribute-based encryption
# ===========================================================================


class ABEAuthoritySerializer(serializers.Serializer):
    """Body of POST /api/abe/authority/ -- the owner's ABE PUBLIC parameters.

    There is no field for the master key: it never leaves the owner's device.
    """

    public_params_b64 = Base64Field()


class ABEGrantSerializer(serializers.Serializer):
    """Body of POST /api/abe/grant/ -- one user's attribute key, sealed for them."""

    recipient = serializers.CharField(max_length=150)

    # Every attribute NAME the new key carries (the whole set, not a delta).
    attributes = serializers.ListField(child=serializers.CharField(max_length=64), allow_empty=False)

    # Attribute names being used for the first time: {name: {"id": n, "version": 1}}.
    new_attributes = serializers.DictField(
        child=serializers.DictField(child=serializers.IntegerField(min_value=1)),
        required=False, default=dict)

    # The ABE secret key, sealed under the recipient's RSA public key.
    key_wrap_b64 = Base64Field()


class ABEUploadSerializer(UploadSerializer):
    """Body of /api/abe/upload/ -- a policy and the DEK sealed under it.

    Note what is missing compared with the other three uploads: recipients.
    """

    # The rule, in attribute names: "finance and (manager or auditor)".
    policy = serializers.CharField(max_length=2000)

    sealed_dek_b64 = Base64Field()


class ABEReEncryptedFileSerializer(BlobFieldsMixin):
    sealed_dek_b64 = Base64Field()


class ABECommitRevokeSerializer(serializers.Serializer):
    """Body of /api/abe/commit-revoke/ -- take one attribute away from one user."""

    recipient = serializers.CharField(max_length=150)
    attribute = serializers.CharField(max_length=64)

    # {username: sealed new key} for everyone who must be reissued one.
    grants = Base64MapField(required=False, default=dict)

    # {file_id: {blob_b64 | blob_upload, sealed_dek_b64}} for every file using the attribute.
    files = serializers.DictField(child=ABEReEncryptedFileSerializer(), required=False, default=dict)


# ===========================================================================
# Large ciphertexts -- upload sessions
# ===========================================================================


class BlobCompleteSerializer(serializers.Serializer):
    """POST /api/blobs/<id>/complete/ -- what the client believes it sent."""

    # How many parts were sent, and the total bytes of ciphertext in them.
    parts = serializers.IntegerField(min_value=1)
    size = serializers.IntegerField(min_value=1)

    # SHA-256 of that ciphertext, hex, computed by the client as it sent it.
    sha256 = serializers.RegexField(r"^[0-9a-f]{64}$")
