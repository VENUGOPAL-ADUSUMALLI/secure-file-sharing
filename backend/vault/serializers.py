"""
Request validation for the vault API.

These serializers only shape and check INPUT.  They never touch key material --
all crypto stays in services.py, which delegates to the original modules.
"""

from rest_framework import serializers

from .models import File, UserAccount


class UserRegisterSerializer(serializers.Serializer):
    """POST /api/users/ -- create a username and generate its RSA keypair."""

    username = serializers.CharField(max_length=150)


class UserAccountSerializer(serializers.ModelSerializer):
    """Read-only view of the registry. Deliberately never exposes the key."""

    class Meta:
        model = UserAccount
        fields = ["username", "created_at"]


class DemoRevokeShortcutSerializer(serializers.Serializer):
    """Body of /api/<mechanism>/demo-revoke-shortcut/.

    !!  DEMO ONLY.  This endpoint makes the SERVER decrypt and re-encrypt the
    !!  file.  The real revocation path is the two-step client-side flow
    !!  (GET .../file/<id>/ then POST .../commit-revoke/) driven by
    !!  owner_client.py, and it carries no plaintext at all.
    !!
    !!  Note there is deliberately no `content_b64` field any more: sending
    !!  plaintext to the server was itself the problem this refactor removed.
    """

    file_id = serializers.CharField(max_length=255)

    # The single user losing access.
    revoke = serializers.CharField(max_length=150)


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


class Base64MapField(serializers.DictField):
    """A {name: base64} mapping, decoded to {name: bytes}."""

    child = Base64Field()


class UploadSerializer(serializers.Serializer):
    """Shared fields of the three upload endpoints.

    An upload carries CIPHERTEXT.  owner_client.py encrypted the file on the
    owner's machine before this request was built, so -- exactly like the
    commit-revoke serializers below -- there is no field here through which a
    plaintext file could reach the server.  The old multipart `file` field is
    gone: sending the plaintext for the server to encrypt was the problem.
    """

    # Logical id used in every later URL.
    file_id = serializers.CharField(max_length=255)

    owner = serializers.CharField(max_length=150)

    # The file, already encrypted under a DEK the server never sees.
    blob_b64 = Base64Field()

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
    owner = serializers.CharField(max_length=150)
    recipient = serializers.CharField(max_length=150)

    # The existing DEK, wrapped by the owner under the recipient's public key.
    wrapped_key_b64 = Base64Field()


class TreeUploadSerializer(UploadSerializer):
    """Body of /api/tree/upload/."""

    # {"n1": b64, "n2": b64} -- the DEK wrapped under each branch key.
    wrapped_for_branch = Base64MapField(allow_empty=False)

    # {"n1": b64, "n2": b64} -- this file's own branch keys (see BACKEND.md 5a
    # on why the tree mechanism keeps branch keys server-side).
    branch_keys = Base64MapField(allow_empty=False)

    # Tree topology for the members given access: {username: [leaf, branch, root]}.
    known_paths = serializers.DictField(child=serializers.ListField(child=serializers.CharField()))


class CommitRevokeSerializer(serializers.Serializer):
    """Shared fields of both commit-revoke endpoints.

    Everything here is CIPHERTEXT or a WRAPPED key produced on the owner's
    machine by owner_client.py.  There is no field through which plaintext
    could reach the server, by construction.
    """

    file_id = serializers.CharField(max_length=255)

    # Who performed the revocation locally; must match the file's owner.
    owner = serializers.CharField(max_length=150)

    # Who lost access.
    revoked = serializers.CharField(max_length=150)

    # The re-encrypted file, encrypted under a brand-new DEK by the client.
    blob_b64 = Base64Field()


class NaiveCommitRevokeSerializer(CommitRevokeSerializer):
    """Body of /api/naive/commit-revoke/."""

    # {username: base64 RSA-OAEP-wrapped new DEK}, one per remaining recipient.
    wrapped_keys = Base64MapField(allow_empty=False)


class TreeCommitRevokeSerializer(CommitRevokeSerializer):
    """Body of /api/tree/commit-revoke/."""

    # {"n1": b64, "n2": b64} -- the new DEK wrapped under each branch key.
    wrapped_for_branch = Base64MapField(allow_empty=False)

    # {"n1": b64, "n2": b64} -- the branch keys themselves, with the revoked
    # user's branch rotated to a fresh value by the client.
    branch_keys = Base64MapField(allow_empty=False)

    # Tree topology minus the revoked user: {username: [leaf, branch, root]}.
    known_paths = serializers.DictField(child=serializers.ListField(child=serializers.CharField()))


# ===========================================================================
# Mechanism 3: proxy re-encryption
# ===========================================================================


class PREUploadSerializer(UploadSerializer):
    """Body of /api/pre/upload/.

    The DEK arrives sealed: a capsule plus the DEK encrypted under the owner's
    own Umbral public key, both produced on the owner's machine.  There are no
    recipients here -- under PRE, sharing is a separate, cheap, additive step
    (/api/pre/share/), which owner_client.upload_pre() simply calls once per
    initial recipient.
    """

    capsule_b64 = Base64Field()
    dek_ciphertext_b64 = Base64Field()

    # The owner's Umbral PUBLIC key; must match the one in the key directory.
    owner_public_key_b64 = Base64Field()


class PREShareSerializer(serializers.Serializer):
    """Body of /api/pre/share/ -- grant one recipient access to one file."""

    file_id = serializers.CharField(max_length=255)
    owner = serializers.CharField(max_length=150)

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
    owner = serializers.CharField(max_length=150)
    revoke = serializers.CharField(max_length=150)
