"""
Request validation for the vault API.

These serializers only shape and check INPUT.  They never touch key material --
all crypto stays in services.py, which delegates to the original modules.
"""

from rest_framework import serializers

from .models import File, UserAccount


class UsernameListField(serializers.ListField):
    """A list of usernames that also accepts a comma-separated string.

    Uploads arrive as multipart/form-data, where a list is normally sent as a
    repeated `recipients` key.  Accepting "alice,carol" as well makes the
    endpoint easy to hit from curl.
    """

    child = serializers.CharField()

    def to_internal_value(self, data):
        # A single "alice,carol" value arrives as a 1-element list from a QueryDict.
        if len(data) == 1 and isinstance(data[0], str) and "," in data[0]:
            data = [part.strip() for part in data[0].split(",") if part.strip()]
        return super().to_internal_value(data)


class UserRegisterSerializer(serializers.Serializer):
    """POST /api/users/ -- create a username and generate its RSA keypair."""

    username = serializers.CharField(max_length=150)


class UserAccountSerializer(serializers.ModelSerializer):
    """Read-only view of the registry. Deliberately never exposes the key."""

    class Meta:
        model = UserAccount
        fields = ["username", "created_at"]


class UploadSerializer(serializers.Serializer):
    """Body of /api/naive/upload/ and /api/tree/upload/."""

    # The plaintext to encrypt. It is read into memory, handed to the existing
    # upload function, and never written to disk in the clear.
    file = serializers.FileField()

    # Logical id used in every later URL. Defaults to the uploaded filename.
    file_id = serializers.CharField(max_length=255, required=False, allow_blank=True)

    owner = serializers.CharField(max_length=150)

    # naive: each of these gets its own RSA-wrapped copy of the DEK.
    # tree:  each must be an existing tree member; access comes from the branch.
    recipients = UsernameListField(allow_empty=False)

    def validate_file_id(self, value):
        if value and File.objects.filter(file_id=value).exists():
            raise serializers.ValidationError(f"file_id '{value}' already exists")
        return value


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

    Same as the other uploads except recipients are OPTIONAL: under PRE,
    sharing is a separate, cheap, additive step (/api/pre/share/) rather than
    something baked into the upload. Any recipients given here are simply
    shared with immediately as a convenience.
    """

    recipients = UsernameListField(allow_empty=True, required=False, default=list)


class PREShareSerializer(serializers.Serializer):
    """Body of /api/pre/share/ -- grant one recipient access to one file."""

    file_id = serializers.CharField(max_length=255)
    owner = serializers.CharField(max_length=150)

    # The person being granted access. The owner derives a kfrag for them;
    # nothing about the file or anyone else's access changes.
    recipient = serializers.CharField(max_length=150)


class PRERevokeSerializer(serializers.Serializer):
    """Body of /api/pre/revoke/ -- remove one recipient's kfrag.

    Note how little this carries. There is no ciphertext, no re-wrapped keys,
    no plaintext: a revocation under PRE is a delete, so the request needs
    nothing except who is losing access.
    """

    file_id = serializers.CharField(max_length=255)
    owner = serializers.CharField(max_length=150)
    revoke = serializers.CharField(max_length=150)
