"""
Database models for the vault app.

Design rule for this whole backend: the SERVER IS UNTRUSTED.  Nothing stored
here is ever a plaintext file or an unwrapped DEK.  The database holds only
metadata and *wrapped* (encrypted) keys; the ciphertext blobs live in the blob
store (local disk under MEDIA_ROOT, or an S3 bucket -- see vault/blobs.py).  The database holds no private key either: users' keys live on
their own devices (client_keystore.py) and only public keys are registered.
All encryption happens in the client scripts at the repo root; see
vault/services.py for what the server does with what it is handed.
"""

from django.db import models


class UserAccount(models.Model):
    """
    The user registry: which usernames exist, plus their PUBLIC keys.

    This table holds no private key.  A user's keys are generated on their own
    device (client_keystore.py) and only the public halves are registered here.
    That is what makes the "server is untrusted" rule above true of the
    database as well as of the wire: nothing stored here can unwrap a DEK.

    The server needs the public keys for three things, none of which needs a
    secret: serving the key directory (so an owner can wrap a DEK or mint a
    kfrag for someone), running the PRE proxy step, and verifying a login
    signature.
    """

    # The username used everywhere else in the API.  Primary key so lookups
    # are cheap and duplicates impossible.
    username = models.CharField(max_length=150, primary_key=True)

    # RSA public key, SubjectPublicKeyInfo PEM.  The naive mechanism wraps a
    # DEK under this with RSA-OAEP (users.User.wrap_key).
    public_key_pem = models.TextField()

    # Umbral (secp256k1) public key, compressed.  Used by the PRE mechanism
    # (sealing, kfrag verification, the proxy step) and to verify the
    # signature a user logs in with -- see auth_protocol.py.
    umbral_public_key = models.BinaryField()

    # Web app only: the user's private keys, ENCRYPTED IN THE BROWSER under a
    # key derived from their password, as an opaque JSON document.  The server
    # never sees the password and cannot open this; it stores it so the user
    # can sign in from another browser.  Empty for users of the command-line
    # clients, whose keys stay in a local keystore file.
    key_bundle = models.TextField(blank=True, default="")

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.username


class LoginChallenge(models.Model):
    """A nonce waiting to be signed. Single-use and short-lived (vault/auth.py)."""

    username = models.CharField(max_length=150)
    nonce = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"challenge for {self.username}"


class AuthToken(models.Model):
    """Proof that a caller already answered a challenge.

    Only the SHA-256 of the token is stored: the token itself exists on the
    client and in transit, never at rest on the server.
    """

    digest = models.CharField(max_length=64, primary_key=True)
    user = models.ForeignKey(UserAccount, on_delete=models.CASCADE, related_name="tokens")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"token for {self.user_id}"


class File(models.Model):
    """
    One uploaded, encrypted file.

    Holds metadata only.  The ciphertext itself is in the blob store at
    `storage_path` -- local disk in development, an S3 bucket in deployment.
    """

    # Mechanism tags. Which one a file uses decides which client code produced
    # it: NAIVE -> naive_revocation.py, TREE -> lkh_tree.py, PRE -> pre_sharing.py.
    NAIVE = "naive"
    TREE = "tree"
    PRE = "pre"
    ABE = "abe"
    MECHANISM_CHOICES = [
        (NAIVE, "Naive re-encrypt + re-wrap for every remaining user"),
        (TREE, "Key tree: replace the keys on one path, two encryptions per level"),
        (PRE, "Proxy re-encryption: delete one kfrag, re-encrypt nothing"),
        (ABE, "Attribute-based encryption: bump an attribute's version, reissue its holders' keys"),
    ]

    # Caller-supplied logical name, e.g. "report.pdf".  This is the id used in
    # every URL (/api/<mechanism>/file/<file_id>/) so it must be unique.
    file_id = models.CharField(max_length=255, unique=True)

    # Who uploaded it.  Not enforced as a permission -- access is decided by
    # whether the user can actually unwrap a key.
    owner_username = models.CharField(max_length=150)

    # Name of the ciphertext blob in the blob store (vault/blobs.py): a path
    # under MEDIA_ROOT on local disk, an object key in an S3 bucket.
    storage_path = models.CharField(max_length=500)

    # Size and SHA-256 of that ciphertext.  Both describe CIPHERTEXT, which the
    # server holds anyway; they let it tell "the client sent the same bytes
    # again" from "the file was re-encrypted" without reading a large blob.
    blob_size = models.BigIntegerField(default=0)
    blob_sha256 = models.CharField(max_length=64, blank=True, default="")

    # 0: the blob is one object named `storage_path` (small files).
    # N: it is N objects `storage_path`/000000.part ..., in order -- a large
    #    file stays in the parts it was uploaded in.
    blob_parts = models.IntegerField(default=0)

    mechanism = models.CharField(max_length=16, choices=MECHANISM_CHOICES)

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.file_id} ({self.mechanism})"


class WrappedKey(models.Model):
    """
    One encrypted copy of a naive file's DEK: one row PER RECIPIENT.

    `wrapped_key` is the DEK encrypted with that user's RSA public key
    (users.User.wrap_key).  Revoking one person means rewriting EVERY row --
    which is exactly the cost the key tree avoids.  (The tree and PRE
    mechanisms keep their key material in TreeState and PREFile/PREGrant.)
    """

    file = models.ForeignKey(File, on_delete=models.CASCADE, related_name="wrapped_keys")

    recipient_username = models.CharField(max_length=150)

    # The wrapped DEK, stored as raw bytes.  BinaryField keeps it opaque; the
    # API serialises it as base64 whenever it needs to cross the wire.
    wrapped_key = models.BinaryField()

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["file", "recipient_username"], name="uniq_key_per_recipient"),
        ]

    def __str__(self):
        return f"{self.file.file_id} -> {self.recipient_username}"


class TreeState(models.Model):
    """
    Everything the server stores about one file's key tree (lkh_tree.py).

    EVERY KEY IN THIS ROW IS ENCRYPTED.  The server can hand a member the
    pieces on their path, but it cannot open any of them:

      * `leaf_wraps`     each member's leaf key, wrapped under THAT MEMBER'S
                         RSA public key
      * `links`          each node's key, encrypted under a child node's key
      * `wrapped_dek`    the file's DEK, encrypted under the root key
      * `manager_secret` the 32-byte tree secret every node key derives from,
                         wrapped under the OWNER'S RSA public key

    Opening any of them starts with an RSA private key, and those live only on
    users' devices.  This replaces the old layout, where the two "branch keys"
    of the prototype tree sat here in the clear and the server could decrypt
    every tree file with them.

    `height`, `members` and `versions` are the tree's shape and are not secret:
    who sits at which leaf, and how many times each node's key has been
    replaced.
    """

    file = models.OneToOneField(File, on_delete=models.CASCADE, related_name="tree_state")

    # The root is node "<height>:0"; a tree of height h has 2**h leaves.
    height = models.IntegerField()

    # {"alice": 0, "bob": 1, ...}  username -> leaf index. Entries disappear
    # on revocation.
    members = models.JSONField()

    # {"0:0": 1, "1:0": 3, ...}  node -> key version (bumped on each rotation).
    versions = models.JSONField()

    # {"1:0": {"0:0": "<b64>", "0:1": "<b64>"}, ...}  node -> child -> the
    # node's key encrypted under that child's key.
    links = models.JSONField()

    # {"alice": "<b64>", ...}  username -> their leaf key, RSA-wrapped for them.
    leaf_wraps = models.JSONField()

    # The DEK encrypted under the root key.
    wrapped_dek = models.BinaryField()

    # The tree secret, RSA-wrapped for the owner. Only the owner can open it.
    manager_secret = models.BinaryField()

    def __str__(self):
        return f"key tree for {self.file.file_id}"


class PREFile(models.Model):
    """The proxy-re-encryption state for one file: the sealed DEK.

    Under PRE the DEK is not wrapped once per recipient (naive) or once per
    branch (tree).  It is encrypted ONCE, under the owner's own Umbral public
    key, producing a capsule plus a ciphertext.  Those never change -- not when
    somebody is added, and crucially not when somebody is revoked.

    Nothing here lets the server read the DEK: opening the capsule directly
    needs the owner's Umbral secret key, and opening it via the proxy path
    needs a recipient's.  The server holds neither at read time.
    """

    file = models.OneToOneField(File, on_delete=models.CASCADE, related_name="pre_state")

    # The encapsulated key, from pre_sharing.encrypt_dek_for_owner().
    capsule = models.BinaryField()

    # The DEK encrypted under the owner's Umbral public key.
    dek_ciphertext = models.BinaryField()

    # The owner's Umbral PUBLIC key. Public, and needed by every party to
    # verify kfrags and cfrags -- it doubles as the verifying key.
    owner_public_key = models.BinaryField()

    # The delegation is split T-of-N: each recipient's re-encryption key is cut
    # into `shares` fragments, one per proxy, and a reader needs cfrags from
    # `threshold` different proxies.  1-of-1 is the single-proxy case, where
    # one misbehaving proxy can keep a revoked user alive on its own.
    threshold = models.IntegerField(default=1)
    shares = models.IntegerField(default=1)

    def __str__(self):
        return f"PRE state for {self.file.file_id}"


class PREGrant(models.Model):
    """One re-encryption key fragment, held by ONE PROXY for one recipient.

    A kfrag is NOT a decryption key.  It lets its proxy TRANSFORM the file's
    capsule into a cfrag aimed at one recipient; on its own it reveals nothing
    about the DEK.

    With a T-of-N file there are N of these per recipient, one per proxy, and
    `proxy_id` says which proxy holds this one.  A proxy only ever reads or
    deletes rows carrying its own id.  The recipient needs cfrags from T
    different proxies, so:

      * revoking means every proxy deleting its row -- still no cryptography;
      * fewer than T proxies cannot serve a revoked user by keeping theirs;
      * fewer than T proxies cannot produce enough cfrags between them at all.

    For a 1-of-1 file there is a single row with proxy_id 0, exactly as before.
    """

    file = models.ForeignKey(File, on_delete=models.CASCADE, related_name="pre_grants")

    recipient_username = models.CharField(max_length=150)

    # Which proxy holds this fragment: 0 .. shares-1.
    proxy_id = models.IntegerField(default=0)

    # Serialized umbral KeyFrag, from pre_sharing.kfrag_to_bytes().
    kfrag = models.BinaryField()

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["file", "recipient_username", "proxy_id"],
                                    name="uniq_pre_grant_per_recipient_per_proxy"),
        ]

    def __str__(self):
        return f"{self.file.file_id} -> {self.recipient_username} (kfrag @ proxy {self.proxy_id})"


class ABEAuthority(models.Model):
    """One owner's attribute-based-encryption domain (abe_sharing.py).

    A file owner is the ABE authority for their own files.  The server holds
    the PUBLIC half only: the public parameters anyone encrypts with, and the
    table of attribute names.  The master key -- which can issue a key for any
    attribute, and so read every file in this domain -- stays in the owner's
    keystore and never comes here.

    `attributes` maps name -> {"id": n, "version": v}.  The version goes up by
    one each time somebody is revoked from that attribute; it is not secret.
    """

    owner_username = models.CharField(max_length=150, primary_key=True)

    # Serialized public parameters, from abe_sharing.setup().
    public_params = models.BinaryField()

    # {"finance": {"id": 1, "version": 2}, ...}
    attributes = models.JSONField(default=dict)

    def __str__(self):
        return f"ABE authority of {self.owner_username}"


class ABEGrant(models.Model):
    """One user's attribute key in one owner's domain: "this user is finance".

    `wrapped_key` is the user's ABE secret key, sealed under THEIR RSA public
    key by the owner -- the server relays it and cannot open it.  A user has
    exactly one key per domain, carrying all their attributes at once: ABE
    keys are bound to their holder and cannot be combined, so attributes
    cannot be handed out one key at a time.

    `attributes` lists the attribute NAMES the key carries.  That is public
    bookkeeping; what actually decides access is the key.
    """

    owner_username = models.CharField(max_length=150)
    recipient_username = models.CharField(max_length=150)

    # ["finance", "manager"]
    attributes = models.JSONField(default=list)

    wrapped_key = models.BinaryField()

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["owner_username", "recipient_username"],
                                    name="uniq_abe_grant_per_user"),
        ]

    def __str__(self):
        return f"{self.owner_username} -> {self.recipient_username} {self.attributes}"


class ABEFile(models.Model):
    """The ABE state for one file: its policy and its sealed DEK.

    Under ABE the DEK is not wrapped per recipient (naive), per tree node
    (tree) or delegated per recipient (PRE).  It is encrypted ONCE, under a
    POLICY, and there is no recipient list at all: whoever holds a key whose
    attributes satisfy the policy can open it, including people who are given
    those attributes long after the upload.
    """

    file = models.OneToOneField(File, on_delete=models.CASCADE, related_name="abe_state")

    # The rule, in attribute names: "finance and (manager or auditor)".
    policy = models.TextField()

    # The DEK encrypted under that policy, from abe_sharing.seal_dek().
    sealed_dek = models.BinaryField()

    def __str__(self):
        return f"ABE state for {self.file.file_id}: {self.policy}"


class BlobUpload(models.Model):
    """A large ciphertext on its way in, one part at a time.

    A small file travels inside the upload request itself.  A large one cannot:
    it is sent first, in numbered parts, to an upload SESSION (this row), and
    the upload or revocation request then names the session instead of carrying
    the bytes.  See vault/blobs.py.

    Everything that passes through here is ciphertext produced on a client.
    The session belongs to whoever opened it and nobody else can add to it,
    complete it, or attach it to a file.
    """

    upload_id = models.CharField(max_length=32, unique=True)
    owner = models.ForeignKey(UserAccount, on_delete=models.CASCADE, related_name="blob_uploads")
    created_at = models.DateTimeField(auto_now_add=True)

    # How many parts have arrived (they are numbered 0, 1, 2, ... in order)
    # and how many bytes they hold together.
    parts = models.IntegerField(default=0)
    size = models.BigIntegerField(default=0)

    # Set by "complete": every part arrived (each was checked against its own
    # SHA-256 on the way in) and the count and size are what the client sent.
    # `sha256` is the client's digest of the whole ciphertext.
    completed = models.BooleanField(default=False)
    sha256 = models.CharField(max_length=64, blank=True, default="")

    def __str__(self):
        state = "complete" if self.completed else f"{self.parts} parts"
        return f"upload {self.upload_id} by {self.owner_id} ({state}, {self.size} bytes)"
