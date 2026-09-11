"""
Database models for the vault app.

Design rule for this whole backend: the SERVER IS UNTRUSTED.  Nothing stored
here is ever a plaintext file or an unwrapped DEK.  The database holds only
metadata and *wrapped* (encrypted) keys; the ciphertext blobs live on disk
under MEDIA_ROOT.  All the actual cryptography is delegated to the pre-existing
modules at the repo root (file_crypto.py, users.py, naive_revocation.py,
key_tree.py) -- see vault/services.py for the glue.
"""

from django.db import models


class UserAccount(models.Model):
    """
    The user registry: which usernames exist, plus their persisted RSA keypair.

    The existing `users.User` class generates a brand-new 2048-bit RSA keypair
    in its __init__.  That is fine for a single-process script, but an HTTP
    backend handles upload and download in SEPARATE requests -- if we rebuilt
    the keypair each time, the DEK wrapped during upload could never be
    unwrapped during download.  So we serialise the private key to PEM once at
    registration time and store it here.

    Note this is a STUDY backend.  A real deployment would never hold users'
    private keys server-side (that would defeat end-to-end encryption); the
    private key would live in the client.  We keep it here only so that a
    single curl/test-client call can simulate "user X tries to decrypt".
    """

    # The username used everywhere else in the API (`owner`, `recipients`,
    # `as_user`).  Primary key so lookups are cheap and duplicates impossible.
    username = models.CharField(max_length=150, primary_key=True)

    # PKCS#8 PEM of the RSA private key produced by users.User.__init__.
    # services.load_user() rehydrates a real users.User object from this.
    private_key_pem = models.BinaryField()

    # Umbral (secp256k1) secret key for the PRE mechanism, from
    # pre_sharing.generate_recipient_keypair().  Separate from the RSA key
    # above: naive wraps a DEK with RSA-OAEP, PRE encrypts it under an Umbral
    # key.  Nullable so accounts created before PRE existed still load.
    umbral_secret_key = models.BinaryField(null=True, blank=True)

    # The PUBLIC half, stored separately and deliberately.  The proxy step must
    # be able to look up a recipient's public key WITHOUT touching any secret
    # key -- deriving it from umbral_secret_key would mean the server loads a
    # private key during re-encryption, breaking the central PRE property.
    # test_the_proxy_step_uses_no_private_key enforces this.
    umbral_public_key = models.BinaryField(null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.username


class File(models.Model):
    """
    One uploaded, encrypted file.

    Holds metadata only.  The ciphertext itself is on disk at `storage_path`
    (relative to MEDIA_ROOT), simulating an S3 object.
    """

    # Mechanism tags. Which one a file uses decides which existing module the
    # views delegate to: NAIVE -> naive_revocation.py, TREE -> key_tree.py.
    NAIVE = "naive"
    TREE = "tree"
    PRE = "pre"
    MECHANISM_CHOICES = [
        (NAIVE, "Naive re-encrypt + re-wrap for every remaining user"),
        (TREE, "Key-tree: rotate one branch key, re-wrap per branch"),
        (PRE, "Proxy re-encryption: delete one kfrag, re-encrypt nothing"),
    ]

    # Caller-supplied logical name, e.g. "report.pdf".  This is the id used in
    # every URL (/api/<mechanism>/file/<file_id>/) so it must be unique.
    file_id = models.CharField(max_length=255, unique=True)

    # Who uploaded it.  Not enforced as a permission -- access is decided by
    # whether the user can actually unwrap a key.
    owner_username = models.CharField(max_length=150)

    # Path of the ciphertext blob RELATIVE to settings.MEDIA_ROOT.
    storage_path = models.CharField(max_length=500)

    mechanism = models.CharField(max_length=16, choices=MECHANISM_CHOICES)

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.file_id} ({self.mechanism})"


class WrappedKey(models.Model):
    """
    One encrypted copy of a file's DEK.

    The two mechanisms populate this table differently, which is exactly the
    difference the project is studying:

    * naive  -> one row PER RECIPIENT.  `recipient_username` is set,
                `branch_id` is NULL, and `wrapped_key` is the DEK encrypted
                with that user's RSA public key (users.User.wrap_key).
                Revoking one person means rewriting EVERY row.

    * tree   -> one row PER BRANCH ("n1", "n2").  `branch_id` is set,
                `recipient_username` is NULL, and `wrapped_key` is the DEK
                encrypted under that branch's node key (AES-GCM, via
                key_tree.upload_with_tree).  Revoking one person means
                rotating one branch key -- a constant amount of work no matter
                how many users sit under it.
    """

    file = models.ForeignKey(File, on_delete=models.CASCADE, related_name="wrapped_keys")

    # Set for the naive mechanism; NULL for tree (tree grants by branch).
    recipient_username = models.CharField(max_length=150, null=True, blank=True)

    # Set for the tree mechanism ("n1"/"n2"); NULL for naive.
    branch_id = models.CharField(max_length=64, null=True, blank=True)

    # The wrapped DEK, stored as raw bytes.  BinaryField keeps it opaque; the
    # API serialises it as base64 whenever it needs to cross the wire.
    wrapped_key = models.BinaryField()

    class Meta:
        # A given file has at most one key per recipient and one per branch.
        constraints = [
            models.UniqueConstraint(
                fields=["file", "recipient_username"],
                name="uniq_key_per_recipient",
                condition=models.Q(recipient_username__isnull=False),
            ),
            models.UniqueConstraint(
                fields=["file", "branch_id"],
                name="uniq_key_per_branch",
                condition=models.Q(branch_id__isnull=False),
            ),
        ]

    def __str__(self):
        who = self.recipient_username or f"branch:{self.branch_id}"
        return f"{self.file.file_id} -> {who}"


class TreeState(models.Model):
    """
    Per-file snapshot of key_tree.py's MODULE-LEVEL GLOBALS.

    Why this model exists: key_tree.py keeps `node_keys` and `known_paths` as
    module-level dicts, and `revoke_bob()` mutates them in place (it rotates
    node_keys["n1"] and deletes known_paths["bob"]).  That is fine for a script
    that handles one file and exits, but a web backend serves many files across
    many requests in one long-lived process, so those globals would leak state
    between files -- revoking Bob from file A would also lock him out of file B
    and invalidate B's stored branch keys.

    Rather than modify key_tree.py (explicitly out of scope), we persist each
    file's own copy of the tree here and swap it into the module's globals for
    the duration of a single call.  See services.tree_state() for that swap.

    Both fields are JSON: node_keys maps node name -> base64 AES key,
    known_paths maps username -> list of node names from leaf to root.
    """

    file = models.OneToOneField(File, on_delete=models.CASCADE, related_name="tree_state")

    # {"root": "<b64>", "n1": "<b64>", ..., "dave": "<b64>"}
    node_keys = models.JSONField()

    # {"alice": ["alice", "n1", "root"], ...}  Entries disappear on revocation.
    known_paths = models.JSONField()

    def __str__(self):
        return f"tree state for {self.file.file_id}"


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

    def __str__(self):
        return f"PRE state for {self.file.file_id}"


class PREGrant(models.Model):
    """One re-encryption key fragment: "this recipient may read this file".

    A kfrag is NOT a decryption key.  It lets the server TRANSFORM the file's
    capsule into a cfrag aimed at one recipient; on its own it reveals nothing
    about the DEK.  That is why the server can hold every recipient's kfrag and
    still be unable to read anything.

    This row is the entire access grant, and deleting it is the entire
    revocation -- see services.pre_revoke, which performs no cryptography at
    all.  Compare WrappedKey, where revoking one person means rewriting every
    remaining row.
    """

    file = models.ForeignKey(File, on_delete=models.CASCADE, related_name="pre_grants")

    recipient_username = models.CharField(max_length=150)

    # Serialized umbral KeyFrag, from pre_sharing.kfrag_to_bytes().
    kfrag = models.BinaryField()

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["file", "recipient_username"],
                                    name="uniq_pre_grant_per_recipient"),
        ]

    def __str__(self):
        return f"{self.file.file_id} -> {self.recipient_username} (kfrag)"
