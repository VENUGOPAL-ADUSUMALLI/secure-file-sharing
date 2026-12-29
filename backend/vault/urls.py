"""URL routing for the vault API. Mounted under /api/ by backend/urls.py."""

from django.urls import path

from . import views

urlpatterns = [
    # --- users and login (open) --------------------------------------------
    # Registry: a username and its PUBLIC keys. No private key is ever sent.
    path("users/", views.users, name="users"),
    # Public key directory: what a client uses to wrap a DEK or mint a kfrag
    # for somebody else.
    path("users/<str:username>/public-key/", views.public_key, name="public-key"),
    # The same directory for a whole group in one request.
    path("users/public-keys/", views.public_keys, name="public-keys"),
    # Login: sign a nonce with your own secret key, get a token.
    path("auth/challenge/", views.auth_challenge, name="auth-challenge"),
    path("auth/token/", views.auth_token, name="auth-token"),
    # Web app: the user's keys, encrypted in their browser under their
    # password.  Open because it is needed BEFORE login; opaque to the server.
    path("users/<str:username>/key-bundle/", views.key_bundle, name="key-bundle"),

    # Logged in: the caller's own account, and signing out.
    path("account/", views.account, name="account"),
    path("auth/logout/", views.auth_logout, name="auth-logout"),

    # --- everything below requires a login token ---------------------------
    # Inspection: what the server currently stores.
    path("files/", views.files, name="files"),
    path("files/<path:file_id>/", views.file_metadata, name="file-metadata"),

    # --- mechanism 1: naive_revocation.py ----------------------------------
    # Upload: stores ciphertext + wrapped keys the owner's client produced.
    path("naive/upload/", views.naive_upload, name="naive-upload"),
    # Share after upload: one more wrapped copy of the same DEK.
    path("naive/share/", views.naive_share, name="naive-share"),
    # Read-only: the caller's own key material and the ciphertext.
    path("naive/file/<path:file_id>/", views.naive_file, name="naive-file"),
    # Revocation: stores what the owner computed locally.
    path("naive/commit-revoke/", views.naive_commit_revoke, name="naive-commit-revoke"),

    # --- mechanism 2: lkh_tree.py (the key tree) ---------------------------
    # Upload: ciphertext + a whole key tree, every key in it encrypted.
    path("tree/upload/", views.tree_upload, name="tree-upload"),
    # Share after upload: connect one newcomer. Nothing rotated or re-encrypted.
    path("tree/share/", views.tree_share, name="tree-share"),
    path("tree/file/<path:file_id>/", views.tree_file, name="tree-file"),
    path("tree/commit-revoke/", views.tree_commit_revoke, name="tree-commit-revoke"),

    # --- mechanism 3: pre_sharing.py (proxy re-encryption) -----------------
    path("pre/upload/", views.pre_upload, name="pre-upload"),
    # Additive sharing: one kfrag per recipient, nothing else touched.
    path("pre/share/", views.pre_share, name="pre-share"),
    # Revocation: deletes one kfrag. No crypto. No re-encryption.
    path("pre/revoke/", views.pre_revoke, name="pre-revoke"),
    # Read-only; this is where the server performs the PROXY re-encryption.
    path("pre/file/<path:file_id>/", views.pre_file, name="pre-file"),
    # Threshold (T-of-N) files: the same share / read / revoke, per proxy.
    path("pre/proxy/<int:proxy_id>/kfrag/", views.pre_proxy_kfrag, name="pre-proxy-kfrag"),
    path("pre/proxy/<int:proxy_id>/revoke/", views.pre_proxy_revoke, name="pre-proxy-revoke"),
    path("pre/proxy/<int:proxy_id>/cfrag/<path:file_id>/", views.pre_proxy_cfrag,
         name="pre-proxy-cfrag"),

    # --- mechanism 4: abe_sharing.py (attribute-based encryption) ----------
    # An owner is the ABE authority for their own files; only PUBLIC
    # parameters are stored here.
    path("abe/authority/", views.abe_authority, name="abe-authority"),
    path("abe/authority/<str:owner>/", views.abe_authority_detail, name="abe-authority-detail"),
    # A user's attribute key, sealed under their own RSA public key.
    path("abe/grant/", views.abe_grant, name="abe-grant"),
    # Upload: ciphertext + a DEK sealed under a POLICY. No recipient list.
    path("abe/upload/", views.abe_upload, name="abe-upload"),
    path("abe/file/<path:file_id>/", views.abe_file, name="abe-file"),
    # Revocation: bump an attribute's version; new keys + re-encrypted files.
    path("abe/commit-revoke/", views.abe_commit_revoke, name="abe-commit-revoke"),

    # --- large files: ciphertext in parts, ciphertext streamed back --------
    # A ciphertext too big for a JSON body is sent to an upload session first,
    # in checksummed parts; the upload / commit-revoke request then names it.
    path("blobs/", views.blob_start, name="blob-start"),
    path("blobs/file/<path:file_id>/", views.blob_download, name="blob-download"),
    path("blobs/<str:upload_id>/parts/<int:number>/", views.blob_part, name="blob-part"),
    path("blobs/<str:upload_id>/complete/", views.blob_complete, name="blob-complete"),
    path("blobs/<str:upload_id>/", views.blob_abort, name="blob-abort"),

    # NOTE: there is no download endpoint that returns plaintext, and the old
    # /demo-*-shortcut/ endpoints are gone. The server holds no private key,
    # so reading a file can only happen on a client -- see recipient_client.py.
]
