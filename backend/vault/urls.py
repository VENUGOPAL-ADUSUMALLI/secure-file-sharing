"""URL routing for the vault API. Mounted under /api/ by backend/urls.py."""

from django.urls import path

from . import views

urlpatterns = [
    # --- users -------------------------------------------------------------
    # Registry (a naive upload can only wrap keys for a registered user).
    path("users/", views.users, name="users"),
    # Public key directory: what owner_client.py uses to re-wrap for others
    # without ever holding their private keys.
    path("users/<str:username>/public-key/", views.public_key, name="public-key"),

    # Inspection: what the server currently stores.
    path("files/", views.files, name="files"),

    # --- mechanism 1: naive_revocation.py ----------------------------------
    # Upload: stores ciphertext + wrapped keys the owner's client produced.
    path("naive/upload/", views.naive_upload, name="naive-upload"),
    # Share after upload: one more wrapped copy of the same DEK. No crypto.
    path("naive/share/", views.naive_share, name="naive-share"),
    # Revocation, step 1: read-only, gives the owner their own key material.
    path("naive/file/<path:file_id>/", views.naive_file, name="naive-file"),
    # Revocation, step 2: stores what the owner computed locally. No crypto.
    path("naive/commit-revoke/", views.naive_commit_revoke, name="naive-commit-revoke"),
    # Demo only -- server-side revocation/decryption. Not the real design.
    path("naive/demo-revoke-shortcut/", views.naive_demo_revoke_shortcut,
         name="naive-demo-revoke-shortcut"),
    path("naive/demo-download-shortcut/<path:file_id>/", views.naive_demo_download_shortcut,
         name="naive-demo-download-shortcut"),

    # --- mechanism 2: key_tree.py ------------------------------------------
    path("tree/upload/", views.tree_upload, name="tree-upload"),
    path("tree/file/<path:file_id>/", views.tree_file, name="tree-file"),
    path("tree/commit-revoke/", views.tree_commit_revoke, name="tree-commit-revoke"),
    # Demo only -- server-side revocation/decryption. Not the real design.
    path("tree/demo-revoke-shortcut/", views.tree_demo_revoke_shortcut,
         name="tree-demo-revoke-shortcut"),
    path("tree/demo-download-shortcut/<path:file_id>/", views.tree_demo_download_shortcut,
         name="tree-demo-download-shortcut"),

    # --- mechanism 3: pre_sharing.py (proxy re-encryption) -----------------
    path("pre/upload/", views.pre_upload, name="pre-upload"),
    # Additive sharing: one kfrag per recipient, nothing else touched.
    path("pre/share/", views.pre_share, name="pre-share"),
    # Revocation: deletes one kfrag. No crypto. No re-encryption.
    path("pre/revoke/", views.pre_revoke, name="pre-revoke"),
    # Read-only; this is where the server performs the PROXY re-encryption.
    path("pre/file/<path:file_id>/", views.pre_file, name="pre-file"),
    # Demo only -- server-side decryption. Not the real design.
    path("pre/demo-download-shortcut/<path:file_id>/", views.pre_demo_download_shortcut,
         name="pre-demo-download-shortcut"),

    # NOTE: there is deliberately no plain /api/download/ endpoint any more.
    # Reading a file is a CLIENT-side operation -- see recipient_client.py,
    # which uses the read-only /api/<mechanism>/file/<id>/ endpoints above.
]
