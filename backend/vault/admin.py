"""Django admin registration -- handy for eyeballing the DB during a walkthrough."""

from django.contrib import admin

from .models import BlobUpload, File, PREFile, PREGrant, TreeState, UserAccount, WrappedKey


@admin.register(UserAccount)
class UserAccountAdmin(admin.ModelAdmin):
    list_display = ["username", "created_at"]


@admin.register(File)
class FileAdmin(admin.ModelAdmin):
    list_display = ["file_id", "owner_username", "mechanism", "blob_size", "storage_path",
                    "created_at"]
    list_filter = ["mechanism"]


@admin.register(WrappedKey)
class WrappedKeyAdmin(admin.ModelAdmin):
    # wrapped_key itself is intentionally not listed -- it is opaque ciphertext.
    list_display = ["file", "recipient_username"]


@admin.register(TreeState)
class TreeStateAdmin(admin.ModelAdmin):
    list_display = ["file"]


@admin.register(PREFile)
class PREFileAdmin(admin.ModelAdmin):
    list_display = ["file"]


@admin.register(PREGrant)
class PREGrantAdmin(admin.ModelAdmin):
    # The kfrag itself is not listed -- it is opaque delegation material.
    list_display = ["file", "recipient_username", "created_at"]


@admin.register(BlobUpload)
class BlobUploadAdmin(admin.ModelAdmin):
    # Large ciphertexts on their way in. Only ciphertext passes through these.
    list_display = ["upload_id", "owner", "parts", "size", "completed", "created_at"]
