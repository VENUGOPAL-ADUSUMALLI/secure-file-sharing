"""Large files: blob size and digest on File, and staged (multi-part) uploads."""

import hashlib

from django.db import migrations, models


def describe_existing_blobs(apps, schema_editor):
    """Fill in size and SHA-256 for files stored before these columns existed."""
    from django.core.files.storage import default_storage

    File = apps.get_model("vault", "File")
    for file in File.objects.filter(blob_sha256=""):
        try:
            digest, size = hashlib.sha256(), 0
            with default_storage.open(file.storage_path, "rb") as handle:
                for piece in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(piece)
                    size += len(piece)
        except Exception:
            # A row whose blob is gone stays as it was; it will be described
            # the first time the blob is actually read.
            continue
        file.blob_size, file.blob_sha256 = size, digest.hexdigest()
        file.save(update_fields=["blob_size", "blob_sha256"])


class Migration(migrations.Migration):

    dependencies = [
        ("vault", "0007_threshold_pre"),
    ]

    operations = [
        migrations.AddField(model_name="file", name="blob_size",
                            field=models.BigIntegerField(default=0)),
        migrations.AddField(model_name="file", name="blob_sha256",
                            field=models.CharField(blank=True, default="", max_length=64)),
        migrations.AddField(model_name="file", name="blob_parts",
                            field=models.IntegerField(default=0)),
        migrations.CreateModel(
            name="BlobUpload",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True,
                                           serialize=False, verbose_name="ID")),
                ("upload_id", models.CharField(max_length=32, unique=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("parts", models.IntegerField(default=0)),
                ("size", models.BigIntegerField(default=0)),
                ("completed", models.BooleanField(default=False)),
                ("sha256", models.CharField(blank=True, default="", max_length=64)),
                ("owner", models.ForeignKey(on_delete=models.deletion.CASCADE,
                                            related_name="blob_uploads",
                                            to="vault.useraccount")),
            ],
        ),
        migrations.RunPython(describe_existing_blobs, migrations.RunPython.noop),
    ]
