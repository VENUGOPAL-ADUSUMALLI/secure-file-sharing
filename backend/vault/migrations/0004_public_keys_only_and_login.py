"""
Keys leave the server.

* UserAccount keeps PUBLIC keys only: `public_key_pem` is added (and filled in
  for existing rows from the private key that is about to be dropped), then
  `private_key_pem` and `umbral_secret_key` are removed.
* LoginChallenge and AuthToken are created for the signed-challenge login.

Existing accounts keep working as key-directory entries, but their private
keys are gone for good -- nobody can decrypt as them any more.  On a
development database, re-register the users from a client (see SETUP.md).
"""

from django.db import migrations, models
import django.db.models.deletion


def derive_public_keys(apps, schema_editor):
    from cryptography.hazmat.primitives import serialization

    UserAccount = apps.get_model("vault", "UserAccount")
    for account in UserAccount.objects.all():
        private_key = serialization.load_pem_private_key(
            bytes(account.private_key_pem), password=None)
        account.public_key_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        if account.umbral_public_key is None:
            account.umbral_public_key = b""
        account.save()


class Migration(migrations.Migration):

    dependencies = [
        ("vault", "0003_useraccount_umbral_public_key"),
    ]

    operations = [
        migrations.AddField(
            model_name="useraccount",
            name="public_key_pem",
            field=models.TextField(default=""),
            preserve_default=False,
        ),
        migrations.RunPython(derive_public_keys, migrations.RunPython.noop),
        migrations.RemoveField(model_name="useraccount", name="private_key_pem"),
        migrations.RemoveField(model_name="useraccount", name="umbral_secret_key"),
        migrations.AlterField(
            model_name="useraccount",
            name="umbral_public_key",
            field=models.BinaryField(),
        ),
        migrations.CreateModel(
            name="LoginChallenge",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True,
                                           serialize=False, verbose_name="ID")),
                ("username", models.CharField(max_length=150)),
                ("nonce", models.CharField(max_length=64, unique=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
        ),
        migrations.CreateModel(
            name="AuthToken",
            fields=[
                ("digest", models.CharField(max_length=64, primary_key=True, serialize=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("user", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE,
                                           related_name="tokens", to="vault.useraccount")),
            ],
        ),
    ]
