"""Mechanism 4: attribute-based encryption. Adds the ABE tables."""

from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    dependencies = [
        ("vault", "0005_real_key_tree"),
    ]

    operations = [
        migrations.AlterField(
            model_name="file",
            name="mechanism",
            field=models.CharField(
                choices=[
                    ("naive", "Naive re-encrypt + re-wrap for every remaining user"),
                    ("tree", "Key tree: replace the keys on one path, two encryptions per level"),
                    ("pre", "Proxy re-encryption: delete one kfrag, re-encrypt nothing"),
                    ("abe", "Attribute-based encryption: bump an attribute's version, reissue its holders' keys"),
                ],
                max_length=16,
            ),
        ),
        migrations.CreateModel(
            name="ABEAuthority",
            fields=[
                ("owner_username", models.CharField(max_length=150, primary_key=True, serialize=False)),
                ("public_params", models.BinaryField()),
                ("attributes", models.JSONField(default=dict)),
            ],
        ),
        migrations.CreateModel(
            name="ABEGrant",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True,
                                           serialize=False, verbose_name="ID")),
                ("owner_username", models.CharField(max_length=150)),
                ("recipient_username", models.CharField(max_length=150)),
                ("attributes", models.JSONField(default=list)),
                ("wrapped_key", models.BinaryField()),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "constraints": [models.UniqueConstraint(
                    fields=("owner_username", "recipient_username"),
                    name="uniq_abe_grant_per_user")],
            },
        ),
        migrations.CreateModel(
            name="ABEFile",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True,
                                           serialize=False, verbose_name="ID")),
                ("policy", models.TextField()),
                ("sealed_dek", models.BinaryField()),
                ("file", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE,
                                              related_name="abe_state", to="vault.file")),
            ],
        ),
    ]
