"""
The key tree stops keeping keys on the server.

* TreeState's `node_keys` (branch keys in the clear) and `known_paths` are
  replaced by the ciphertext-only layout of lkh_tree.py: height, members,
  versions, links, leaf_wraps, wrapped_dek, manager_secret.
* WrappedKey loses `branch_id`: it now holds naive files' keys only.

Tree files uploaded under the old four-user prototype cannot be converted --
their keys were never wrapped for individual members -- so they are removed.
Naive and PRE files are untouched.
"""

from django.db import migrations, models


def drop_prototype_tree_files(apps, schema_editor):
    File = apps.get_model("vault", "File")
    WrappedKey = apps.get_model("vault", "WrappedKey")
    # Deleting the File cascades to its TreeState and branch-key rows.
    File.objects.filter(mechanism="tree").delete()
    WrappedKey.objects.filter(recipient_username__isnull=True).delete()


class Migration(migrations.Migration):

    dependencies = [
        ("vault", "0004_public_keys_only_and_login"),
    ]

    operations = [
        migrations.RunPython(drop_prototype_tree_files, migrations.RunPython.noop),

        migrations.RemoveConstraint(model_name="wrappedkey", name="uniq_key_per_recipient"),
        migrations.RemoveConstraint(model_name="wrappedkey", name="uniq_key_per_branch"),
        migrations.RemoveField(model_name="wrappedkey", name="branch_id"),
        migrations.AlterField(
            model_name="wrappedkey",
            name="recipient_username",
            field=models.CharField(max_length=150),
        ),
        migrations.AddConstraint(
            model_name="wrappedkey",
            constraint=models.UniqueConstraint(
                fields=("file", "recipient_username"), name="uniq_key_per_recipient"),
        ),

        migrations.RemoveField(model_name="treestate", name="node_keys"),
        migrations.RemoveField(model_name="treestate", name="known_paths"),
        migrations.AddField(
            model_name="treestate", name="height",
            field=models.IntegerField(default=0), preserve_default=False),
        migrations.AddField(
            model_name="treestate", name="members",
            field=models.JSONField(default=dict), preserve_default=False),
        migrations.AddField(
            model_name="treestate", name="versions",
            field=models.JSONField(default=dict), preserve_default=False),
        migrations.AddField(
            model_name="treestate", name="links",
            field=models.JSONField(default=dict), preserve_default=False),
        migrations.AddField(
            model_name="treestate", name="leaf_wraps",
            field=models.JSONField(default=dict), preserve_default=False),
        migrations.AddField(
            model_name="treestate", name="wrapped_dek",
            field=models.BinaryField(default=b""), preserve_default=False),
        migrations.AddField(
            model_name="treestate", name="manager_secret",
            field=models.BinaryField(default=b""), preserve_default=False),
        migrations.AlterField(
            model_name="file",
            name="mechanism",
            field=models.CharField(
                choices=[
                    ("naive", "Naive re-encrypt + re-wrap for every remaining user"),
                    ("tree", "Key tree: replace the keys on one path, two encryptions per level"),
                    ("pre", "Proxy re-encryption: delete one kfrag, re-encrypt nothing"),
                ],
                max_length=16,
            ),
        ),
    ]
