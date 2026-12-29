"""Threshold proxy re-encryption: T-of-N kfrags, one per proxy."""

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("vault", "0006_attribute_based_encryption"),
    ]

    operations = [
        migrations.AddField(model_name="prefile", name="threshold",
                            field=models.IntegerField(default=1)),
        migrations.AddField(model_name="prefile", name="shares",
                            field=models.IntegerField(default=1)),
        migrations.RemoveConstraint(model_name="pregrant", name="uniq_pre_grant_per_recipient"),
        migrations.AddField(model_name="pregrant", name="proxy_id",
                            field=models.IntegerField(default=0)),
        migrations.AddConstraint(
            model_name="pregrant",
            constraint=models.UniqueConstraint(
                fields=("file", "recipient_username", "proxy_id"),
                name="uniq_pre_grant_per_recipient_per_proxy"),
        ),
    ]
