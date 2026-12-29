"""Delete upload sessions that were never finished or never attached to a file.

A large ciphertext is sent ahead of the request that uses it (vault/blobs.py).
If the client then crashes, or the request is refused, the parts stay behind.
Run this from cron (or a scheduled task) to remove them:

    python manage.py purge_uploads            # older than VAULT_UPLOAD_TTL_HOURS
    python manage.py purge_uploads --hours 1
"""

from django.core.management.base import BaseCommand

from vault import blobs


class Command(BaseCommand):
    help = "Delete abandoned large-file upload sessions and the ciphertext parts they hold."

    def add_arguments(self, parser):
        parser.add_argument("--hours", type=float, default=None,
                            help="age limit in hours (default: VAULT_UPLOAD_TTL_HOURS)")

    def handle(self, *args, **options):
        removed = blobs.purge_stale_uploads(options["hours"])
        self.stdout.write(f"removed {removed} abandoned upload session(s)")
