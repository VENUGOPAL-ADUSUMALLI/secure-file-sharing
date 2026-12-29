"""
Deployment configuration: environment variables, S3 blob storage.

Three things are checked here.

  1. backend/env.py turns environment variables into Django settings, and
     with none set gives the development defaults.
  2. A deployment cannot start in an unsafe state (DEBUG off with the
     repository's public secret key).
  3. The whole large-file flow works when the blob store is an S3 bucket
     instead of a local directory.  This runs against `moto`, an in-memory
     imitation of S3, and is skipped when boto3 / django-storages / moto are
     not installed (they are in requirements-deploy.txt and are only needed
     for a deployment).  It is NOT a test against real AWS.
"""

import hashlib
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.test import SimpleTestCase, override_settings

import blob_transfer
import recipient_client
from backend import env
from vault import blobs
from vault.models import BlobUpload, File

from .base import VaultAPITestCase

try:
    import boto3
    import storages  # noqa: F401  (django-storages)
    from moto import mock_aws
    HAVE_S3_TOOLS = True
except ImportError:          # pragma: no cover - depends on the environment
    HAVE_S3_TOOLS = False

needs_s3_tools = unittest.skipUnless(
    HAVE_S3_TOOLS, "needs boto3, django-storages and moto "
                   "(pip install -r requirements-deploy.txt moto)")

BASE = Path("/srv/app/backend")


class EnvironmentParsingTests(SimpleTestCase):
    def test_nothing_set_gives_the_development_defaults(self):
        self.assertEqual(env.database({}, BASE), {
            "ENGINE": "django.db.backends.sqlite3", "NAME": BASE / "db.sqlite3"})
        self.assertEqual(env.blob_storage({}),
                         {"BACKEND": "django.core.files.storage.FileSystemStorage"})
        self.assertTrue(env.flag({}, "DJANGO_DEBUG", True))
        self.assertEqual(env.words({}, "DJANGO_ALLOWED_HOSTS"), [])

    def test_postgres_url(self):
        config = env.database(
            {"DATABASE_URL": "postgres://vault:p%40ss@db.example.com:6543/vaultdb?sslmode=require"},
            BASE)
        self.assertEqual(config["ENGINE"], "django.db.backends.postgresql")
        self.assertEqual((config["NAME"], config["USER"], config["PASSWORD"]),
                         ("vaultdb", "vault", "p@ss"))
        self.assertEqual((config["HOST"], config["PORT"]), ("db.example.com", "6543"))
        self.assertEqual(config["OPTIONS"], {"sslmode": "require"})

    def test_postgres_url_defaults(self):
        config = env.database({"DATABASE_URL": "postgresql://u:p@localhost/db"}, BASE)
        self.assertEqual(config["PORT"], "5432")
        self.assertNotIn("OPTIONS", config)

    def test_sqlite_urls(self):
        relative = env.database({"DATABASE_URL": "sqlite:///data/dev.sqlite3"}, BASE)
        absolute = env.database({"DATABASE_URL": "sqlite:////var/data/dev.sqlite3"}, BASE)
        self.assertEqual(relative["NAME"], BASE / "data/dev.sqlite3")
        self.assertEqual(absolute["NAME"], Path("/var/data/dev.sqlite3"))

    def test_bad_database_urls_are_refused(self):
        for url in ("mysql://u:p@h/db", "postgres:///nohost", "postgres://host"):
            with self.subTest(url=url), self.assertRaises(env.ConfigError):
                env.database({"DATABASE_URL": url}, BASE)

    def test_s3_storage(self):
        config = env.blob_storage({
            "VAULT_STORAGE": "s3", "AWS_STORAGE_BUCKET_NAME": "vault-blobs",
            "AWS_S3_REGION_NAME": "ap-south-1"})
        self.assertEqual(config["BACKEND"], "storages.backends.s3.S3Storage")
        self.assertEqual(config["OPTIONS"]["bucket_name"], "vault-blobs")
        self.assertEqual(config["OPTIONS"]["region_name"], "ap-south-1")
        self.assertIsNone(config["OPTIONS"]["default_acl"])       # never public
        self.assertNotIn("endpoint_url", config["OPTIONS"])

    def test_s3_compatible_endpoint(self):
        config = env.blob_storage({
            "VAULT_STORAGE": "s3", "AWS_STORAGE_BUCKET_NAME": "b",
            "AWS_S3_ENDPOINT_URL": "http://minio:9000", "VAULT_S3_PREFIX": "/vault/"})
        self.assertEqual(config["OPTIONS"]["endpoint_url"], "http://minio:9000")
        self.assertEqual(config["OPTIONS"]["addressing_style"], "path")
        self.assertEqual(config["OPTIONS"]["location"], "vault")

    def test_s3_without_a_bucket_is_refused(self):
        with self.assertRaises(env.ConfigError):
            env.blob_storage({"VAULT_STORAGE": "s3"})
        with self.assertRaises(env.ConfigError):
            env.blob_storage({"VAULT_STORAGE": "ftp"})

    def test_no_credentials_are_read_from_the_environment_into_settings(self):
        """boto3 finds credentials itself (an IAM role); settings never hold them."""
        config = env.blob_storage({
            "VAULT_STORAGE": "s3", "AWS_STORAGE_BUCKET_NAME": "b",
            "AWS_ACCESS_KEY_ID": "AKIAEXAMPLE", "AWS_SECRET_ACCESS_KEY": "hunter2"})
        self.assertNotIn("hunter2", repr(config))
        self.assertNotIn("AKIAEXAMPLE", repr(config))

    def test_flags_integers_and_lists(self):
        self.assertFalse(env.flag({"X": "false"}, "X", True))
        self.assertTrue(env.flag({"X": " Yes "}, "X", False))
        with self.assertRaises(env.ConfigError):
            env.flag({"X": "maybe"}, "X", True)
        self.assertEqual(env.integer({"N": "42"}, "N", 7), 42)
        self.assertEqual(env.integer({}, "N", 7), 7)
        for bad in ("0", "-3", "lots"):
            with self.subTest(bad=bad), self.assertRaises(env.ConfigError):
                env.integer({"N": bad}, "N", 7)
        self.assertEqual(env.words({"H": "a.example.com, b.example.com,"}, "H"),
                         ["a.example.com", "b.example.com"])


class StartupSafetyTests(SimpleTestCase):
    """Settings are read at import, so each case starts a fresh interpreter.

    The probes only import the settings (and, for the console, the URL
    table); they never connect to a database, so no PostgreSQL driver or
    server is needed to run them.
    """

    SETTINGS = ("from django.conf import settings\n"
                "print('RESULT', settings.DEBUG, settings.VAULT_ENABLE_CONSOLE, "
                "settings.DATABASES['default']['ENGINE'].rsplit('.', 1)[-1], "
                "settings.STORAGES['default']['BACKEND'].rsplit('.', 1)[-1])")

    URLS = ("import django; django.setup()\n"
            "from django.urls import resolve, Resolver404\n"
            "resolve('/api/files/')\n"
            "try:\n    resolve('/'); print('RESULT console-on')\n"
            "except Resolver404:\n    print('RESULT console-off')")

    def probe(self, code, **variables):
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith(("DJANGO_", "VAULT_", "DATABASE_", "AWS_"))}
        environment.update(DJANGO_SETTINGS_MODULE="backend.settings", **variables)
        return subprocess.run(
            [sys.executable, "-c", code], cwd=settings.BASE_DIR, env=environment,
            capture_output=True, text=True, timeout=120)

    def result(self, code=None, **variables):
        done = self.probe(code or self.SETTINGS, **variables)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.split("RESULT", 1)[1].split()

    def test_a_fresh_checkout_runs_in_development_mode(self):
        self.assertEqual(self.result(), ["True", "True", "sqlite3", "FileSystemStorage"])

    def test_debug_off_with_the_public_secret_key_refuses_to_start(self):
        done = self.probe(self.SETTINGS, DJANGO_DEBUG="false")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("DJANGO_SECRET_KEY", done.stderr)

    def test_a_deployment_configuration(self):
        result = self.result(
            DJANGO_DEBUG="false", DJANGO_SECRET_KEY="a-private-random-value",
            DJANGO_ALLOWED_HOSTS="vault.example.com",
            DATABASE_URL="postgres://vault:secret@db.internal:5432/vault",
            VAULT_STORAGE="s3", AWS_STORAGE_BUCKET_NAME="vault-blobs")
        # DEBUG off, the console off, PostgreSQL, S3.
        self.assertEqual(result, ["False", "False", "postgresql", "S3Storage"])

    def test_the_console_is_not_served_by_a_deployment(self):
        deployed = dict(DJANGO_DEBUG="false", DJANGO_SECRET_KEY="x" * 50)
        self.assertEqual(self.result(self.URLS), ["console-on"])
        self.assertEqual(self.result(self.URLS, **deployed), ["console-off"])
        self.assertEqual(self.result(self.URLS, VAULT_ENABLE_CONSOLE="true", **deployed),
                         ["console-on"])

    def test_a_nonsense_value_is_reported_by_name(self):
        done = self.probe(self.SETTINGS, VAULT_STORAGE="floppy")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("VAULT_STORAGE", done.stderr)


MARKER = b"CONFIDENTIAL-PAYROLL-LINE"


@needs_s3_tools
class S3BlobStoreTests(VaultAPITestCase):
    """The large-file flow with the blob store in an (imitation) S3 bucket."""

    BUCKET = "vault-test-blobs"

    def setUp(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        fake_credentials = mock.patch.dict(os.environ, {
            "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
            "AWS_DEFAULT_REGION": "us-east-1"})
        fake_credentials.start()
        self.addCleanup(fake_credentials.stop)

        self.s3 = boto3.client("s3", region_name="us-east-1")
        self.s3.create_bucket(Bucket=self.BUCKET)

        storage = env.blob_storage({"VAULT_STORAGE": "s3",
                                    "AWS_STORAGE_BUCKET_NAME": self.BUCKET,
                                    "AWS_S3_REGION_NAME": "us-east-1"})
        override = override_settings(
            STORAGES={**settings.STORAGES, "default": storage},
            VAULT_INLINE_BLOB_BYTES=8 * 1024, VAULT_MAX_PART_BYTES=64 * 1024)
        override.enable()
        self.addCleanup(override.disable)
        for name, value in (("INLINE_LIMIT", 4 * 1024), ("PART_SIZE", 64 * 1024),
                            ("CHUNK_SIZE", 16 * 1024)):
            patcher = mock.patch.object(blob_transfer, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

        super().setUp()
        self.register("alice", "bob", "carol")
        self.content = b"".join(MARKER + b"-%06d\n" % n for n in range(9000))

    def keys(self):
        listing = self.s3.list_objects_v2(Bucket=self.BUCKET)
        return sorted(item["Key"] for item in listing.get("Contents", []))

    def object(self, key):
        return self.s3.get_object(Bucket=self.BUCKET, Key=key)["Body"].read()

    def blob_keys(self):
        return sorted(blobs.file_objects(File.objects.get()))

    def blob_in_bucket(self):
        return b"".join(self.object(key) for key in self.blob_keys())

    def read(self, file_id, username):
        return recipient_client.download(file_id, username, transport=self.transport)

    def test_the_blob_store_really_is_the_bucket(self):
        self.assertEqual(settings.STORAGES["default"]["BACKEND"], "storages.backends.s3.S3Storage")
        self.upload("naive", "note.txt", "alice", ["bob"], b"short")
        self.assertEqual(self.keys(), [File.objects.get().storage_path])
        self.assertEqual(os.listdir(self.media_root), [], "nothing may land on local disk")

    def test_a_large_file_round_trips_through_the_bucket(self):
        response = self.upload("tree", "payroll.bin", "alice", ["bob", "carol"], self.content)
        self.assertEqual(response.status_code, 201, response.data)

        file = File.objects.get()
        self.assertGreater(file.blob_parts, 3)
        self.assertEqual(self.keys(), self.blob_keys(), "nothing else may be left behind")
        stored = self.blob_in_bucket()
        self.assertNotIn(MARKER, stored)
        self.assertEqual(len(stored), file.blob_size)
        self.assertEqual(hashlib.sha256(stored).hexdigest(), file.blob_sha256)

        for reader in ("alice", "bob", "carol"):
            self.assertEqual(self.read("payroll.bin", reader), self.content)
        self.assertEqual(BlobUpload.objects.count(), 0)

    def test_revocation_replaces_the_object_and_deletes_the_old_one(self):
        self.upload("naive", "payroll.bin", "alice", ["bob", "carol"], self.content)
        old_keys, old_object = self.blob_keys(), self.blob_in_bucket()

        with self.captureOnCommitCallbacks(execute=True):
            self.revoke("naive", "payroll.bin", "bob")

        self.assertFalse(set(self.blob_keys()) & set(old_keys))
        self.assertEqual(self.keys(), self.blob_keys(), "the old ciphertext must be deleted")
        self.assertNotEqual(self.blob_in_bucket(), old_object)
        self.assertIsNone(self.read("payroll.bin", "bob"))
        self.assertEqual(self.read("payroll.bin", "carol"), self.content)

    def test_an_abandoned_upload_leaves_nothing_in_the_bucket(self):
        alice = self.api("alice")
        upload_id = alice.post("/api/blobs/", {}, format="json").data["upload_id"]
        for number in range(3):
            part = os.urandom(50_000)
            alice.put(f"/api/blobs/{upload_id}/parts/{number}/", data=part,
                      content_type="application/octet-stream",
                      HTTP_X_CONTENT_SHA256=hashlib.sha256(part).hexdigest())
        self.assertEqual(len(self.keys()), 3)
        self.assertEqual(alice.delete(f"/api/blobs/{upload_id}/").status_code, 204)
        self.assertEqual(self.keys(), [])

    def test_objects_are_private(self):
        self.upload("naive", "note.txt", "alice", [], b"short")
        acl = self.s3.get_object_acl(Bucket=self.BUCKET, Key=File.objects.get().storage_path)
        grantees = [grant["Grantee"].get("URI", "") for grant in acl["Grants"]]
        self.assertFalse(any("AllUsers" in uri or "AuthenticatedUsers" in uri for uri in grantees))

    def test_the_stream_endpoint_serves_from_the_bucket(self):
        self.upload("naive", "payroll.bin", "alice", ["bob"], self.content)
        response = self.api("bob").get("/api/blobs/file/payroll.bin/")
        self.assertEqual(b"".join(response.streaming_content), self.blob_in_bucket())
        self.assertEqual(blobs.read_file(File.objects.get()), self.blob_in_bucket())
