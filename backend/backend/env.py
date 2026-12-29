"""
Read deployment configuration from environment variables.

settings.py calls these.  With NO variables set, every function returns the
development default -- SQLite, blobs on local disk, DEBUG on -- so a fresh
checkout runs exactly as before.  A deployment changes behaviour by setting
variables, never by editing code.  The full list is in .env.example and
DEPLOY.md.

Kept free of Django imports so it can be unit-tested on its own.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit


class ConfigError(Exception):
    """An environment variable holds a value that cannot be used."""


_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


def flag(env: dict, name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ConfigError(f"{name} must be true or false, not '{raw}'")


def integer(env: dict, name: str, default: int, minimum: int = 1) -> int:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, not '{raw}'") from None
    if value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}")
    return value


def words(env: dict, name: str, default: list[str] | None = None) -> list[str]:
    """A comma-separated list: "a.example.com, b.example.com"."""
    raw = env.get(name)
    if raw is None:
        return list(default or [])
    return [item.strip() for item in raw.split(",") if item.strip()]


def database(env: dict, base_dir: Path) -> dict:
    """Django's DATABASES['default'] from DATABASE_URL.

        (unset)                                      SQLite at backend/db.sqlite3
        sqlite:///absolute/or/relative/path.sqlite3
        postgres://user:password@host:5432/dbname?sslmode=require

    `postgresql://` is accepted too.  Query parameters become connection
    OPTIONS, which is how `sslmode=require` reaches RDS.
    """
    url = (env.get("DATABASE_URL") or "").strip()
    if not url:
        return {"ENGINE": "django.db.backends.sqlite3", "NAME": Path(base_dir) / "db.sqlite3"}

    parts = urlsplit(url)
    if parts.scheme == "sqlite":
        path = unquote(parts.path)
        # sqlite:///relative.db -> "/relative.db"; sqlite:////abs.db -> "//abs.db"
        name = Path(path[1:]) if path.startswith("//") else Path(base_dir) / path.lstrip("/")
        return {"ENGINE": "django.db.backends.sqlite3", "NAME": name}

    if parts.scheme in ("postgres", "postgresql"):
        name = unquote(parts.path.lstrip("/"))
        if not parts.hostname or not name:
            raise ConfigError("DATABASE_URL needs a host and a database name")
        config = {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": name,
            "USER": unquote(parts.username or ""),
            "PASSWORD": unquote(parts.password or ""),
            "HOST": parts.hostname,
            "PORT": str(parts.port or 5432),
            # Reuse connections between requests instead of reconnecting.
            "CONN_MAX_AGE": 60,
        }
        options = dict(parse_qsl(parts.query))
        if options:
            config["OPTIONS"] = options
        return config

    raise ConfigError(f"DATABASE_URL scheme '{parts.scheme}' is not supported "
                      f"(use sqlite or postgres)")


def blob_storage(env: dict) -> dict:
    """Django's STORAGES['default']: where ciphertext blobs live.

        VAULT_STORAGE=local  (default)   files under MEDIA_ROOT
        VAULT_STORAGE=s3                 an S3 bucket (needs django-storages)

    For S3 the bucket comes from AWS_STORAGE_BUCKET_NAME.  Credentials are NOT
    read here: boto3 finds them itself -- an IAM role on EC2/ECS in a real
    deployment, or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY for local testing.
    AWS_S3_ENDPOINT_URL points at an S3-compatible store such as MinIO.
    """
    kind = (env.get("VAULT_STORAGE") or "local").strip().lower()
    if kind == "local":
        # No explicit location: FileSystemStorage then follows MEDIA_ROOT,
        # including when a test overrides it.
        return {"BACKEND": "django.core.files.storage.FileSystemStorage"}
    if kind == "s3":
        bucket = (env.get("AWS_STORAGE_BUCKET_NAME") or "").strip()
        if not bucket:
            raise ConfigError("VAULT_STORAGE=s3 needs AWS_STORAGE_BUCKET_NAME")
        options = {
            "bucket_name": bucket,
            # Blobs are private: never a public ACL, never a public URL.
            "default_acl": None,
            "querystring_auth": True,
            # Every blob gets a fresh random name, so nothing is overwritten by
            # accident; and a part re-sent after a failure must replace itself.
            "file_overwrite": True,
            # If the library does buffer an object, spill to disk past 8 MiB
            # instead of holding it in memory.  (Large blobs do not take that
            # path at all: vault/blobs.py streams them.)
            "max_memory_size": 8 * 1024 * 1024,
        }
        region = (env.get("AWS_S3_REGION_NAME") or env.get("AWS_DEFAULT_REGION") or "").strip()
        if region:
            options["region_name"] = region
        endpoint = (env.get("AWS_S3_ENDPOINT_URL") or "").strip()
        if endpoint:
            options["endpoint_url"] = endpoint
            options["addressing_style"] = "path"      # what MinIO expects
        prefix = (env.get("VAULT_S3_PREFIX") or "").strip().strip("/")
        if prefix:
            options["location"] = prefix
        return {"BACKEND": "storages.backends.s3.S3Storage", "OPTIONS": options}
    raise ConfigError(f"VAULT_STORAGE must be 'local' or 's3', not '{kind}'")
