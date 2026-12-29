# DEPLOY.md — running the vault server outside development

This is about the **server**. The clients (`owner_client.py`,
`recipient_client.py`) always run on users' own machines; that is the whole
point of the design, and nothing here changes it. A deployed server holds
ciphertext, wrapped keys and public keys — the same things the development
server holds — just in sturdier places.

| | Development | Deployment |
| --- | --- | --- |
| Ciphertext blobs | `backend/media/` | an S3 bucket |
| Database | SQLite file | PostgreSQL (Amazon RDS) |
| App server | `manage.py runserver` | gunicorn, in a container |
| Configuration | defaults in `settings.py` | environment variables |

**What has and has not been tested.** The server was run here with gunicorn,
PostgreSQL 16 and an S3-compatible store, and driven over HTTP with files up
to 512 MiB (BACKEND.md §12). The automated tests run the storage code against
`moto`, an imitation of S3, and the whole suite passes on PostgreSQL. **Nothing
has been run on real AWS, and the Docker image has not been built** — there was
no AWS account or Docker available where this was written. Treat sections 2
and 3 as a careful plan, and expect to fix small things the first time.

---

## 1. Configuration

Everything is an environment variable, read by `backend/backend/env.py`.
With none set you get development mode. `.env.example` lists them all.

| Variable | Meaning | Default |
| --- | --- | --- |
| `DJANGO_DEBUG` | `false` in any deployment | `true` |
| `DJANGO_SECRET_KEY` | long random string, private. **Required when DEBUG is off** — the server refuses to start with the key that is in the repository | the repository's key |
| `DJANGO_ALLOWED_HOSTS` | hostnames, comma-separated | none |
| `DJANGO_BEHIND_TLS_PROXY` | `true` when a load balancer terminates TLS | `false` |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | e.g. `https://vault.example.com` (admin only) | none |
| `DATABASE_URL` | `postgres://user:pass@host:5432/db?sslmode=require` | SQLite |
| `VAULT_STORAGE` | `local` or `s3` | `local` |
| `AWS_STORAGE_BUCKET_NAME` | the bucket, when `VAULT_STORAGE=s3` | — |
| `AWS_S3_REGION_NAME` | e.g. `ap-south-1` | — |
| `AWS_S3_ENDPOINT_URL` | only for S3-compatible stores (MinIO) | — |
| `VAULT_S3_PREFIX` | optional key prefix inside the bucket | none |
| `VAULT_MAX_PART_BYTES` | largest part of a large upload | 8 MiB |
| `VAULT_MAX_BLOB_BYTES` | largest file | 5 GiB |
| `VAULT_MAX_OPEN_UPLOADS` | unfinished uploads per user | 10 |
| `VAULT_UPLOAD_TTL_HOURS` | age at which `purge_uploads` removes one | 24 |
| `VAULT_ENABLE_CONSOLE` | the demonstration UI | on only when DEBUG is on |

AWS credentials are **not** in this list on purpose. boto3 finds them itself.
On AWS, give the server an IAM role (section 3) and set no keys at all.

Generate a secret key:

```bash
python -c "import secrets; print(secrets.token_urlsafe(64))"
```

---

## 2. Locally, with Docker

`docker-compose.yml` runs the deployed shape on one machine: the API, a
PostgreSQL database, and MinIO standing in for S3.

```bash
cp .env.example .env
# edit .env: set DJANGO_SECRET_KEY to a generated value
docker compose up --build
```

The API is then at `http://127.0.0.1:8000/api/`. Use it with the ordinary
clients from your own shell (not from inside the container — keys belong on
the client side):

```bash
source env/bin/activate
python owner_client.py register alice
python owner_client.py register bob
python owner_client.py upload tree video.mp4 alice ./video.mp4 bob
python recipient_client.py video.mp4 bob ./copy.mp4
```

MinIO's own web page at `http://127.0.0.1:9001` (minioadmin / minioadmin)
shows the bucket: you will find `large/<id>/000000.part …` objects, and no
readable content in any of them.

The first build may take several minutes: on machines `umbral-pre` publishes
no wheel for, the image compiles it and installs Rust to do so.

### Without Docker

The same thing by hand, if you have PostgreSQL running:

```bash
pip install -r requirements.txt -r requirements-deploy.txt
export DJANGO_DEBUG=false
export DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')"
export DJANGO_ALLOWED_HOSTS=127.0.0.1,localhost
export DATABASE_URL=postgres://vault:vault@127.0.0.1:5432/vault
cd backend
python manage.py migrate
python manage.py collectstatic --noinput
gunicorn backend.wsgi:application --bind 127.0.0.1:8000 --workers 3 --timeout 120
```

Leave `VAULT_STORAGE` unset to keep blobs on local disk while trying
PostgreSQL alone.

---

## 3. On AWS

The mapping, and the settings that matter for *this* system's security.

### S3 bucket (ciphertext)

* **Block all public access.** Objects are written with no public ACL, and
  the server never hands out a public URL.
* **Keep versioning OFF** (or add a lifecycle rule that expires non-current
  versions immediately). This one is specific to this project: revocation in
  the naive, tree and ABE mechanisms *deletes the old ciphertext*, because it
  is what the revoked user's old key still opens. With versioning on, S3
  quietly keeps it.
* Server-side encryption (SSE-S3) can stay on; it costs nothing and is
  unrelated — the contents are already encrypted by the clients with keys AWS
  never sees.
* Add a lifecycle rule to abort incomplete multipart uploads after a day.

### IAM role for the server

Attach to the ECS task or EC2 instance; no access keys in the environment.
The server needs only these, on only its bucket:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::YOUR-BUCKET/*"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::YOUR-BUCKET"
    }
  ]
}
```

### RDS (PostgreSQL)

* PostgreSQL 16, in private subnets, reachable only from the server's
  security group.
* `DATABASE_URL=postgres://USER:PASSWORD@HOST:5432/DB?sslmode=require`.
  Keep the URL in Secrets Manager or SSM Parameter Store, not in the image.
* What is in it: public keys, wrapped keys, capsules, kfrags, metadata, token
  hashes. No private key and no plaintext — a stolen database dump still
  opens no file. (It does reveal who shares what with whom.)

### The server

* Build the image from the `Dockerfile` and push it to ECR; run it on ECS
  Fargate, or on an EC2 instance with Docker.
* Put an Application Load Balancer in front with an HTTPS listener and set
  `DJANGO_BEHIND_TLS_PROXY=true`. **Do not serve the API over plain HTTP**:
  login tokens travel in a header.
* Health check path: `/api/users/` (open, cheap, returns 200).
* The container's start command runs `migrate` on every start. With more than
  one container, run migrations as a separate one-off task instead.
* Schedule `python manage.py purge_uploads` daily (an ECS scheduled task or
  cron) to remove abandoned large uploads.
* Load balancer idle timeout: at least 120 seconds, to match gunicorn's, so a
  slow 8 MiB part is not cut off.

### What deploying does and does not change about trust

It changes where the untrusted server runs, not what it can do. AWS, and
anyone who compromises the account, can read every stored byte and still open
no file: no private key is there to find. What they *can* do is what the
design already assumes an untrusted server can do — delete data, refuse
service, see sizes and who shares with whom, and (for PRE) keep a kfrag they
were told to delete. BACKEND.md §5c and §7 cover those.

---

## 4. Checklist before calling it deployed

- [ ] `DJANGO_DEBUG=false` and a private `DJANGO_SECRET_KEY`
- [ ] HTTPS only; `DJANGO_BEHIND_TLS_PROXY=true`
- [ ] `DJANGO_ALLOWED_HOSTS` is the real hostname
- [ ] Bucket: public access blocked, **versioning off**
- [ ] Server uses an IAM role, no access keys in the environment
- [ ] Database not reachable from the internet; `sslmode=require`
- [ ] `purge_uploads` scheduled
- [ ] The console is off (`/` returns 404)
- [ ] `python manage.py check --deploy` reviewed
- [ ] A real upload → read → revoke → read run against it, from a client machine
