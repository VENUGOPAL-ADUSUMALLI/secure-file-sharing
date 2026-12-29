# The vault SERVER.  Clients (owner_client.py, recipient_client.py) run on
# users' own machines and are not part of this image's job.
#
# Python 3.11: umbral-pre (proxy re-encryption) does not support newer versions.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# A Rust toolchain is needed only if pip has to compile umbral-pre, which
# happens on platforms it publishes no wheel for (e.g. linux/arm64).  It is
# installed, used and removed in the same layer so it does not stay in the image.
COPY requirements.txt requirements-deploy.txt /app/
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends build-essential curl; \
    if ! pip install --no-cache-dir --only-binary=umbral-pre \
            -r /app/requirements.txt -r /app/requirements-deploy.txt; then \
        curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal; \
        PATH="/root/.cargo/bin:$PATH" pip install --no-cache-dir \
            -r /app/requirements.txt -r /app/requirements-deploy.txt; \
        rm -rf /root/.cargo /root/.rustup; \
    fi; \
    apt-get purge -y build-essential curl; \
    apt-get autoremove -y; \
    rm -rf /var/lib/apt/lists/*

# The server imports the shared modules at the repository root (pre_sharing,
# abe_policy, lkh_topology, auth_protocol), so the whole checkout is copied.
# .dockerignore keeps keys, the local database and local blobs out.
COPY . /app
WORKDIR /app/backend

# Do not run as root.
RUN useradd --system --home /app --shell /usr/sbin/nologin vault \
    && mkdir -p /app/backend/media /app/backend/staticfiles \
    && chown -R vault /app/backend/media /app/backend/staticfiles
USER vault

EXPOSE 8000

# Apply migrations, gather the admin's static files, then serve.
# --timeout 120: one part of a large upload (up to 8 MiB) must fit in it on a
# slow link.
CMD ["sh", "-c", "python manage.py migrate --noinput && python manage.py collectstatic --noinput && exec gunicorn backend.wsgi:application --bind 0.0.0.0:8000 --workers ${WEB_CONCURRENCY:-3} --timeout 120 --access-logfile -"]
