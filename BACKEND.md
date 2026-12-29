# BACKEND.md — an E2EE file vault comparing four ways to revoke access

A Django + DRF backend, and the client scripts that talk to it, for one
question: **when someone is removed from a shared file, what does it cost?**
Four mechanisms answer it differently, and all four run against the same
server through the same client code:

| # | Mechanism | Module | Revoking one person costs |
| - | --------- | ------ | ------------------------- |
| 1 | Naive re-encryption | `naive_revocation.py` | one RSA wrap per remaining member — O(n) |
| 2 | Key tree (LKH) | `lkh_tree.py` | at most two AES encryptions per tree level — O(log n) |
| 3 | Proxy re-encryption | `pre_sharing.py` | deleting a kfrag at each proxy — O(1), no cryptography |
| 4 | Attribute-based encryption | `abe_sharing.py` | one key per other holder of the attribute, one re-seal per file using it |

Two rules hold for every mechanism, and most of this document is about how
they are kept and tested:

* **The server never sees plaintext and never runs encryption.** Files are
  encrypted, keys wrapped and revocations computed by the client scripts; the
  server validates and stores ciphertext.
* **The server holds no usable key.** Users' private keys live on their own
  devices; everything the database stores is public or encrypted under a key
  the server does not have.

Sections 9 and 10 describe the key tree and ABE; section 7 covers proxy
re-encryption including the T-of-N proxy split; section 11 puts the four side
by side; section 12 covers large files and deployment; section 13 has the
measurements.

---

## 1. Layout

```
study-project/
├── file_crypto.py            # UNCHANGED  AES-256-GCM, one shot (now used for keys, not files)
├── chunked_crypto.py         # NEW  encrypts a FILE of any size in chunks (section 12)
├── blob_transfer.py          # NEW  sends/fetches a file's ciphertext, in parts when large
├── test_chunked_crypto.py    # NEW  unit tests for chunked_crypto
├── users.py                  # UNCHANGED  RSA-OAEP key wrapping
├── naive_revocation.py       # UNCHANGED  the original in-memory model of mechanism 1; the
│                             #   client now does the same steps itself, streamed (section 12)
│
├── lkh_tree.py               # NEW  mechanism 2: a real key tree (any size, any member)
├── lkh_topology.py           # NEW  the tree's SHAPE only -- shared with the server
├── test_lkh_tree.py          # NEW  unit tests for it (python -m unittest)
│
├── pre_sharing.py            # NEW  mechanism 3: proxy re-encryption (Umbral)
├── test_pre_sharing.py       # NEW  unit tests for it (python -m unittest)
│
├── abe_sharing.py            # NEW  mechanism 4: attribute-based encryption (needs charm-crypto)
├── abe_policy.py             # NEW  attribute names and policies only -- shared with the server
├── test_abe_sharing.py       # NEW  unit tests for it (skipped without charm-crypto)
│
├── client_keystore.py        # NEW  where a user's OWN private keys live: a file
│                             #      on their device. The server has no copy.
├── auth_protocol.py          # NEW  the signed-challenge login, shared by the
│                             #      client (sign) and the server (verify)
├── owner_client.py           # NEW  the owner's LOCAL app: registers, uploads,
│                             #      shares, revokes -- all crypto runs client-side
├── recipient_client.py       # NEW  a recipient's LOCAL app: reads a file by
│                             #      decrypting it client-side
├── pre_recipient_client.py   # NEW  same, for PRE files: combines the server's
│                             #      cfrag with its own Umbral key, locally
│
└── backend/                  # NEW  Django project
    ├── manage.py
    ├── backend/settings.py   # puts the repo root on sys.path, media/, DRF config
    ├── backend/env.py        # reads deployment config from environment variables
    ├── backend/urls.py       # mounts the vault app under /api/
    ├── media/                # encrypted blobs on disk in development (S3 in a
    │                         #   deployment), gitignored
    ├── db.sqlite3            # metadata, wrapped keys, PUBLIC keys -- gitignored
    │                         #   (PostgreSQL in a deployment)
    └── vault/                # the one app
        ├── models.py         # File, WrappedKey, UserAccount, TreeState,
        │                     #   PREFile, PREGrant
        ├── services.py       # the ONLY place that calls the crypto modules
        ├── blobs.py          # the blob store: local disk or S3; large uploads
        ├── serializers.py    # request validation
        ├── views.py          # HTTP layer, no crypto
        ├── urls.py
        │   └── tests/        # end-to-end API tests
        └── console/          # NEW  the demonstration console UI (see section 8)
            ├── views.py      #   page logic; contains no cryptography
            ├── transport.py  #   drives the real client scripts in-process
            ├── tests.py      #   view-level tests, incl. the banner invariant
            └── templates/console/
```

Where things are stored:

| Thing                    | Where                                   |
| ------------------------ | --------------------------------------- |
| Ciphertext blobs, small  | `backend/media/<mechanism>/<uuid>.bin` (one object) |
| Ciphertext blobs, large  | `backend/media/large/<upload id>/000000.part …` (the parts they arrived in) |
| Large uploads in progress | SQLite, `vault_blobupload`             |
| Wrapped DEKs             | SQLite, `vault_wrappedkey`              |
| File metadata            | SQLite, `vault_file`                    |
| Users + their PUBLIC keys | SQLite, `vault_useraccount`            |
| Users' PRIVATE keys      | **not on the server** — `~/.vault-keys/<user>.json` on each user's device |
| Login nonces / token hashes | SQLite, `vault_loginchallenge` / `vault_authtoken` |
| Per-file key tree (every key in it encrypted) | SQLite, `vault_treestate` |
| Per-file PRE capsule + its T-of-N split | SQLite, `vault_prefile` |
| PRE kfrags (one per recipient per proxy) | SQLite, `vault_pregrant` |
| ABE public parameters + attribute table | SQLite, `vault_abeauthority` |
| ABE user keys (sealed for each user) | SQLite, `vault_abegrant` |
| Per-file ABE policy + sealed DEK | SQLite, `vault_abefile` |
| ABE master keys          | **not on the server** — `~/.vault-keys/<owner>.abe` on the owner's device |

"`backend/media/`" and "SQLite" are the development defaults. A deployment
points the same code at an S3 bucket and PostgreSQL with environment
variables and no code change — see section 12 and `DEPLOY.md`.

---

## 2. Setup and run

> **See [SETUP.md](SETUP.md) for verified copy-paste commands from a fresh shell.**
>
> **Requires Python 3.11 and a Rust toolchain.** `umbral-pre` compiles against
> `pyo3 0.18` (CPython ≤ 3.11) and ships no macOS arm64 wheel, so on Apple
> Silicon it is built from source. Django is pinned to 5.2 LTS for the same
> reason — Django 6.x requires Python ≥ 3.12. See §7.

```bash
# one-time, if not already present
brew install python@3.11
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

cd /Users/venugopal/Documents/study-project
python3.11 -m venv env
source env/bin/activate
pip install -r requirements.txt      # builds umbral-pre (~30s)

cd backend
python manage.py migrate          # creates db.sqlite3 and the vault tables
python manage.py runserver 8000   # http://127.0.0.1:8000/api/
```

The client scripts run from the repo root against a live server. They are the
*real* upload, share, read and revoke paths; the server never sees plaintext
through them:

```bash
python owner_client.py register <username>                      # keys made HERE
python owner_client.py upload <mechanism> <file_id> <owner> <path> [recipients]
python owner_client.py share  <file_id> <owner> <recipient>     # naive and pre
python owner_client.py revoke <file_id> <owner> <user-to-revoke>
python recipient_client.py <file_id> <username>                 # read (naive, tree)
python pre_recipient_client.py <file_id> <username>             # read (pre)
```

Every script acts as a user by **logging in** with that user's key from this
machine's keystore (`~/.vault-keys/` by default). To play several people on one
machine, register them all here; to simulate separate devices, give each one
its own keystore directory:

```bash
VAULT_KEYSTORE_DIR=/tmp/alice-laptop python owner_client.py register alice
VAULT_KEYSTORE_DIR=/tmp/bob-phone    python owner_client.py register bob
VAULT_KEYSTORE_DIR=/tmp/bob-phone    python recipient_client.py report.pdf bob
```

A device that does not hold a user's key cannot act as them — not by naming
them in a request, and not through the console.

**Upgrading a database from before this change:** `python manage.py migrate`
keeps existing accounts as key-directory entries but drops their private keys,
so nobody can decrypt as them any more. On a development machine the simplest
thing is to delete `backend/db.sqlite3` and `backend/media/`, migrate, and
register the users again from a client.

Optional, to browse the tables in the Django admin:

```bash
python manage.py createsuperuser  # then visit /admin/
```

## 3. Run the tests

```bash
# unit tests for the mechanisms on their own (no Django, no HTTP)
python -m unittest test_pre_sharing -v     # 17  proxy re-encryption
python -m unittest test_lkh_tree -v        # 32  key tree
python -m unittest test_abe_sharing -v     # 22  ABE (15 skipped without charm-crypto)
python -m unittest test_chunked_crypto -v  # 26  chunked file encryption

cd backend
python manage.py test                  # 423: vault (360) + console (63)
python manage.py test vault.tests.test_auth              # keys on the client + login (41)
python manage.py test vault.tests.test_naive_api         # 46
python manage.py test vault.tests.test_key_tree_api      # 61
python manage.py test vault.tests.test_pre_api           # 43
python manage.py test vault.tests.test_pre_threshold_api # 35  T-of-N proxies
python manage.py test vault.tests.test_abe_api           # 46  (45 skipped without charm-crypto)
python manage.py test vault.tests.test_large_files       # 55  large files, upload sessions
python manage.py test vault.tests.test_deployment        # 21  env config, S3 (6 skipped
                                                         #     without boto3/django-storages/moto)
python manage.py test vault.tests.test_directory         # 12  batched key lookup, file metadata
python manage.py test vault -v 2       # per-test names
```

Without `charm-crypto` installed (see SETUP.md) the ABE tests are **skipped**,
not failed, and so are the S3 tests without the deployment packages
(`requirements-deploy.txt` plus `requirements-test.txt`): a plain
`pip install -r requirements.txt` environment reports **56 skipped** (50 ABE,
6 S3) and everything else passes, because nothing else imports them. With
everything installed all 423 run.

Tests use `rest_framework.test.APIClient`, run against a throwaway test
database, and point `MEDIA_ROOT` at a temp directory that is deleted afterwards,
so nothing leaks into `backend/media/`. Each test also gets its own throwaway
client keystore — the simulated users' devices — and every user in a test is
registered, and logs in, through the real client code. Every upload, share, revocation and
read drives `owner_client.py` / `recipient_client.py` through a transport
backed by that same `APIClient`, so the shipped client code is what runs --
and every request it makes is recorded, which is what lets the tests search
the wire for plaintext.

The original modules `print()` a lot, so their output is interleaved with the
runner's. To see just the result:

```bash
python manage.py test vault 2>&1 | grep -vE '^\[(access|upload|revoke)'
```

---

## 4. API

**Open endpoints** (no login):

| Method | Path                                    | What it does                       |
| ------ | --------------------------------------- | ---------------------------------- |
| POST   | `/api/users/`                           | register a username with its **public** keys (`public_key_pem`, `umbral_public_key_b64`) |
| GET    | `/api/users/`                           | list usernames                     |
| GET    | `/api/users/<name>/public-key/`         | the public key directory           |
| POST   | `/api/users/public-keys/`               | the same for many users at once (`usernames`) — one request for a whole group |
| POST   | `/api/auth/challenge/`                  | login step 1: a nonce to sign      |
| POST   | `/api/auth/token/`                      | login step 2: signed nonce → token |

**Everything else requires `Authorization: Token <token>`.** The server takes
the caller's identity from the token. There is no `owner` field and no
`?as_user=` parameter anywhere — a request cannot claim to be someone
(DRF drops unknown fields, so a stale `owner` is simply ignored).

| Method | Path                                    | What it does                       |
| ------ | --------------------------------------- | ---------------------------------- |
| GET    | `/api/files/`                           | file metadata                      |
| GET    | `/api/files/<file_id>/`                 | the same for one file — what a client asks before acting on a file it knows only by name |

**Upload and share — the real path** (computed by `owner_client.py`, see §5):

| Method | Path                    | Body (all produced on the owner's machine)                  | Server-side crypto |
| ------ | ----------------------- | ----------------------------------------------------------- | ------------------ |
| POST   | `/api/naive/upload/`    | `blob_b64`\*, `wrapped_keys` (one per recipient)            | none |
| POST   | `/api/naive/share/`     | `wrapped_key_b64` (the same DEK, for one more public key)   | none |
| POST   | `/api/tree/upload/`     | `blob_b64` + a key tree of ciphertexts: `height`, `members`, `versions`, `links`, `leaf_wraps`, `wrapped_dek_b64`, `manager_secret_b64` | none |
| POST   | `/api/tree/share/`      | the newcomer's `leaf`, `leaf_wrap_b64` and the few `links` that connect it | none |
| POST   | `/api/pre/upload/`      | `blob_b64`, `capsule_b64`, `dek_ciphertext_b64`, `owner_public_key_b64` | none |
| POST   | `/api/pre/share/`       | `kfrag_b64`                                                 | signature check with **public** keys |
| POST   | `/api/pre/revoke/`      | a username                                                  | **none — it is a DELETE** |
| POST   | `/api/pre/proxy/<n>/kfrag/` | T-of-N: proxy *n*'s fragment, `kfrag_b64`               | signature check with **public** keys |
| POST   | `/api/pre/proxy/<n>/revoke/` | T-of-N: a username                                     | **none — it is a DELETE** |
| GET    | `/api/pre/proxy/<n>/cfrag/<file_id>/` | T-of-N: proxy *n* re-encrypts for the caller  | the proxy step (public keys only) |
| POST   | `/api/abe/authority/`   | `public_params_b64`                                         | none |
| POST   | `/api/abe/grant/`       | `attributes`, `key_wrap_b64` (a user's ABE key, sealed for them) | none |
| POST   | `/api/abe/upload/`      | `blob_b64`, `policy`, `sealed_dek_b64` — **no recipients**  | none |
| POST   | `/api/abe/commit-revoke/` | new sealed keys for the other holders, re-encrypted files | none |

None of these accepts a file to encrypt. The old multipart `file` upload is
gone: posting one now gets a 400.

\* Wherever a request carries a file's ciphertext it is **either** `blob_b64`
(the ciphertext itself, for small files) **or** `blob_upload` (the id of an
upload session it was sent to beforehand, for large ones). The `/file/`
endpoints answer the same way round: `blob_b64` holds the ciphertext when it
is small and is `null` when it is large, in which case the client streams it.

**Large files — ciphertext in parts** (run by `blob_transfer.py`, see §12):

| Method | Path                                | What it does                               | Server-side crypto |
| ------ | ----------------------------------- | ------------------------------------------ | ------------------ |
| POST   | `/api/blobs/`                       | open an upload session (yours alone)       | none |
| PUT    | `/api/blobs/<id>/parts/<n>/`        | part *n* of the ciphertext, raw bytes, with its SHA-256 in `X-Content-SHA256` | none (a checksum) |
| POST   | `/api/blobs/<id>/complete/`         | `parts`, `size`, `sha256` — confirm every part arrived | none |
| DELETE | `/api/blobs/<id>/`                  | abandon the session                        | none |
| GET    | `/api/blobs/file/<file_id>/`        | stream a file's **ciphertext** to a caller the mechanism allows | none |

**Revocation — the real path** (two steps, run by `owner_client.py`):

| Method | Path                                          | What it does                          |
| ------ | --------------------------------------------- | ------------------------------------- |
| GET    | `/api/<mechanism>/file/<file_id>/`            | returns ciphertext + *the caller's own* wrapped key. Read-only. |
| POST   | `/api/<mechanism>/commit-revoke/`             | stores the result the owner computed locally. **Runs no crypto.** |

**Reading a file — the real path** (`recipient_client.py`):

| Method | Path                                          | What it does                          |
| ------ | --------------------------------------------- | ------------------------------------- |
| GET    | `/api/<mechanism>/file/<file_id>/`            | the *same* read-only endpoint. Returns ciphertext + the caller's own wrapped key (for `pre`, a freshly computed **cfrag**). The client decrypts locally. |

**There are no demo shortcuts any more.** The `/api/<mechanism>/demo-revoke-shortcut/`
and `/demo-download-shortcut/` endpoints made the server decrypt a file with a
user's private key. The server no longer has anyone's private key, so they were
removed rather than kept as a labelled exception (see §5b).

Two things decide access, and both must agree. The **token** decides whose
key material the server will hand out — only the caller's own. The **crypto**
decides whether that material is any use: a user who cannot unwrap the DEK gets
`None` from `recipient_client.download()` (or **403** from the fetch endpoint,
when the server holds no key for them at all).

### Naive walkthrough

```bash
B=http://127.0.0.1:8000/api

# Register: keypairs are generated on THIS machine; only public keys are sent.
for u in Alice Bob Carol Dave; do
  python ../owner_client.py register $u
done

echo "Quarterly financial report - confidential." > report.txt

# Upload -- encryption happens on the OWNER'S machine:
python ../owner_client.py upload naive report.pdf Alice report.txt Alice,Bob,Carol

# Read it -- decryption happens on the RECIPIENT'S machine:
python ../recipient_client.py report.pdf Bob      # prints the plaintext locally

# Share with one more person later -- one unwrap + one wrap, nothing re-encrypted:
python ../owner_client.py share report.pdf Alice Dave
python ../recipient_client.py report.pdf Dave     # readable

# Revoke Bob -- re-encryption happens on the OWNER'S machine:
python ../owner_client.py revoke report.pdf Alice Bob

python ../recipient_client.py report.pdf Bob      # DENIED (exit 1)
python ../recipient_client.py report.pdf Alice    # still readable
```

No script ever sends plaintext to the server, and the server never returns
any. Watch `runserver`'s log while you run them: you will see only
`GET /api/users/*/public-key/`, `POST /api/naive/upload/`,
`GET /api/naive/file/...`, `POST /api/naive/share/` and one
`POST /api/naive/commit-revoke/`.

### Tree walkthrough

Any registered users, in any number. The tree is sized to fit and grows a level
when it is full.

```bash
for u in alice bob carol dave erin; do python ../owner_client.py register $u; done

python ../owner_client.py upload tree tree.pdf alice report.txt bob,carol,dave

python ../recipient_client.py tree.pdf carol      # readable
python ../owner_client.py revoke tree.pdf alice carol   # ANY member, not just bob
python ../recipient_client.py tree.pdf carol      # DENIED
python ../recipient_client.py tree.pdf dave       # still readable

python ../owner_client.py share tree.pdf alice erin     # joins a free leaf; nothing re-encrypted
python ../recipient_client.py tree.pdf erin       # readable
```

The revoke prints how many key encryptions it took — at most two per level of
the tree, plus one to wrap the new DEK. See §9.

---

### PRE walkthrough

Every account has an Umbral keypair alongside its RSA one (the four users below
were registered in the tree walkthrough). Sharing is a separate, additive step
— that is the point.

```bash

# Upload: the DEK is sealed under alice's own key, on alice's machine.
python ../owner_client.py upload pre pre.pdf alice report.txt

# Share: one kfrag each, minted on alice's machine. The file is NOT re-encrypted.
for u in bob carol dave; do
  python ../owner_client.py share pre.pdf alice $u
done

python ../pre_recipient_client.py pre.pdf bob      # reads it, decrypting locally

# Revoke: deletes one row. Nothing is re-encrypted.
python ../owner_client.py revoke pre.pdf alice bob
# (that is one authenticated request with no crypto on either side:
#  POST /api/pre/revoke/  {"file_id":"pre.pdf","revoke":"bob"}  as alice)

# The same file split across three proxies, any two of which suffice:
python ../owner_client.py upload pre safe.pdf alice report.txt bob,carol 2of3
python ../pre_recipient_client.py safe.pdf bob     # collects cfrags from 2 proxies
python ../owner_client.py revoke safe.pdf alice bob   # one delete request per proxy

python ../pre_recipient_client.py pre.pdf bob      # DENIED
python ../pre_recipient_client.py pre.pdf carol    # still readable
```

Check the claim yourself — the ciphertext on disk is byte-identical across the
revocation:

```bash
shasum -a 256 backend/media/pre/*.bin    # before and after: the same hash
```

---

### ABE walkthrough

Needs `charm-crypto` (SETUP.md). A file is shared with a **policy**, not with
people; people are given **attributes**.

```bash
python ../owner_client.py abe-grant alice bob finance,manager
python ../owner_client.py abe-grant alice carol finance

python ../owner_client.py abe-upload plan.pdf alice report.txt "finance and manager"
python ../recipient_client.py plan.pdf bob        # readable: finance AND manager
python ../recipient_client.py plan.pdf carol      # DENIED: finance only

# Give carol the missing attribute. The file is not touched -- and she can now
# read EVERY file whose policy she satisfies, not just this one.
python ../owner_client.py abe-grant alice carol manager
python ../recipient_client.py plan.pdf carol      # readable

# Revoke: the attribute moves to a new version.
python ../owner_client.py abe-revoke alice bob finance
python ../recipient_client.py plan.pdf bob        # DENIED
python ../recipient_client.py plan.pdf carol      # still readable (she was reissued a key)
```

`upload abe` / `share` / `revoke` also work, with one "readers" attribute per
file, so ABE can be driven like the other three. See §10.

---

## 5. Design notes worth reading before the walkthrough

These are the four places where wrapping the existing code in a server needed a
deliberate decision.

### The revocation protocol (read this first)

The naive, tree and ABE revocations all need the **plaintext** in order to
re-encrypt under a new key. Where that decryption happens is the whole design
question, and this backend answers it client-side:

```
OWNER'S MACHINE (owner_client.py)                 SERVER
─────────────────────────────────                 ──────
                              1. GET /api/<mech>/file/<id>/   (logged in as the owner)
                              ◄───────  ciphertext + the owner's OWN wrapped key
unwrap own DEK
decrypt locally
                              2. GET /api/users/<name>/public-key/
                              ◄───────  public keys of who keeps access
new DEK, re-encrypt,
re-wrap  (RSA wraps /
          lkh_tree.revoke run HERE)
                              3. POST /api/<mech>/commit-revoke/
                              ───────►  new ciphertext + new wrapped keys
                                        server stores them. No crypto runs.
```

**Plaintext never crosses the network.** Step 3's request body has an exact
field whitelist (`file_id`, `revoked`, `blob_b64`, and the wrapped
keys) — there is no field through which plaintext *could* be sent, and the
service function it calls performs no decryption. `commit-revoke` does not call
any revocation code; it validates that the submitted recipient set
is exactly "who had access, minus the revoked user", checks the ciphertext
actually changed, and writes the bytes down.

The old `content_b64` parameter is **gone**. Sending plaintext to the server —
even as "the client supplied it" — was the problem, not the fix.

### The upload and share protocol

Upload used to be the exception: the server was handed the file and encrypted
it. It no longer is. `owner_client.py` runs each mechanism's existing upload
code locally and posts the result, exactly as it already did for revocation:

```
OWNER'S MACHINE (owner_client.py)                 SERVER
─────────────────────────────────                 ──────
                              1. GET /api/users/<name>/public-key/
                              ◄───────  public keys of the recipients
new DEK, encrypt the file,
wrap / seal the DEK
(chunked_crypto, RSA wraps, lkh_tree,
 encrypt_dek_for_owner, seal_dek run HERE)
                              2. POST /api/<mech>/upload/
                              ───────►  ciphertext + wrapped keys / capsule
                                        server stores them. No crypto runs.
```

Sharing after upload follows the same shape and re-encrypts nothing:

| Mechanism | What the owner computes locally | What is sent | Cost |
| --------- | ------------------------------- | ------------ | ---- |
| naive | unwrap own DEK, wrap it under the newcomer's public key | one wrapped key | 1 unwrap + 1 wrap |
| tree  | put the newcomer at a free leaf; wrap that leaf's key for them; connect it | one wrapped leaf key + about one link | 1 RSA wrap + ~1 AES encryption |
| PRE   | mint kfrags with the owner's Umbral secret key | one kfrag per proxy | 1 kfrag generation |
| ABE   | issue the newcomer an attribute key with the master key | one sealed key | 1 key issuance — **for every file they then qualify for** |

The server's upload and share handlers (`services.*_store_*`) validate and
write down what they are given. `vault/services.py` no longer imports
`encrypt_file`, `generate_dek`, `chunked_crypto`, the key tree or the ABE
scheme at all, and tests replay client-built requests with every key loader and cipher
patched to raise (§6).

Two integrity checks run server-side on PRE requests, both with public data
only: an upload's `owner_public_key` must be the one registered for the owner,
and a shared kfrag's signature must verify as a delegation from the file's
owner to the named recipient. A kfrag minted by someone else, or for someone
else, is rejected.

### a) Private keys live on the client — the server has none

This used to be the project's one acknowledged simulation: `POST /api/users/`
generated each user's keypairs **on the server** and stored the private keys in
`UserAccount`, and the client scripts read them back out. That is gone.

* `client_keystore.py` generates a user's RSA and Umbral keypairs on their own
  machine and writes the private halves to `~/.vault-keys/<user>.json` (mode
  0600).
* `POST /api/users/` receives the two **public** keys. `UserAccount` has no
  private-key column; a migration dropped them. A private key sent to the
  registration endpoint by mistake is refused.
* The client scripts import nothing from the Django backend. They are separate
  programs that reach the server only over HTTP.

So the property is now true of the server **at rest**, not only of the wire:

| | Before | Now |
| --- | --- | --- |
| Server receives plaintext | no (since client-side upload) | no |
| Server database can decrypt a naive file | **yes** — it held every RSA private key | **no** |
| Server database can decrypt a PRE file | **yes** — it held every Umbral secret key | **no** |
| Server database can decrypt a tree file | **yes** — it held the branch keys in the clear | **no** — see §9 |
| Server database can decrypt an ABE file | — | **no** — see §10 |

`test_the_database_holds_no_private_key_after_real_use` exercises all three
mechanisms and then searches every row of every table for every user's private
key material.

**The tree mechanism used to be the exception, and no longer is.** The
original four-user prototype kept its two "branch keys" in the database in the
clear, so the server could decrypt every tree file. The key tree that replaced
it (§9) stores only ciphertexts of keys: each member's leaf key is wrapped
under that member's RSA public key, every node key is encrypted under its
children's keys, and the secret the whole tree derives from is wrapped under
the owner's public key. `ServerHoldsNoTreeKeyTests` recovers every key
protecting a file the way only the owner can and checks that none of them is in
the database, in the blob, or anywhere on the wire.

**What the keystore does not do.** The key file is protected by file
permissions, not a passphrase; anyone who can read a user's home directory has
their keys. And losing the file loses the identity — there is no recovery,
because nobody else has a copy. Both are properties of a minimal client, not of
the protocol.

**What is still trusted: the key directory.** A client wrapping a DEK for Bob
asks the server for Bob's public key and believes the answer. A malicious
server could substitute its own key and read what is wrapped for "Bob". Every
E2EE system has this key-authenticity problem (it is what safety numbers and
key transparency logs address); this project does not solve it, and the
security analysis should say so.

### b) Identity is proven, not claimed

Before this change the API believed whatever name a request carried. Anyone who
could reach it could `POST /api/pre/share/ {"owner": "alice", "recipient":
"mallory"}` and be granted access to Alice's file — the server even minted the
kfrag for them, with Alice's stored secret key. Reading was the same:
`?as_user=bob` returned Bob's wrapped key.

Now a caller must prove they hold the key that belongs to the name they claim
(`auth_protocol.py`, `vault/auth.py`):

```
CLIENT (owner_client.login)                      SERVER
───────────────────────────                      ──────
                              1. POST /api/auth/challenge/  {"username": "alice"}
                              ◄───────  a fresh random nonce (single use, 2 min)
sign (name, nonce) with
alice's OWN Umbral secret key,
from this device's keystore
                              2. POST /api/auth/token/  {username, nonce, signature}
                                        verify with alice's PUBLIC key
                              ◄───────  a token (stored server-side as a hash)

                              3. every later request:  Authorization: Token <token>
                                        "who is calling" = the token's user
```

* The server verifies with the public key in the registry. It never sees, and
  cannot derive, the secret key.
* The signing key is the Umbral key, which already signs kfrags; the RSA key
  stays a key-wrapping key only. The signed message is domain-separated, so a
  login signature cannot be replayed as anything else.
* A nonce is deleted on its first use — successful or not — and expires after
  two minutes. A token expires after twelve hours.
* **No view reads an identity from a request.** There is no `owner` field in
  any serializer and no `as_user` parameter. The file-fetch endpoint builds its
  response for the token's user; upload records the token's user as owner;
  share, revoke and commit-revoke require the token's user to be the owner.

The old `/demo-*-shortcut/` endpoints are deleted, not disabled. They worked by
loading a user's private key on the server. With no such key there is nothing
for them to do, and the console page built on them is gone too (§8).

### c) What the server can still do

Holding no key does not make the server harmless. It can refuse to serve,
serve stale ciphertext, or — for PRE — keep a kfrag it was told to delete
(§7). What it cannot do is read a file or grant itself access. For each
mechanism the server's checks are therefore about **shape**, never content: it
verifies that a submitted key tree has no missing link, that an ABE revocation
covers every holder and every file, that a kfrag's signature is valid — all
without being able to open anything it is checking.

---

## 6. What the tests cover

`vault/tests/test_naive_api.py` and `vault/tests/test_key_tree_api.py`
(107 tests total) mirror the scenarios in each module's `__main__` demo, driven
through real requests. **Every upload, share and revocation uses
`owner_client.py` and every access check uses `recipient_client.py`**, via a
transport that wraps DRF's `APIClient`, so the client code that ships is the
client code under test.

Keys on the client and login (`vault/tests/test_auth.py`, 41 tests):

* **`test_the_database_holds_no_private_key_after_real_use`** — after
  registering, uploading, sharing and revoking under every mechanism, every row
  of every table is searched for each user's RSA private exponent and Umbral
  secret key
* **`test_registration_sends_public_keys_only`** — exact field whitelist on the
  registration body; a private key sent by mistake is refused
* **`test_signing_with_someone_elses_key_is_rejected`** and its siblings — a
  wrong key, a signature over another name, a garbage signature, a replayed
  nonce, a nonce issued to someone else and an expired nonce all get 401
* **`test_the_server_verifies_a_login_without_any_private_key`** — the token
  endpoint runs with every key loader and cipher patched to raise
* **`test_protected_endpoints_answer_401_without_a_token`** — every endpoint
  except register, the key directory and the two login steps
* **`IdentityCannotBeClaimedTests`** — each test is something that *worked*
  before: Mallory passing `as_user=bob`, or `owner=alice` on a share, revoke,
  commit or upload. All are now refused or ignored
* the server-side decrypt shortcuts answer 404

Client-side upload and share:

* **`test_upload_never_sends_plaintext`** / **`..._the_dek`** — every byte the
  client sent during an upload is searched for the plaintext, its base64, and
  the real DEK (recovered out-of-band)
* **`test_upload_body_carries_only_ciphertext_and_...`** — exact field
  whitelists for all three upload bodies and both share bodies
* **`test_the_upload_endpoint_loads_no_private_key_and_runs_no_crypto`** (and
  its share and tree/PRE siblings) — a client-built request is replayed with
  every key loader, cipher, wrap/unwrap and kfrag function patched to raise;
  the endpoint must still return 201, and the stored file must still be
  readable by a recipient
* **`test_a_plaintext_file_upload_is_rejected`** — the old multipart `file`
  upload gets a 400 on all four mechanisms
* naive share-after-upload: grants access, re-encrypts nothing, leaves every
  other wrapped key byte-identical, owner-only, no double share, and a user
  added later can still be revoked

The key tree (`test_key_tree_api.py`, 61 tests; `test_lkh_tree.py`, 32):

* **`test_any_member_can_be_revoked`** — every member in turn, not one
  hardcoded name; at the module level, any member of a group of 100
* **`test_a_revoked_member_with_everything_they_ever_had_cannot_read_the_new_file`**
  — their private key plus every ciphertext they were ever sent
* **`test_revocation_costs_at_most_two_encryptions_per_level`** — checked for
  groups of 2 to 1,000; a thousand members cost at most 20 key encryptions
* **`test_the_commit_is_a_patch_not_the_whole_tree`** — what travels is
  O(log n) links, against one wrapped key per member for naive
* **`ServerHoldsNoTreeKeyTests`** — no key protecting the file is stored or
  sent, before or after a revocation or a join; a member is sent only the
  ciphertexts on their own path
* joining after upload re-encrypts nothing and replaces no key; a full tree
  grows a level; a reused leaf is useless to its previous occupant
* the server refuses a tree with a missing link, a revocation that leaves a key
  the revoked member knew in place, one that strands a remaining member, and a
  "join" that tries to replace a key in use

Threshold proxy re-encryption (`test_pre_threshold_api.py`, 35 tests):

* **`test_one_dishonest_proxy_cannot_keep_a_revoked_reader_alive`** and
  **`test_as_many_dishonest_proxies_as_the_threshold_defeat_the_revocation`**
  — the guarantee from both sides, for 2-of-3, and again for 3-of-5, 2-of-2
  and 5-of-5
* **`test_a_single_proxy_file_is_defeated_by_that_one_proxy`** — the baseline
* one cfrag below the threshold recovers nothing; reading survives N − T
  proxies being unavailable; each proxy holds a different fragment and refuses
  a duplicate of another's

Attribute-based encryption (`test_abe_api.py`, 46 tests; `test_abe_sharing.py`, 22):

* only users whose attributes satisfy the policy can read; the upload names no
  recipients
* **`test_someone_given_the_attributes_later_can_read_without_touching_the_file`**
  and **`test_one_grant_opens_every_file_with_that_policy`** — what ABE does
  that the others cannot
* **`test_every_other_holder_is_issued_a_new_key`** and
  **`test_the_keys_are_reissued_once_however_many_files_there_are`** — what a
  revocation costs
* the revoked user's old key does not open the re-sealed file; the master key
  never leaves the owner's keystore; the server never imports the ABE scheme
* the server refuses a revocation that skips a holder, skips a file, reuses an
  old key or leaves a file un-re-encrypted

Everything that was already covered:

* upload → every recipient gets 200 with the correct plaintext
* a non-recipient gets 403
* the blob on disk is ciphertext, never the plaintext
* revoke one user → that user gets 403, everyone else still gets 200
* revocation actually re-encrypts the blob and re-wraps survivors' keys
* **`test_server_never_receives_plaintext`** — every byte the client sent
  during a revocation is asserted to contain neither the plaintext nor its base64
* **`test_server_never_receives_or_returns_plaintext_on_download`** — same
  check on a download, in **both** directions, for both mechanisms, plus an
  assertion that the download path issues only `GET`s (nothing is ever sent back)
* **`test_commit_body_carries_only_ciphertext_and_wrapped_keys`** — the commit
  body's field set is asserted exactly, so a plaintext field cannot be added
  without failing a test
* the fetch endpoint hands out no other user's key material; non-owners are
  denied the owner-only fields; a tree member receives only their own path
* a revoked user cannot decrypt locally either — revocation holds against a
  client doing its own decryption
* commit validation: extra recipient rejected, non-owner rejected, unchanged
  ciphertext rejected
* naive stores one wrapped key per user; revoking on one tree file does not
  affect another
* error paths: unknown file (404), no login (401), unregistered user
  (400), wrong-mechanism endpoint, double revocation, non-owner revocation

`vault/tests/test_large_files.py` (55 tests) plus `test_chunked_crypto.py` (26
unit tests) cover large files:

* every mechanism round-trips a file that travels in parts, from bytes and
  from a path, and saves it to a path; small and empty files still work
* no plaintext in any request, any response, any part, or any stored object
* the blob endpoints run with every cipher and key loader patched to raise
* the ciphertext stream is refused to anonymous callers, to people the file
  was never shared with, and to revoked readers — for every mechanism
* revoking a large file sends the re-encrypted file in parts, leaves no trace
  of the old ciphertext in storage, and locks out a reader who kept the old DEK
* upload sessions: parts in order; nobody else can write to, finish, abandon
  or attach a session; a session becomes exactly one file; a damaged part is
  refused and can be re-sent; a missing part is noticed; size limits;
  abandoned sessions are purged; "complete" reads nothing back from storage
* a flaky network: a lost acknowledgement, a dropped request and a corrupted
  part are each retried; an upload that keeps failing is cleaned up
* tampered storage: a flipped bit, a file cut at a chunk boundary, swapped
  chunks and a deleted part are all refused, and no partial file is left
* a file in the older single-shot format still opens and is upgraded on revoke
* the chunk format itself: every size boundary, truncation, reordering,
  splicing, wrong key, and constant memory on a 64 MiB file

`vault/tests/test_deployment.py` (21 tests) covers configuration: environment
parsing, refusing to start with DEBUG off and the public secret key, the
console being off in a deployment, and the whole large-file flow against an
S3 bucket (an in-memory imitation — skipped without the deployment packages).

`vault/tests/test_pre_api.py` (43 tests) plus `test_pre_sharing.py` (17 unit
tests) cover the PRE mechanism:

* **`test_upload_needs_no_secret_key_even_on_the_client`** — sealing a DEK for
  yourself uses only the public half of your key
* **`test_the_share_endpoint_loads_no_secret_key_and_mints_nothing`** — the
  kfrag is minted outside the server; the endpoint only verifies and stores
* **`test_a_kfrag_minted_for_someone_else_is_rejected`** /
  **`..._by_someone_else_...`** — a user cannot grant themselves access by
  signing their own kfrag, and a kfrag cannot be re-pointed at another recipient
* an upload claiming someone else's public key, or carrying a garbage capsule,
  is rejected
* share → recipient decrypts locally; unshared/revoked users are denied
* sharing re-encrypts nothing — blob, capsule and encrypted DEK byte-identical
* **`test_revoke_performs_zero_crypto_operations`** — patches every crypto
  entry point (`umbral_pre.encrypt/generate_kfrags/reencrypt/decrypt_*`, all of
  `pre_sharing`, all of `file_crypto`) to raise, then calls the revoke
  endpoint. If revocation were disguised re-encryption, one of them fires.
* **`test_revoke_changes_nothing_except_one_row`** — byte-for-byte assertions
  that the blob, capsule, encrypted DEK and every other recipient's kfrag are
  untouched
* **`test_the_proxy_step_uses_no_private_key`** — patches
  `load_umbral_secret_key` to raise, then runs the proxy fetch and asserts it
  still returns a cfrag
* **`test_server_never_receives_or_returns_plaintext_or_dek`** — recovers the
  real DEK out-of-band and asserts neither it nor the plaintext appears in
  either direction of the wire
* a cfrag minted for one recipient is useless to another; a kfrag alone reveals
  nothing about the DEK

Run them with:

```bash
python -m unittest test_pre_sharing test_lkh_tree test_abe_sharing test_chunked_crypto   # 97
cd backend && python manage.py test vault   # 360
cd backend && python manage.py test         # 423 (vault + console)
```

---

## 7. Mechanism 3: proxy re-encryption (PRE)

### The protocol

The file encryption is the **same as every other mechanism's** — a fresh DEK
from `file_crypto.generate_dek()`, used to encrypt the file in chunks
(`chunked_crypto`, section 12). What changes is how the DEK is shared and
un-shared.

```
1. UPLOAD    owner encrypts the DEK under their OWN Umbral public key
             -> (capsule, ciphertext).  Only the owner can open it.
             This pair is written once and NEVER rewritten.
             Runs on the owner's machine (owner_client.upload_pre).

2. SHARE     owner + recipient's public key -> a kfrag, handed to the server.
             A kfrag is a TRANSFORMATION key, not a decryption key.
             Minted on the owner's machine (owner_client.share_pre); the
             server verifies its signature and stores it.

3. READ      server (the PROXY):   capsule + kfrag        -> cfrag
             recipient (locally):  cfrag + own secret key -> DEK
             recipient (locally):  decrypt the file with the DEK

4. REVOKE    DELETE the kfrag row.  That is the whole operation.
```

### Cost comparison

| | naive | tree | **PRE** |
| --- | --- | --- | --- |
| Keys stored per file | one per recipient | one leaf key per member + two links per node | **one capsule + one kfrag per recipient per proxy** |
| Revoke: re-encrypt file? | yes | yes | **no** |
| Revoke: new DEK? | yes | yes | **no** |
| Revoke: others' keys change? | all of them | only the keys on one path | **none** |
| Revoke cost | O(n) | O(log n) | **O(1)** |
| Crypto ops on revoke | 1 + n | ≤ 2·log₂(n) + 1 | **0** |
| Share after upload | 1 unwrap + 1 wrap | 1 wrap + ~1 link | 1 kfrag generation |
| Share: re-encrypt file? | no | no | no |

The full four-way table, with ABE, is in §11.

`python benchmark.py` measures this on the real code for all four mechanisms; the results are in section 13.

### Tradeoffs — the honest accounting

PRE's O(1) revocation is real, and it is not free. Three costs:

**1. Sharing requires the owner to be online.** Minting a kfrag needs the
owner's Umbral *secret* key, which exists only in the keystore on the
owner's device — so a new recipient cannot be added while the owner is offline.
(The naive mechanism has the same property: sharing needs the owner to unwrap
the DEK, and so does joining the key tree, because only the owner can derive
the tree's keys.) ABE is the mechanism that does not have this problem per
file: once a user has their attributes, they can read new files without the
owner doing anything more (§10). PRE wins when revocations are frequent or
groups are large.

**2. The proxy is semi-trusted — it is *not* "dumb storage".** This is the
distinction worth being upfront about. Under naive and tree, the server is
storage: it holds ciphertext and wrapped keys, and access control is enforced
purely by what it *can* hand out. Under PRE the server performs an active
cryptographic step, and revocation works **only because the server actually
deletes the kfrag and stops re-encrypting**.

A malicious or compromised proxy that *keeps* a revoked kfrag can keep minting
cfrags for that user indefinitely — and it can do so without ever learning the
DEK itself. So PRE moves part of the enforcement from "mathematically
impossible" to "the proxy behaved". Concretely:

| | naive / tree | PRE |
| --- | --- | --- |
| Revocation enforced by | key rotation — old key is useless | the proxy deleting a kfrag |
| A dishonest server can... | serve stale ciphertext it already had | keep re-enabling a revoked user |
| Server learns the DEK? | no | **no, ever** |

What PRE *does* guarantee unconditionally is confidentiality: the proxy never
learns the DEK or the plaintext, no matter how it behaves. What it does not
guarantee unconditionally is *revocation*, which depends on the proxy following
the protocol. That is a genuinely weaker property than the tree's key rotation,
and it is the price of the O(1) revoke.

**3. One proxy is one point of trust — unless the delegation is split.**
`create_kfrags(..., threshold=1, shares=1)` is the single-proxy case, and it is
what makes point 2 as sharp as it is. Umbral's design splits a delegation
across N proxies with a T-of-N threshold, and this project now does:

```
owner       one call cuts the re-encryption key into N kfrag fragments
            and sends fragment i to proxy i            POST /api/pre/proxy/<i>/kfrag/
reader      asks proxies for cfrags until T have answered
                                                       GET  /api/pre/proxy/<i>/cfrag/<file>/
            T cfrags + own secret key -> DEK           (fewer than T recover NOTHING)
revoke      asks every proxy to delete its fragment    POST /api/pre/proxy/<i>/revoke/
```

The trust assumption changes from *"the proxy is honest"* to *"fewer than T
proxies collude"*:

| Split | Dishonest proxies that keep the kfrag | Revocation holds? |
| ----- | ------------------------------------- | ----------------- |
| 1-of-1 | 1 | **no** |
| 2-of-3 | 1 | **yes** |
| 2-of-3 | 2 | **no** |
| 3-of-5 | 2 | **yes** |
| 3-of-5 | 3 | **no** |

Each row is a test (`test_pre_threshold_api.py`), using a fault-injection
setting, `PRE_DISHONEST_PROXIES`, that makes a proxy acknowledge a revocation
while keeping its fragment. The same split also buys availability: a reader
succeeds while any T proxies are up.

Revocation is still zero cryptographic operations — N delete requests instead
of one — and the file is still never re-encrypted.

**What is simulated.** The proxies are independent in *logic*: each has its own
endpoints and reads only its own fragments. They are not independent in
*fact*: all of them run in this one Django process and share one database, so
whoever controls this server controls every proxy, and the threshold protects
against nothing in this deployment as it stands. It demonstrates the protocol
and its arithmetic. A deployment that means it runs the proxies on separately
operated machines.

### What the server holds, at each step

| Step | Server sees | Server holds a private key? | Server sees the DEK? |
| --- | --- | --- | --- |
| **Upload** | ciphertext, capsule, encrypted DEK, owner's public key | **no** | **no** |
| **Share** | a kfrag, public keys | **no** | **no** |
| **Read (proxy step)** | capsule, kfrag, public keys | **no** | **no** |
| **Revoke** | a username | **no** | **no** |

No step uses a private key or sees the DEK server-side any more. Upload and
share run in `owner_client.py`; the server receives their output. The two steps
that carry the security claim — the proxy re-encryption and the revocation —
touch no private key and no plaintext, exactly as before. And the server could
not use a private key if it wanted to: its database holds public keys only
(§5a).


---

## 8. The demonstration console (UI)

`http://127.0.0.1:8000/` serves a small server-rendered UI over the same API:
a file list, an upload form, a per-file page with share/revoke controls, a
"view as user" page, and a mechanism comparison page. It is built with plain
Django templates and one inline stylesheet — no JavaScript framework.

### Run it

```bash
cd backend
python manage.py migrate        # first time only
python manage.py runserver      # then open http://127.0.0.1:8000/
```

Register a few users first, on the console's **Users** page or from a terminal
on the same machine:

```bash
for u in alice bob carol dave; do python ../owner_client.py register $u; done
```

Either way the keys are generated on this machine and stored in its keystore;
the vault is sent the public halves. The console can act only as users whose
keys are in that keystore — the Users page shows which.

### ⚠️ What "acting as a user" actually means here

`owner_client.py` and `recipient_client.py` were written to be **a user's own
local device** talking to the server over HTTP. The console runs **in the same
process as the server**. So when a page "acts as Alice", it is *simulating*
Alice's local app, not being one.

The client logic itself is genuine — the same unmodified functions, driven
through the same endpoints, **including the login**: the console signs a
challenge with the acting user's key and the API checks the resulting token on
every call. Running in the server's process earns it no privileges. What is simulated is the *device separation*: the
network hop is replaced by an in-process call through Django's URL resolver
(`console/transport.py`). That is a legitimate way to demonstrate the system,
but it is a weaker claim than a real deployment makes, so the UI states it on
every page where it applies rather than letting you assume otherwise.

### The banner

Every page that runs client code — and so every page that can produce
plaintext or use a private key — carries it:

| Banner | Colour | Shown on | What it means |
| --- | --- | --- | --- |
| **Demonstration mode** | amber | pages running `owner_client` / `recipient_client` logic | *"this page simulates &lt;username&gt;'s local device for demo purposes. In a real deployment, this step (encrypting, decrypting or re-wrapping keys) would run on that user's own device, not on this server."* The crypto is real; the device boundary is simulated. |

There used to be a second, red banner — *"the server decrypts this file
directly"* — for a page that read a file through the `/demo-download-shortcut/`
endpoint. That page and that endpoint are gone: the vault has no private key to
decrypt with. The console can still show a file only because it is standing in
for a user's device and that user's key is in the local keystore; delete the
key file and "view as" is denied.

Pages that show **no** banner run no client code and no cryptography: the
dashboard and the mechanisms page.

One thing the amber banner on the upload page should not be read as hiding:
your browser sends the file to the console, and the console encrypts it on the
owner's behalf before calling the API. The vault API receives only ciphertext;
the console process, standing in for the owner's device, does see the file.

This is enforced, not just documented.
`console/tests.py::BannerDisclosureTests::test_every_page_that_shows_plaintext_carries_the_banner`
walks every page in the console, and if a rendered page contains the demo
file's plaintext without carrying the banner, the test fails.

### What each page demonstrates

| Page | Shows |
| --- | --- |
| `/` | every file, its mechanism, owner, members, and a hash of its stored ciphertext |
| `/upload/` | upload under any of the four mechanisms, encrypted by `owner_client.upload()`; a PRE file can be split T-of-N across proxies |
| `/file/<id>/` | members, per-member **Revoke**, **Share**, and — after either — a before/after comparison of what actually changed and what crossed the wire; for a tree file, the key tree and its key versions |
| `/view-as/` | read a file as any user via the real client scripts; explicit **Access Denied** for revoked users |
| `/users/` | who is registered, and whose keys this machine holds; register a new user |
| `/mechanisms/` | the four-way cost comparison (§11), with live key trees, kfrag lists and ABE policies |

The revocation result panel on `/file/<id>/` is the clearest demonstration of
the mechanisms' differences:

* **naive** — ciphertext hash changes (whole file re-encrypted, keys re-wrapped
  for every survivor)
* **tree** — ciphertext hash changes, and a table shows **which node keys were
  replaced and which were not**: the ones on the revoked member's path, and no
  others
* **ABE** — ciphertext hash changes; every remaining reader was issued a new
  attribute key
* **PRE** — ciphertext hash is **identical**, and the panel reports
  *"0 cryptographic operations — one kfrag row deleted"*

### Scope

The console is a demonstration surface, not an application. The console
*itself* has no login: whoever opens it can act as any user whose key is in
this machine's keystore, which is the point — it exists to let you watch access
control succeed and fail. The vault API behind it does authenticate every call.
The console adds no cryptography of its own; `console/views.py` delegates every operation to
code that already existed.

---

## 9. Mechanism 2: the key tree (LKH)

`lkh_tree.py` replaces the original `key_tree.py`, a fixed four-user prototype
that could revoke exactly one hardcoded member (`revoke_bob`) and whose keys
sat on the server in the clear.

### The idea

Members sit at the leaves of a binary tree. Every node has a key; a member
knows the keys on the path from their leaf to the root — log₂(n) of them — and
the root key wraps the file's DEK.

```
                     2:0   root key  -> wraps the DEK
                   /      \
               1:0          1:1
              /   \        /   \
           0:0    0:1    0:2    0:3       nodes are named height:index
          alice   bob   carol   dave
```

What is stored — all of it ciphertext, all of it on the server:

| Piece | Encrypted under |
| ----- | --------------- |
| a member's **leaf key** | that member's RSA public key |
| a **link**: one node's key | one child node's key |
| the **DEK** | the root key |
| the **tree secret** | the owner's RSA public key |

A reader unwraps their leaf key with their private key and *climbs*: each link
is opened with the key just below it, up to the root key and the DEK. Nobody
without a leaf key can start, and the server has no private key.

### Revoking a member

The revoked member knew every key on their path, so each is replaced, and each
new key is encrypted once per occupied child: under the already-replaced key of
the child on the path, and under the unchanged key of the sibling subtree,
which the revoked member never knew.

Revoking `bob` above: `1:0` gets a new key (encrypted for `0:0`), `2:0` gets a
new key (encrypted for the new `1:0` and for the untouched `1:1`) — three
encryptions. `1:1` and everything under it is not touched.

| Members | Naive: RSA wraps | Tree: AES encryptions (upper bound) |
| ------- | ---------------- | ----------------------------------- |
| 5 | 4 | 6 |
| 100 | 99 | 14 |
| 1,000 | 999 | 20 |

The file is still re-encrypted under a new DEK, as in the naive mechanism. The
saving is in key distribution and in what is sent: a patch of the few links
that changed, instead of a wrapped key per member.

### Joining after upload

A newcomer is put at a free leaf: their leaf key is wrapped under their public
key and the leaf is linked to the keys the tree already uses — typically one
link. Nothing is rotated and the file is not re-encrypted. A full tree grows by
one level: a new root goes on top (no existing node is renamed), and the
32-byte DEK is re-wrapped under the new root key. A reused leaf gets a new key
version, so its previous occupant's old leaf key is useless.

### Who can rebuild the tree

Replacing keys along a path needs the sibling subtrees' keys, which an ordinary
member does not have. The owner is the group manager and can compute every
node key, because every key is derived:

```
key(node, version) = HKDF(tree secret, node name, version)
```

Rotating a key is bumping a version number. The owner's whole state is the
32-byte tree secret — stored on the server wrapped under the owner's own public
key — plus a table of version numbers that are not secret.

### What the server checks, without any key

The server cannot open a link, so it checks the tree's **shape**
(`lkh_topology.py`): every member has a wrapped leaf key and an unbroken chain
of links to the root; a revocation gave a new version and new ciphertexts to
every node the revoked member knew; nobody who remains was stranded; a join
replaced no key already in use.

### Limits

* **Revocation still re-encrypts the file.** For large files that dominates,
  and the tree and naive mechanisms then cost about the same. Only PRE avoids
  it.
* **The owner is a single point of management.** Only they can revoke or add.
* **Group membership is visible to the server** — who sits at which leaf.

---

## 10. Mechanism 4: attribute-based encryption

The other three mechanisms all say who may read a file with a **list of
people**. ABE (`abe_sharing.py`, ciphertext-policy ABE, the BSW07 scheme from
`charm-crypto`) says it with a **rule**:

```
naive / tree / PRE     "alice, bob and carol may read report.pdf"
ABE                    "anyone who is (finance AND manager) may read it"
```

### How it works

1. An **authority** runs setup once: public parameters (published) and a master
   key (secret). **Here a file's owner is the authority for their own files**,
   and the master key stays in their keystore. That answers the standard
   objection to ABE — an authority that can read everything — by not having a
   third-party authority at all.
2. The authority gives each user a **secret key carrying their attributes**. It
   travels sealed under the user's RSA public key; the server relays it and
   cannot open it. Keys are bound to their holder: alice's "finance" and bob's
   "manager" cannot be combined to satisfy "finance and manager".
3. To upload, the owner seals the DEK **under a policy**. One ciphertext, no
   recipient list, however many people can read it.
4. A reader opens the sealed DEK with their attribute key. If their attributes
   do not satisfy the policy, decryption fails.

### What it is good at: sharing

Give a newcomer the right attributes once and they can read every file whose
policy they satisfy — existing or future — with no per-file operation. Under
the other three mechanisms, access to 500 files is 500 share operations.

### What it is not good at: revocation

A key that has been issued cannot be taken back. This project revokes by
**attribute versioning**: every attribute carries a version, and taking
"finance" away from carol means

1. `finance` moves from version 1 to version 2;
2. **every other holder** of `finance` is issued a new key;
3. **every file** whose policy uses `finance` is re-encrypted under a new DEK,
   sealed under the new version.

Carol keeps her old key. It carries `finance v1`, which no longer satisfies
anything.

So one revocation costs one key issuance per remaining holder of the attribute
— linear, like the naive mechanism — plus one re-encryption per affected file.
The key reissue is paid once per **attribute**, though, not once per file.

### The same verbs as the other mechanisms

`upload("abe", ...)`, `share` and `revoke` work too, by giving each file one
"readers" attribute. That lets the four mechanisms be driven and compared
alike — and shows ABE at its least interesting, because a per-file group is
exactly what the other three already do. For such a group, revoking one reader
costs one key issuance per remaining reader: the same count as naive, with a
far more expensive operation.

### Limits

* **Speed.** ABE operations are pairing-based: several milliseconds each here,
  growing with the number of attributes in a policy or key.
* **The curve.** `SS512` gives roughly 80-bit security — the usual choice for
  this scheme in Charm, adequate for a study, not for production.
* **Revocation is not part of the scheme.** It is built on top, as above, and
  it is not instant for anyone holding a cached copy of the old file — true of
  every mechanism here.
* **Policy and attribute names are visible to the server**, as is who holds
  which attribute. The keys are not.
* **Installation.** `charm-crypto` needs the GMP and PBC C libraries. Without
  it everything else works and the ABE tests are skipped.

---

## 11. The four mechanisms side by side

Revoking **one** person from a group of **n**, for a file shared under each
mechanism:

| | Naive | Key tree | PRE | ABE |
| --- | --- | --- | --- | --- |
| Access is granted to | a list of people | a list of people | a list of people | **a policy over attributes** |
| Key operations to revoke | n − 1 RSA wraps | ≤ 2·log₂(n) AES encryptions | **0** | (holders − 1) ABE key issuances |
| Re-encrypt the file? | yes | yes | **no** | yes — every file using the attribute |
| Sent to the server | n − 1 wrapped keys + the file | O(log n) links + the file | **a username** (per proxy) | new keys + every affected file |
| Other members' keys change? | all | only one path | **none** | every other holder |
| Revocation enforced by | key rotation | key rotation | **proxies deleting** (fewer than T may cheat) | attribute version |
| Share with one more person | 1 unwrap + 1 wrap, per file | 1 wrap + ~1 link, per file | 1 kfrag generation, per file | **1 key, for all files they qualify for** |
| Owner needed online to share? | yes | yes | yes | only to issue the key once |
| Server can decrypt? | no | no | no | no |
| Extra trust required | — | — | fewer than T proxies collude | the owner's master key |

No mechanism wins every row:

* **Small groups, rare revocation** — naive is simplest and has no extra trust.
* **Large groups, small files** — the key tree cuts key work from O(n) to
  O(log n) with no new trust assumption.
* **Large files or frequent revocation** — PRE is the only one that never
  re-encrypts the file, at the price of trusting that fewer than T proxies
  misbehave.
* **Many files, access by role** — ABE makes sharing nearly free and makes
  revocation the most expensive of the four.

**The measured version of this table is section 13.** The operation counts
above are exact and are what the tests check; section 13 adds times, bytes on
the wire and how each cost grows, from the real code.

---

## 12. Large files and deployment

Until this section the file itself was sealed with one AES-GCM call and sent
as base64 inside a JSON request. That needs the plaintext, the ciphertext and
a base64 copy in memory at once, on both ends — fine for a memo, impossible
for a video. Two things changed, and neither touches how any mechanism
protects the DEK.

### Chunked encryption (`chunked_crypto.py`, client side)

A file is sealed as a sequence of chunks (1 MiB each by default), every chunk
its own AES-256-GCM ciphertext under the file's DEK. Encrypting or decrypting
needs memory for one chunk, whatever the file size.

Cutting a file into separately authenticated pieces creates three attacks a
single ciphertext does not have, and the format closes each one:

| Attack on the stored ciphertext | Why it fails |
| --- | --- |
| Drop chunks from the end (truncate) | every chunk's nonce says whether it is the **last**; a stream cut short ends on a chunk sealed as "not last" |
| Reorder or repeat chunks | every chunk's nonce contains its **position** |
| Splice in a chunk from another file | the stream **header** (with a random per-file prefix) is authenticated with every chunk |

This is the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizar). The
nonce is `prefix (7 random bytes) | chunk number (4) | last flag (1)`; a DEK
is used for one file only, so a (key, nonce) pair never repeats.

A reader writing to disk gets the file under its real name **only if every
chunk authenticated**: the plaintext goes to `<name>.part` and is renamed at
the end, or deleted on the first failure. A truncated download can therefore
never pass for the real file.

Files stored before this existed (single-shot `file_crypto`) still open: a
blob without the chunk header is read the old way, and is rewritten in the
new format the first time it is re-encrypted.

### Ciphertext in parts (`blob_transfer.py` ↔ `vault/blobs.py`)

A ciphertext up to 256 KiB still rides inside the request as `blob_b64`. A
larger one is sent ahead, to an **upload session**:

```
POST /api/blobs/                     -> {"upload_id": "…"}
PUT  /api/blobs/<id>/parts/0/        4 MiB of ciphertext   X-Content-SHA256: …
PUT  /api/blobs/<id>/parts/1/        4 MiB of ciphertext   X-Content-SHA256: …
…
POST /api/blobs/<id>/complete/       {"parts": N, "size": …, "sha256": "…"}
POST /api/tree/upload/               {"file_id": …, "blob_upload": "<id>", …keys…}
```

* **Each part is checked as it arrives.** The server hashes the part while
  streaming it into storage and compares with the client's SHA-256. A part
  damaged in transit is refused (422) and the client re-sends *that part*. A
  part whose acknowledgement was lost is not sent twice: the server says
  which part it expects next.
* **Nothing is joined.** The parts become the file's blob where they lie
  (`File.blob_parts`). "Complete" confirms the count and size and reads
  nothing back, so it costs the same for 1 MiB as for 100 GiB.
* **A session belongs to one user and becomes one file.** Nobody else can
  write to it, finish it, or attach it to a file of theirs, and it cannot be
  attached twice.
* **Reading** a large file: `/file/` returns `"blob_b64": null`, and the
  client streams the ciphertext from `GET /api/blobs/file/<file_id>/`. That
  endpoint applies the **same access rule as the mechanism's own `/file/`
  endpoint** — it calls the same function — so a revoked reader gets 403 from
  both.
* **Revoking** a large file (naive, tree, ABE) is a pipe on the owner's
  machine: download → decrypt with the old DEK → encrypt with the new DEK →
  upload, one chunk at a time. The plaintext is never whole in memory and
  never written to disk. The old ciphertext is deleted from storage when the
  revocation commits — it is the one thing a revoked user's old key still
  opens. PRE, as always, moves no ciphertext at all.
* **Leftovers.** If the request that would use a session is refused, the
  client deletes the session. If the client dies first,
  `python manage.py purge_uploads` removes sessions older than 24 hours.

What the server learns that it did not before: nothing. Parts are
ciphertext; the checksums are of ciphertext; the size was always visible.
The "no server-side crypto" tests cover these endpoints too.

```bash
# upload a big file from a path -- read and encrypted a chunk at a time
python owner_client.py upload tree video.mp4 alice ./video.mp4 bob,carol

# save it as bob -- decrypted to disk a chunk at a time
python recipient_client.py video.mp4 bob ./video-copy.mp4
```

### Where blobs live: local disk or S3

`vault/blobs.py` talks to Django's storage API and nothing else does, so the
blob store is a setting:

| | Development (default) | Deployment |
| --- | --- | --- |
| Blobs | files under `backend/media/` | an S3 bucket (`VAULT_STORAGE=s3`) |
| Database | SQLite | PostgreSQL / RDS (`DATABASE_URL=postgres://…`) |
| Server | `manage.py runserver` | gunicorn in a container |
| Console (section 8) | on | **off** — a deployed server holds no user keys |
| Secret key | the one in the repository | must be supplied, or the server refuses to start |

All of it comes from environment variables read by `backend/env.py`; with
none set you get the left-hand column. `DEPLOY.md` has the variables, the
Docker setup and the AWS mapping.

### What was measured, and what was not

Measured here, on one machine: gunicorn (3 workers) + PostgreSQL 16 + an
S3-compatible store, driven over real HTTP by the real clients.

* 512 MiB files through upload, read, revoke and read-again, all four
  mechanisms at 64 MiB: every read byte-identical, every revoked reader
  refused, no plaintext in any stored object.
* Client memory: about 80 MiB peak for a 512 MiB file (most of it the Python
  process and its libraries, not the file).
* Server memory: about 130 MiB per worker after 512 MiB transfers, against
  70 MiB idle — it does not grow with file size.
* Naive revocation of 512 MiB: about 12 s, almost all of it re-encrypting and
  re-sending the file. PRE revocation of the same file: a few milliseconds.

Not measured: anything on real AWS. The S3 tests run against `moto`, an
imitation of S3, and the manual run used a local S3-compatible server; the
numbers above are from a laptop-class machine with no network in between and
say nothing about real upload speeds. The Docker image and compose file have
not been built here (no Docker available), though every command in them was
run by hand.

### Limits

* **Not resumable across client restarts.** A dropped part is retried, but a
  client that exits loses its place; the upload starts again.
* **Bytes pass through the server.** The standard S3 optimisation — the
  server hands out pre-signed URLs and clients talk to S3 directly — is not
  implemented, so the server's bandwidth is the limit.
* **Downloads are not ranged.** A failed download starts over.
* **File size is visible.** Chunking does not hide it, and neither did the
  old format.
* **Bucket versioning must be off** (or old versions expired immediately):
  with versioning on, S3 keeps the "deleted" old ciphertext after a
  revocation, and that is exactly what a revoked user's key opens.

---

## 13. Measurements

`benchmark.py` runs the shipped system — the same client functions a user
runs, against the same server code, with real RSA, Umbral, key-tree and ABE
operations and real files — and records time, key operations, requests and
bytes sent for each operation.

```bash
pip install -r requirements-bench.txt     # matplotlib, for the charts only
python benchmark.py --quick               # about a minute
python benchmark.py                       # the run below, 2-4 minutes
python benchmark.py --full                # groups to 4,096, files to 1 GiB; slow
```

Results land in `benchmark_results/`: `tables.md`, one CSV per experiment,
`results.json`, and the charts.

### Read this before the numbers

* **There is no network in these times.** Client and server run in one
  process on one machine, so a time is compute plus local storage. What a
  real network adds grows with `requests` and `bytes sent`, which are
  reported for that reason.
* **Absolute times are this machine's** (2 CPU cores). How a cost *grows* —
  flat, logarithmic, linear — is the result that carries over.
* **About 40 ms of every naive, tree and ABE operation is one fixed cost:**
  loading and validating the user's RSA private key from the keystore file.
  An RSA wrap takes 0.03 ms and an unwrap 0.7 ms. A long-running client app
  would load the key once; these scripts load it per operation. PRE operations
  use the Umbral key, which loads in well under a millisecond — that, not the
  scheme, is why PRE's small-file numbers sit so far below the others.
* Each figure is the median of 3 repetitions (single runs for the file-size
  experiment), and repeats of the whole benchmark move individual figures by
  several milliseconds — the 69 ms for a 4-member tree below is such a wobble,
  not an effect. ABE was measured to 256 members; its cost per member is
  constant, so larger groups would only extend the line.

### Revoking one member, as the group grows

4 KiB file, so this is the cost of re-keying.

| Group | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 53 ms | 69 ms | 8 ms | 61 ms |
| 16 | 55 ms | 50 ms | 8 ms | 148 ms |
| 64 | 63 ms | 53 ms | 8 ms | 507 ms |
| 256 | 90 ms | 65 ms | 9 ms | 1,916 ms |
| 1,024 | 244 ms | 113 ms | 10 ms | — |

| Group | Naive key ops | Tree key ops | PRE | ABE key ops | Naive bytes sent | Tree bytes sent | PRE bytes sent |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 3 | 4 | 0 | 3 | 6,982 | 6,298 | 44 |
| 64 | 63 | 12 | 0 | 63 | 29,063 | 7,114 | 45 |
| 1,024 | 1,023 | 20 | 0 | — | 382,345 | 7,955 | 47 |

What this shows:

* **The counts are exactly what the theory says**: n − 1 for naive and ABE,
  2·log₂(n) for the tree, 0 for PRE.
* **In compute time, naive is less bad than its operation count suggests.** At
  1,024 members it does 51 times more key operations than the tree and takes
  only about twice as long, because an RSA wrap is cheap (0.03 ms). Where the
  O(n) really bites is **data sent**: 382 KB against 8 KB, a 48-fold
  difference that a real network would turn into time.
* **The tree is flat in what it sends** — about 400 bytes more per quadrupling
  of the group.
* **ABE is the most expensive to revoke**, and linearly so: each reissued key
  costs about 7 ms, against 0.03 ms for a naive wrap.
* **PRE does not depend on the group at all.**

### Revoking one member, as the file grows

Group of 8.

| File | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 1 MiB | 0.08 s | 0.07 s | 0.008 s | 0.11 s |
| 16 MiB | 0.26 s | 0.25 s | 0.009 s | 0.30 s |
| 64 MiB | 0.83 s | 0.83 s | 0.009 s | 0.87 s |
| 256 MiB | 3.28 s | 3.39 s | 0.013 s | 3.34 s |

* **Above a few megabytes, re-encrypting the file is the whole cost**, about
  13 ms per MiB here, and naive, tree and ABE become indistinguishable. The
  key tree's O(log n) saving is real but is paid on the small part of the bill.
* **PRE stays at about 10 ms** — some 250 times faster at 256 MiB — because it
  moves no ciphertext. Over a network the gap is larger still: the others
  download and re-upload the file.

### Sharing

Adding one member costs about the same at any group size in every mechanism
(51–65 ms naive, 51–113 ms tree, 12–14 ms PRE, 20–26 ms ABE); nothing is
re-encrypted. The tree's figure rises with the group because the owner is sent
the tree's shape.

Giving **one new person access to F existing files**:

| Files | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 50 ms | 52 ms | 11 ms | 17 ms |
| 16 | 819 ms | 833 ms | 197 ms | 18 ms |
| 64 | 3,547 ms | 3,375 ms | 783 ms | 18 ms |

This is ABE's side of the trade: one key, whatever F is, because access is a
property of the person rather than of each file.

### Proxy re-encryption split across proxies

| Split | Share | Read | Revoke |
| ---: | ---: | ---: | ---: |
| 1-of-1 | 12 ms | 5 ms | 8 ms |
| 2-of-3 | 27 ms | 13 ms | 20 ms |
| 3-of-5 | 39 ms | 17 ms | 28 ms |
| 5-of-5 | 40 ms | 26 ms | 29 ms |

Tolerating dishonest proxies is paid for in proportion: sharing and revoking
scale with N (one request per proxy), reading with T (one cfrag per proxy
needed). The proxies here share one process, so a deployment with real
separate proxies adds a network round trip to each of those requests.

### Uploading

Creating a group of 1,024 takes 0.15 s (naive), 0.21 s (tree) and 9.7 s
(PRE); ABE takes 5.5 s for 256. PRE and ABE pay per member at upload — a
kfrag or an attribute key each — which naive and the tree do not.

### What the benchmark changed in the system

The first run showed naive revocation of a 1,024-member group taking 1.9 s,
of which 1.8 s was the *server*: the client fetched each member's public key
with its own request, 1,025 requests in all. That was the implementation, not
the mechanism. Two endpoints were added — a batched key lookup
(`POST /api/users/public-keys/`) and single-file metadata
(`GET /api/files/<file_id>/`, replacing "list every file to find one") — and
the same revocation now takes 0.24 s in 3 requests. The figures above are
from after that change.

### Conclusions the data supports

| If… | Use | Because |
| --- | --- | --- |
| groups are small and files small | naive | simplest, no extra trust, and no slower in practice |
| groups are large, files small, the network is the bottleneck | key tree | sends 8 KB where naive sends 380 KB, with no new trust assumption |
| files are large or revocation is frequent | PRE | the only one whose revocation cost does not grow with the file |
| many files are shared by role | ABE | one key grants access to all of them — and revocation is the price |

And the limits of those conclusions: one machine, no network, one run per
configuration for large files, simulated (same-process) proxies.
