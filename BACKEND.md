# BACKEND.md — Django REST wrapper around the E2EE revocation prototypes

This is a thin Django + DRF backend that exposes the two revocation mechanisms
already implemented in this repo over HTTP.

**The four crypto modules are unmodified.** `file_crypto.py`, `users.py`,
`naive_revocation.py` and `key_tree.py` are imported and called as-is; all the
new code does is persist their in-memory state and route HTTP requests to them.

---

## 1. Layout

```
study-project/
├── file_crypto.py            # UNCHANGED  AES-256-GCM
├── users.py                  # UNCHANGED  RSA-OAEP key wrapping
├── naive_revocation.py       # UNCHANGED  Server / upload_and_share / try_decrypt_as / naive_revoke
├── key_tree.py               # UNCHANGED  upload_with_tree / try_decrypt_with_tree / revoke_bob
│
├── pre_sharing.py            # NEW  mechanism 3: proxy re-encryption (Umbral)
├── test_pre_sharing.py       # NEW  unit tests for it (python -m unittest)
│
├── owner_client.py           # NEW  the owner's LOCAL app: uploads, shares and
│                             #      revokes -- all crypto runs client-side
├── recipient_client.py       # NEW  a recipient's LOCAL app: reads a file by
│                             #      decrypting it client-side
├── pre_recipient_client.py   # NEW  same, for PRE files: combines the server's
│                             #      cfrag with its own Umbral key, locally
│
└── backend/                  # NEW  Django project
    ├── manage.py
    ├── backend/settings.py   # puts the repo root on sys.path, media/, DRF config
    ├── backend/urls.py       # mounts the vault app under /api/
    ├── media/                # encrypted blobs on disk (stands in for S3), gitignored
    ├── db.sqlite3            # metadata + wrapped keys, gitignored
    └── vault/                # the one app
        ├── models.py         # File, WrappedKey, UserAccount, TreeState,
        │                     #   PREFile, PREGrant
        ├── services.py       # the ONLY place that calls the crypto modules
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
| Ciphertext blobs         | `backend/media/<mechanism>/<uuid>.bin`  |
| Wrapped DEKs             | SQLite, `vault_wrappedkey`              |
| File metadata            | SQLite, `vault_file`                    |
| Users + their RSA keys   | SQLite, `vault_useraccount`             |
| Per-file key-tree state  | SQLite, `vault_treestate`               |
| Per-file PRE capsule     | SQLite, `vault_prefile`                 |
| PRE kfrags (one/grant)   | SQLite, `vault_pregrant`                |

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
python owner_client.py upload <mechanism> <file_id> <owner> <path> [recipients]
python owner_client.py share  <file_id> <owner> <recipient>     # naive and pre
python owner_client.py revoke <file_id> <owner> <user-to-revoke>
python recipient_client.py <file_id> <username>                 # read (naive, tree)
python pre_recipient_client.py <file_id> <username>             # read (pre)
```

Optional, to browse the tables in the Django admin:

```bash
python manage.py createsuperuser  # then visit /admin/
```

## 3. Run the tests

```bash
# unit tests for the PRE mechanism (no Django, no HTTP) -- 17 tests
python -m unittest test_pre_sharing -v

cd backend
python manage.py test vault            # all 125 API tests
python manage.py test                  # 168: vault + console
python manage.py test vault.tests.test_naive_api
python manage.py test vault.tests.test_key_tree_api
python manage.py test vault.tests.test_pre_api
python manage.py test vault -v 2       # per-test names
```

Tests use `rest_framework.test.APIClient`, run against a throwaway test
database, and point `MEDIA_ROOT` at a temp directory that is deleted afterwards,
so nothing leaks into `backend/media/`. Every upload, share, revocation and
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

| Method | Path                                    | Wraps                              |
| ------ | --------------------------------------- | ---------------------------------- |
| POST   | `/api/users/`                           | `users.User(...)` (RSA keygen)     |
| GET    | `/api/users/`                           | —                                  |
| GET    | `/api/users/<name>/public-key/`         | the public key directory           |
| GET    | `/api/files/`                           | —                                  |

**Upload and share — the real path** (computed by `owner_client.py`, see §5):

| Method | Path                    | Body (all produced on the owner's machine)                  | Server-side crypto |
| ------ | ----------------------- | ----------------------------------------------------------- | ------------------ |
| POST   | `/api/naive/upload/`    | `blob_b64`, `wrapped_keys` (one per recipient)              | none |
| POST   | `/api/naive/share/`     | `wrapped_key_b64` (the same DEK, for one more public key)   | none |
| POST   | `/api/tree/upload/`     | `blob_b64`, `wrapped_for_branch`, `branch_keys`, `known_paths` | none |
| POST   | `/api/pre/upload/`      | `blob_b64`, `capsule_b64`, `dek_ciphertext_b64`, `owner_public_key_b64` | none |
| POST   | `/api/pre/share/`       | `kfrag_b64`                                                 | signature check with **public** keys |
| POST   | `/api/pre/revoke/`      | a username                                                  | **none — it is a DELETE** |

None of these accepts a file to encrypt. The old multipart `file` upload is
gone: posting one now gets a 400.

**Revocation — the real path** (two steps, run by `owner_client.py`):

| Method | Path                                          | What it does                          |
| ------ | --------------------------------------------- | ------------------------------------- |
| GET    | `/api/<mechanism>/file/<file_id>/?as_user=`   | returns ciphertext + *the caller's own* wrapped key. Read-only. |
| POST   | `/api/<mechanism>/commit-revoke/`             | stores the result the owner computed locally. **Runs no crypto.** |

**Reading a file — the real path** (`recipient_client.py`):

| Method | Path                                          | What it does                          |
| ------ | --------------------------------------------- | ------------------------------------- |
| GET    | `/api/<mechanism>/file/<file_id>/?as_user=`   | the *same* read-only endpoint. Returns ciphertext + the caller's own wrapped key (for `pre`, a freshly computed **cfrag**). The client decrypts locally. |

**The demo shortcuts** (⚠️ not the design, see §5b):

| Method | Path                                                        |
| ------ | ----------------------------------------------------------- |
| POST   | `/api/<mechanism>/demo-revoke-shortcut/`                    |
| GET    | `/api/<mechanism>/demo-download-shortcut/<file_id>/?as_user=` |

There is **no** `demo-revoke-shortcut` for `pre`: that shortcut existed because
naive/tree revocation needs plaintext server-side. PRE revocation never does.

Access is never decided by an ACL — the crypto decides. A user who cannot
unwrap the DEK gets `None` from `recipient_client.download()` (or **403** from
the fetch endpoint, when the server holds no key for them at all).

### Naive walkthrough

```bash
B=http://127.0.0.1:8000/api

for u in Alice Bob Carol Dave; do
  curl -s -X POST $B/users/ -H 'Content-Type: application/json' -d "{\"username\":\"$u\"}"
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

Tree users are fixed by `key_tree.known_paths`: `alice`, `bob`, `carol`, `dave`
(lowercase). They do **not** need to be registered — the tree grants access via
AES node keys, not RSA keys.

```bash
python ../owner_client.py upload tree tree.pdf alice report.txt alice,bob,carol,dave

python ../recipient_client.py tree.pdf bob        # readable
python ../owner_client.py tree.pdf alice bob      # revoke, client-side
python ../recipient_client.py tree.pdf bob        # DENIED
python ../recipient_client.py tree.pdf alice      # still readable
```

A tree file cannot be shared after upload: `key_tree.py` has no join operation,
and `owner_client.py share` says so rather than pretending.

---

### PRE walkthrough

PRE users need registering (each gets an Umbral keypair alongside their RSA
one). Sharing is a separate, additive step — that is the point.

```bash
for u in alice bob carol dave; do
  curl -s -X POST $B/users/ -H 'Content-Type: application/json' -d "{\"username\":\"$u\"}"
done

# Upload: the DEK is sealed under alice's own key, on alice's machine.
python ../owner_client.py upload pre pre.pdf alice report.txt

# Share: one kfrag each, minted on alice's machine. The file is NOT re-encrypted.
for u in bob carol dave; do
  python ../owner_client.py share pre.pdf alice $u
done

python ../pre_recipient_client.py pre.pdf bob      # reads it, decrypting locally

# Revoke: deletes one row. Nothing is re-encrypted.
python ../owner_client.py revoke pre.pdf alice bob
# (equivalently, one request with no crypto on either side:)
#   curl -s -X POST $B/pre/revoke/ -H 'Content-Type: application/json' \
#     -d '{"file_id":"pre.pdf","owner":"alice","revoke":"bob"}'

python ../pre_recipient_client.py pre.pdf bob      # DENIED
python ../pre_recipient_client.py pre.pdf carol    # still readable
```

Check the claim yourself — the ciphertext on disk is byte-identical across the
revocation:

```bash
shasum -a 256 backend/media/pre/*.bin    # before and after: the same hash
```

---

## 5. Design notes worth reading before the walkthrough

These are the four places where wrapping the existing code in a server needed a
deliberate decision.

### The revocation protocol (read this first)

Both `naive_revoke()` and `revoke_bob()` need the **plaintext** in order to
re-encrypt under a new key. Where that decryption happens is the whole design
question, and this backend answers it client-side:

```
OWNER'S MACHINE (owner_client.py)                 SERVER
─────────────────────────────────                 ──────
                              1. GET /api/<mech>/file/<id>/?as_user=owner
                              ◄───────  ciphertext + the owner's OWN wrapped key
unwrap own DEK
decrypt locally
                              2. GET /api/users/<name>/public-key/
                              ◄───────  public keys of who keeps access
new DEK, re-encrypt,
re-wrap  (naive_revoke /
          revoke_bob run HERE)
                              3. POST /api/<mech>/commit-revoke/
                              ───────►  new ciphertext + new wrapped keys
                                        server stores them. No crypto runs.
```

**Plaintext never crosses the network.** Step 3's request body has an exact
field whitelist (`file_id`, `owner`, `revoked`, `blob_b64`, and the wrapped
keys) — there is no field through which plaintext *could* be sent, and the
service function it calls performs no decryption. `commit-revoke` does not call
`naive_revoke` or `revoke_bob`; it validates that the submitted recipient set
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
(upload_and_share, upload_with_tree,
 encrypt_dek_for_owner run HERE)
                              2. POST /api/<mech>/upload/
                              ───────►  ciphertext + wrapped keys / capsule
                                        server stores them. No crypto runs.
```

Sharing after upload follows the same shape and re-encrypts nothing:

| Mechanism | What the owner computes locally | What is sent | Cost |
| --------- | ------------------------------- | ------------ | ---- |
| naive | unwrap own DEK, wrap it under the newcomer's public key | one wrapped key | 1 unwrap + 1 wrap |
| tree  | — not supported: `key_tree.py` has no join operation | — | — |
| PRE   | mint a kfrag with the owner's Umbral secret key | one kfrag | 1 kfrag |

The server's upload and share handlers (`services.*_store_*`) validate and
write down what they are given. `vault/services.py` no longer imports
`encrypt_file`, `generate_dek`, `upload_and_share` or `upload_with_tree` at
all, and tests replay client-built requests with every key loader and cipher
patched to raise (§6).

Two integrity checks run server-side on PRE requests, both with public data
only: an upload's `owner_public_key` must be the one registered for the owner,
and a shared kfrag's signature must verify as a delegation from the file's
owner to the named recipient. A kfrag minted by someone else, or for someone
else, is rejected.

### a) Private keys are persisted — and that is the one remaining simulation

`users.User.__init__` generates a fresh 2048-bit keypair every call. A real
client app reads its key from local storage and therefore has the same key on
every run; this project has no separate client process with its own storage, so
`POST /api/users/` stores the private key as PEM in `UserAccount` and
`services.load_user()` rebuilds a genuine `users.User` from it. (The key
directory endpoint derives the RSA public key from that same stored key.)

**What this simulation is:** a stand-in for *a client app remembering its own
key across requests*. `owner_client.py` and `recipient_client.py` each call
`load_user()` / `load_umbral_secret_key()` for exactly one person — whoever is
running them — which is the moral equivalent of reading `~/.vault/alice.pem`.

**What it is not:** it is not a claim that the server should hold user keys. In
a real deployment the private key never leaves the client, and the only change
needed here would be where `load_user()` reads from.

**What it no longer excuses:** this caveat is about *where a user's own key
lives*. It is not load-bearing for any primary operation:

| Operation | Where the crypto runs | Plaintext on the network? |
| --------- | --------------------- | ------------------------- |
| **Upload** | **`owner_client.py`, on the owner's machine** | **never, in either direction** |
| **Share** | **`owner_client.py`, on the owner's machine** | **never, in either direction** |
| **Download** | **`recipient_client.py`, on the reader's machine** | **never, in either direction** |
| **Revocation** | **`owner_client.py`, on the owner's machine** | **never, in either direction** |

**Upload, share, revocation and download are all end-to-end-correct in the
primary flow.** The server stores and serves ciphertext, wrapped keys, capsules
and kfrags; every encryption and every use of a private key happens in the
client scripts. The only endpoints that still decrypt server-side are
quarantined behind `demo-` names (see §5b) and are used by exactly one test.

What is still simulated, and what the next phase removes: the client scripts
read their own private keys out of the server's database, and nothing
authenticates a caller — `owner` and `as_user` are whatever the request says.
So today "the server never receives plaintext" is true of the protocol, but
the server process could still decrypt, because it stores the keys. That is a
statement about key custody, not about what crosses the wire.

**The remaining mechanism-specific limitation is tree branch key custody.**
`key_tree.py` keeps node keys in module globals with no notion of client
custody, so the owner's client sends the two branch keys with a tree upload,
`TreeState` persists them in the database and the fetch endpoint hands a
member their own branch key. (Only the branch keys: the leaf and root keys
`key_tree` generates but never uses now stay on the owner's machine.) A server holding branch keys can decrypt
any tree file, so the tree mechanism is not confidential *against the server*
the way the naive mechanism's RSA wrapping is — even though, on the tree path
too, no plaintext crosses the wire. Fixing this would mean redesigning where
tree keys live, which is outside the "don't rewrite the crypto" constraint and
is deliberately left alone.

Note the asymmetry this creates, and that it is real: for the **naive**
mechanism the server genuinely cannot read a file (it would need an RSA private
key, and in a real deployment it would not have one). For the **tree**
mechanism it can, because it holds the branch keys. The client-side download
path does not change that; it only means the plaintext is not *additionally*
handed out over HTTP.

### b) ⚠️ The `demo-` endpoints — never use these

Two pairs of endpoints perform the old server-side behaviour:

* `POST /api/<mechanism>/demo-revoke-shortcut/` — decrypts the file using a
  private key the server should never have held, runs `naive_revoke()` /
  `revoke_bob()` in the server's own memory, and re-encrypts.
  **Plaintext exists server-side for the duration of the call.**
* `GET /api/<mechanism>/demo-download-shortcut/<file_id>/?as_user=` — decrypts
  server-side and returns the **plaintext over the network**, in a
  `content_utf8` / `content_b64` field.

There is deliberately no plain `/api/download/` endpoint any more; it was
renamed into the quarantined form above.

They exist for exactly one reason: so revocation and access control can be
demonstrated with a single `curl`, without running the client scripts. They
are:

* **not part of the system's design** — the real paths are fetch → local →
  commit (revoke) and fetch → local decrypt (download);
* **not called by any correctness test** — the integration tests all drive
  `owner_client.py` / `recipient_client.py`. Exactly one test touches these
  endpoints, `test_demo_shortcut_not_for_production`, and its docstring says why;
* **loudly self-identifying** — both 200 responses include a `warning` field
  saying what they just did.

Never call them from application code. If you are evaluating whether this
system is end-to-end encrypted, these endpoints are not evidence either way —
look at `owner_client.py`, `recipient_client.py`, and
`services.naive_commit_revoke` / `tree_commit_revoke`.

### c) Tree revocation only supports `bob`

`revoke_bob()` hardcodes both the user removed and the branch rotated (`n1`).
Generalising it would mean rewriting the crypto, which was explicitly out of
scope, so `owner_client.revoke_tree()` refuses any other username rather than
silently rotating the wrong branch. The naive mechanism has no such limit.

### d) Why the owner gets more from the tree fetch than an ordinary member

For the naive mechanism the fetch returns only the caller's own wrapped key.
For the tree, the **owner** also receives the branch keys and the tree topology
— because in a key-tree (LKH-style) scheme the owner *is* the group manager,
and rotating a branch requires re-wrapping the new DEK under every branch key.
Ordinary members get only their own branch's wrapped key. Per-user leaf keys
are never handed to anyone.

`owner_client.py` re-wraps for other recipients using **public keys only**,
fetched from `/api/users/<name>/public-key/`, and builds `wrap_only_user()`
objects whose `private_key` is `None` — so the owner's machine provably never
holds another user's private key.

## 6. What the tests cover

`vault/tests/test_naive_api.py` and `vault/tests/test_key_tree_api.py`
(83 tests total) mirror the scenarios in each module's `__main__` demo, driven
through real requests. **Every upload, share and revocation uses
`owner_client.py` and every access check uses `recipient_client.py`**, via a
transport that wraps DRF's `APIClient`, so the client code that ships is the
client code under test.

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
  upload gets a 400 on all three mechanisms
* naive share-after-upload: grants access, re-encrypts nothing, leaves every
  other wrapped key byte-identical, owner-only, no double share, and a user
  added later can still be revoked
* a tree file cannot be shared after upload; a tree upload that puts a member
  on the wrong branch is rejected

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
  denied the owner-only fields; a tree member receives only their own branch key
* a revoked user cannot decrypt locally either — revocation holds against a
  client doing its own decryption
* commit validation: extra recipient rejected, non-owner rejected, unchanged
  ciphertext rejected
* naive stores one wrapped key per user; tree stores two, per branch,
  regardless of user count
* tree state does not leak between files or between requests
* error paths: unknown file (404), missing `as_user` (400), unregistered user
  (400), wrong-mechanism endpoint, double revocation, non-owner revocation
* `test_demo_shortcut_not_for_production` — the single test that touches the
  demo endpoint, documenting what it is and asserting it warns about itself

`vault/tests/test_pre_api.py` (42 tests) plus `test_pre_sharing.py` (17 unit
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
python -m unittest test_pre_sharing     # 17
cd backend && python manage.py test vault   # 125
cd backend && python manage.py test         # 168 (vault + console)
```

---

## 7. Mechanism 3: proxy re-encryption (PRE)

### The protocol

The file encryption is **unchanged** — a DEK from `file_crypto.generate_dek()`,
used with `encrypt_file()`, exactly as the other two mechanisms do. What changes
is how the DEK is shared and un-shared.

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
             recipient (locally):  decrypt_file(blob, DEK)

4. REVOKE    DELETE the kfrag row.  That is the whole operation.
```

### Cost comparison

| | naive | tree | **PRE** |
| --- | --- | --- | --- |
| Keys stored per file | one per recipient | one per branch | **one capsule + one kfrag per recipient** |
| Revoke: re-encrypt file? | yes | yes | **no** |
| Revoke: new DEK? | yes | yes | **no** |
| Revoke: others' keys change? | all of them | everyone on the branch | **none** |
| Revoke cost | O(n) | O(log n) | **O(1)** |
| Crypto ops on revoke | 1 + n | 3 | **0** |
| Share after upload | 1 unwrap + 1 wrap | not supported | 1 kfrag |
| Share: re-encrypt file? | no | — | no |

`python benchmark.py` prints this as three series; the PRE column is flat zero.

### Tradeoffs — the honest accounting

PRE's O(1) revocation is real, and it is not free. Three costs:

**1. Sharing requires the owner to be online.** Minting a kfrag needs the
owner's Umbral *secret* key, which now genuinely lives only in the owner's
client flow — so a new recipient cannot be added while the owner is offline.
(The naive mechanism has the same property: sharing needs the owner to unwrap
the DEK.) A key tree with a join operation would not have this problem: a new
member could slot into an existing branch without the owner doing anything —
though `key_tree.py` as written has no join at all. If
your workload is share-heavy and revoke-light, the tree may be the better
trade; PRE wins when revocations are frequent or groups are large.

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
| Server learns the DEK? | no (naive) / yes (tree, see §5a) | **no, ever** |

What PRE *does* guarantee unconditionally is confidentiality: the proxy never
learns the DEK or the plaintext, no matter how it behaves. What it does not
guarantee unconditionally is *revocation*, which depends on the proxy following
the protocol. That is a genuinely weaker property than the tree's key rotation,
and it is the price of the O(1) revoke.

**3. Threshold configuration.** `create_kfrags(..., threshold=1, shares=1)` is
the degenerate single-proxy case this project uses, and it is what makes
point 2 as sharp as it is. Umbral's real design splits delegation across N
proxies with a T-of-N threshold, so no single proxy can unilaterally re-enable
a revoked user — you would need T of them to collude. That is how NuCypher
deploys it. A single-server study project cannot demonstrate that, so the
1-of-1 configuration here should be read as "the weakest possible PRE trust
model", not as PRE's ceiling.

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
touch no private key and no plaintext, exactly as before. (The server's
*database* still holds users' keys, as the §5a simulation of client key
storage; no request handler in the primary flow loads them.)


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

Register a few users first (the UI does not create them):

```bash
for u in alice bob carol dave; do
  curl -s -X POST http://127.0.0.1:8000/api/users/ \
    -H 'Content-Type: application/json' -d "{\"username\":\"$u\"}"
done
```

### ⚠️ What "acting as a user" actually means here

`owner_client.py` and `recipient_client.py` were written to be **a user's own
local device** talking to the server over HTTP. The console runs **in the same
process as the server**. So when a page "acts as Alice", it is *simulating*
Alice's local app, not being one.

The client logic itself is genuine — the same unmodified functions, driven
through the same endpoints. What is simulated is the *device separation*: the
network hop is replaced by an in-process call through Django's URL resolver
(`console/transport.py`). That is a legitimate way to demonstrate the system,
but it is a weaker claim than a real deployment makes, so the UI states it on
every page where it applies rather than letting you assume otherwise.

### The two banners

Every page that can produce plaintext carries exactly one of these, and they
are deliberately different colours so the guarantee is never ambiguous:

| Banner | Colour | Shown on | What it means |
| --- | --- | --- | --- |
| **Demonstration mode** | amber | pages running `owner_client` / `recipient_client` logic | *"this page simulates &lt;username&gt;'s local device for demo purposes. In a real deployment, this step (encrypting, decrypting or re-wrapping keys) would run on that user's own device, not on this server."* The crypto is real; the device boundary is simulated. |
| **Demo shortcut** | red | pages calling a `/api/*/demo-*-shortcut/` endpoint | *"the server decrypts this file directly. Not part of the real E2EE design."* The server genuinely holds the plaintext. |

Pages that show **neither** banner run no client code and no cryptography: the
dashboard and the mechanisms page. The upload page and every file's detail page
carry the amber banner, because uploading and sharing run `owner_client.py` in
the console process — a PRE file's *revoke* button still performs zero
cryptographic operations, but its *share* button mints a kfrag with the owner's
secret key.

One thing the amber banner on the upload page should not be read as hiding:
your browser sends the file to the console, and the console encrypts it on the
owner's behalf before calling the API. The vault API receives only ciphertext;
the console process, standing in for the owner's device, does see the file.

This is enforced, not just documented.
`console/tests.py::BannerDisclosureTests::test_every_page_that_decrypts_shows_exactly_one_banner`
walks every page in the console, and if a rendered page contains the demo
file's plaintext without carrying one of the two banners, the test fails. A
sibling test asserts no page shows both at once.

### What each page demonstrates

| Page | Shows |
| --- | --- |
| `/` | every file, its mechanism, owner, members, and a hash of its stored ciphertext |
| `/upload/` | upload under any of the three mechanisms, encrypted by `owner_client.upload()` |
| `/file/<id>/` | members, per-member **Revoke**, **Share** (naive and PRE), and — after either — a before/after comparison of what actually changed and what crossed the wire |
| `/view-as/` | read a file as any user via the real client scripts; explicit **Access Denied** for revoked users |
| `/view-as/shortcut/` | the same read done server-side, for contrast, under the red banner |
| `/mechanisms/` | the §5/§7 cost comparison, with live branch keys and kfrag lists |

The revocation result panel on `/file/<id>/` is the clearest demonstration of
the three mechanisms' differences:

* **naive** — ciphertext hash changes (whole file re-encrypted, keys re-wrapped
  for every survivor)
* **tree** — ciphertext hash changes, and a table shows **which branch key
  rotated and which did not** (`n1` rotated, `n2` untouched)
* **PRE** — ciphertext hash is **identical**, and the panel reports
  *"0 cryptographic operations — one kfrag row deleted"*

### Scope

The console is a demonstration surface, not an application. It has no
authentication: anyone can act as anyone, which is the point — it exists to let
you watch access control succeed and fail. It never creates users, and it adds
no cryptography of its own; `console/views.py` delegates every operation to
code that already existed.