# SETUP.md — fresh terminal → running `benchmark.py`

Every command below was executed in a fresh `zsh -l` login shell on this
machine and verified to work. See the notes at the bottom for *why* each step
is there.

---

## A. Normal case — the venv already exists

This is what you want 99% of the time. **Rust is not needed here.**

```bash
cd /Users/venugopal/Documents/study-project
source env/bin/activate
python benchmark.py
```

To run the demonstration console UI instead:

```bash
cd /Users/venugopal/Documents/study-project
source env/bin/activate
cd backend
python manage.py migrate          # first time only
python manage.py runserver        # open http://127.0.0.1:8000/
```

Sanity check that you are on the right interpreter (should say 3.11.16, and the
path must be inside `env/`):

```bash
python --version && which python
```

---

## B. The venv is missing or broken — rebuild from scratch

**Rust IS required here**, because `umbral-pre` has no macOS arm64 wheel and
must be compiled. rustup was installed with `--no-modify-path`, so `cargo` is
*not* on your PATH by default — you have to source it:

```bash
cd /Users/venugopal/Documents/study-project

# 1. Put cargo on PATH for this shell (required — see note 2)
source "$HOME/.cargo/env"
cargo --version                      # expect: cargo 1.98.x

# 2. Build the venv on Python 3.11 (NOT 3.14 — see note 1)
python3.11 -m venv env
source env/bin/activate
python --version                     # expect: Python 3.11.16

# 3. Install everything (compiles umbral-pre, ~30s)
pip install --upgrade pip
pip install -r requirements.txt

# 4. Run it
python benchmark.py
```

---

## C. One-time machine setup (already done on this machine)

Only needed on a new machine:

```bash
brew install python@3.11
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
```

---

## Verifying your environment

```bash
source env/bin/activate
python --version                                   # Python 3.11.16
python -c "import umbral_pre; print('umbral_pre OK')"
python -c "import django; print(django.get_version())"   # 5.2.17
python -c "import cryptography; print(cryptography.__version__)"  # 50.0.1
```

Full test suites:

```bash
python -m unittest test_pre_sharing test_lkh_tree test_abe_sharing test_chunked_crypto   # 97 tests
cd backend && python manage.py test                # 423 tests (vault + console)
```

Two groups of tests are **skipped rather than failed** when their optional
packages are missing, so a plain `pip install -r requirements.txt` setup
reports 15 skipped of the 97 and 56 skipped of the 423:

* the ABE tests, without `charm-crypto` (section D) — 15 unit, 50 Django;
* the S3 tests, without the deployment packages (section E) — 6 Django.

---

## D. Optional: attribute-based encryption (`charm-crypto`)

Only the fourth mechanism (ABE) needs this. Everything else runs without it.

`charm-crypto-framework` is a Python package built on two C libraries, GMP and
PBC. GMP comes from the system package manager; PBC usually has to be built
from source. On Ubuntu / Debian:

```bash
# 1. build tools and GMP
sudo apt-get update
sudo apt-get install -y build-essential autoconf automake libtool autoconf-archive \
     flex bison libgmp-dev libssl-dev python3.11-dev git

# 2. PBC, from source
git clone --depth 1 https://github.com/blynn/pbc.git /tmp/pbc
cd /tmp/pbc && autoreconf -fi && ./configure && make -j2 && sudo make install && sudo ldconfig

# 3. the Python package, into the project's virtualenv
cd -                                     # back to the project
source env/bin/activate
pip install -r requirements-abe.txt      # or: uv pip install -r requirements-abe.txt

# 4. check
python -c "import abe_sharing; print('ABE available:', abe_sharing.AVAILABLE)"
python abe_sharing.py                    # a small end-to-end demo
```

On macOS: `brew install gmp pbc openssl@3`, then step 3.

If `python3.11-dev` is not available from apt (the project's Python came from
`uv`), leave it out of step 1: `uv`-managed Pythons ship their own headers.

---

## E. Optional: deployment packages (PostgreSQL, S3, Docker)

Nothing here is needed to develop or to run the main tests. It is for running
the server the way it would be deployed — see `DEPLOY.md` for the whole story.

```bash
source env/bin/activate
pip install -r requirements-deploy.txt     # django-storages, boto3, psycopg, gunicorn
pip install -r requirements-test.txt       # moto: an in-memory imitation of S3

cd backend && python manage.py test vault.tests.test_deployment   # 21 tests, none skipped
```

With these installed the 6 S3 tests run instead of skipping. They talk to
`moto`, not to AWS: no account, no credentials and no network are involved.

To run the whole stack (API + PostgreSQL + an S3-compatible store) in Docker:

```bash
cp .env.example .env          # then set DJANGO_SECRET_KEY in it
docker compose up --build
```

---

## F. Running the benchmark

```bash
source env/bin/activate
pip install -r requirements-bench.txt     # matplotlib -- only needed for the charts
python benchmark.py --quick               # about a minute
python benchmark.py                       # the full standard run, a few minutes
```

It writes tables, CSVs and charts to `benchmark_results/`. The first standard
run generates about a thousand user identities (RSA keys are slow to make) and
caches them in `.bench-keys/`, which is git-ignored; later runs reuse them.
ABE is measured if `charm-crypto` is installed and left out otherwise. See
BACKEND.md section 13 for how to read the results.

---

## Notes — why each step exists

1. **Python 3.11, not 3.14.** `umbral-pre` 0.11.0 compiles against `pyo3 0.18`,
   which supports CPython ≤ 3.11. The old 3.14 venv was deleted. Django is
   pinned to **5.2.17 LTS** for the same reason — Django 6.x requires Python
   ≥ 3.12, so it cannot be used alongside `umbral-pre`.

2. **`source "$HOME/.cargo/env"` is only needed when pip has to BUILD
   `umbral-pre`.** Verified both directions on this machine:

   | Situation | Rust needed? | Verified result |
   | --- | --- | --- |
   | Running `benchmark.py` with the venv already built | **No** | ran fine with `cargo not found` |
   | `pip install` with a warm pip wheel cache | No | installed from cached wheel |
   | `pip install` with a cold cache and no cargo on PATH | **Yes** | `error: failed-wheel-build-for-install` |
   | `pip install` with a cold cache and cargo sourced | — | built a wheel in ~21s ✅ |

   Because you cannot easily tell whether your pip cache is warm, **always
   source it before a rebuild**. It is harmless when unnecessary.

3. **`python3.11` is already on PATH** (`/opt/homebrew/bin/python3.11`), so no
   extra setup is needed for step B.2.

4. **You do not need to permanently add cargo to your shell profile.** rustup
   was deliberately installed with `--no-modify-path` so it did not edit your
   `.zshrc`. If you would rather have it always available, add
   `source "$HOME/.cargo/env"` to `~/.zshrc` yourself.
