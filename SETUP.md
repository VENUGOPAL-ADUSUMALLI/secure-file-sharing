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
python -m unittest test_pre_sharing                # 17 tests
cd backend && python manage.py test                # 168 tests (vault + console)
```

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
