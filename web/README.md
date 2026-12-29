# SecureShare web app

The browser client for the vault API. Everything cryptographic happens here,
in the browser: keys are generated and unlocked here, files are encrypted and
decrypted here. The server receives ciphertext, wrapped keys and key fragments
only, exactly as it does from the Python clients.

## Run it

```bash
cd web
npm install
npm run build              # writes web/dist
cd ../backend
python manage.py migrate
python manage.py runserver 127.0.0.1:8001
```

Open http://127.0.0.1:8001/app/ . The demonstration console stays at `/`.

For development with live reload, run the Django server as above and, in a
second terminal, `npm run dev`; open http://localhost:5173/app/ . Requests to
`/api` are forwarded to `http://127.0.0.1:8001` (set `VAULT_API` to change it).

## What works in the browser

| | Naive | Key tree | Proxy re-encryption | Attribute-based |
| --- | --- | --- | --- | --- |
| Upload, read, share, remove access | yes | yes, any group size | yes, including T-of-N | not yet |

Files are interchangeable with the Python clients: either side reads what the
other uploads.

## Accounts

* **Create account** makes an RSA-2048 key pair and an Umbral key pair in the
  browser, encrypts the private halves with AES-256-GCM under a key derived
  from the password (PBKDF2-SHA256, 600,000 iterations), and registers the
  public keys plus that encrypted bundle. The server never sees the password.
* **Sign in** downloads the bundle, unlocks it locally, then signs the
  server's login challenge. A wrong password fails before any login request.
* **Recovery file**: the same keys locked under a random recovery code shown
  once. The only way back in after a forgotten password.
* The unlocked keys and login token live in `sessionStorage`: this tab only,
  cleared on sign-out or when the tab closes.

## Limits

* The encrypted bundle is served to anyone who asks for it by username (it is
  needed before login), so it can be attacked by guessing passwords offline.
  The defence is the slow key derivation and a long password.
* The app's JavaScript is served by the same server it does not trust with
  data. A malicious server could serve altered code. This is true of every
  web-delivered end-to-end encrypted app.
* The activity log and "verified" marks are kept in this browser only.
* Downloads are assembled in memory before being saved; very large files need
  the Python client.

## Tests

```bash
npm test                                                  # skips without a server
VAULT_TEST_SERVER=http://127.0.0.1:8001 npm test          # end to end, creates test users
```
