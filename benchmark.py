"""
benchmark.py -- measure the four revocation mechanisms on the REAL code.

The earlier version of this file timed a simplified model: AES operations
standing in for key wraps, a dictionary pop standing in for a PRE revocation.
This one runs the shipped system.  Every number comes from the same client
functions a user runs (owner_client.py, recipient_client.py) talking to the
same server code (the Django API in backend/), with real RSA, Umbral, key-tree
and ABE operations and real files.

What is measured
----------------
  groups     upload, read, share-one-more and revoke-one, as the group grows
  files      revoke-one (and upload / read) as the FILE grows, group fixed
  threshold  proxy re-encryption split T-of-N across proxies
  manyfiles  giving one new person access to F existing files

For every operation it records:

  total_ms    wall-clock time of the whole operation
  client_ms   the part spent on the user's device (all the cryptography)
  server_ms   the part spent inside the server handling its requests
  key_ops     how many key operations the mechanism reported doing
  requests    HTTP requests made
  bytes_up    bytes sent to the server

How it is measured -- and what that means for the numbers
---------------------------------------------------------
Client and server run in ONE process on ONE machine: requests go through
Django's test client, not a network.  So:

  * the times are compute + local storage only.  There is NO network latency
    or bandwidth limit in them.  `bytes_up` and `requests` are what a real
    network would add cost in proportion to.
  * the database is a throwaway SQLite file and blobs go to a temp directory.
  * absolute times depend on this machine; the SHAPE of each curve -- how cost
    grows with group size or file size -- is what carries over.

Usage
-----
    python benchmark.py                 # standard run, a few minutes
    python benchmark.py --quick         # small sizes, about a minute
    python benchmark.py --full          # larger groups and files, much longer
    python benchmark.py --only groups,files
    python benchmark.py --charts-only   # redraw charts from the last results

Where results go
----------------
Each run writes results.json, tables.md, one CSV per experiment and (if
matplotlib is installed -- requirements-bench.txt) PNG charts:

    benchmark_results/            the complete standard run -- the reference
    benchmark_results/quick/      --quick
    benchmark_results/full/       --full
    .../partial/                  any run limited with --only
    --out DIR                     anywhere else you say

ABE is included when charm-crypto is installed and skipped otherwise.

Generating 2048-bit RSA keys for a thousand users is slow, so user identities
are cached in .bench-keys/ (git-ignored) and reused by later runs.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import io
import json
import os
import platform
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "benchmark_results"
KEY_CACHE = ROOT / ".bench-keys"

MECHANISMS = ["naive", "tree", "pre", "abe"]
LABELS = {"naive": "Naive", "tree": "Key tree", "pre": "PRE", "abe": "ABE"}

PROFILES = {
    #            group sizes                 ABE cap  file sizes (MiB)   reps  many-files
    "quick":    ([4, 16, 64],                64,      [1, 8],            3,    [1, 4, 16]),
    "standard": ([4, 16, 64, 256, 1024],     256,     [1, 16, 64, 256],  3,    [1, 4, 16, 64]),
    "full":     ([4, 16, 64, 256, 1024, 4096], 1024,  [1, 16, 64, 256, 1024], 5, [1, 4, 16, 64, 256]),
}
FILE_GROUP = 8                      # group size for the file-size experiment
SPLITS = [(1, 1), (2, 3), (3, 5), (5, 5)]
SMALL_FILE = b"Quarterly financial report - confidential.\n" * 100     # ~4 KiB


# ===========================================================================
# The harness: the real server, in this process
# ===========================================================================


class Harness:
    """Starts the Django server in-process on a throwaway database and blob store."""

    def __init__(self):
        self.workdir = Path(tempfile.mkdtemp(prefix="vault-bench-"))
        self.keystore = self.workdir / "keys"
        self.keystore.mkdir()
        os.environ["VAULT_KEYSTORE_DIR"] = str(self.keystore)
        os.environ["DATABASE_URL"] = f"sqlite:///{self.workdir / 'bench.sqlite3'}"
        os.environ.pop("VAULT_STORAGE", None)
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "backend.settings")
        sys.path.insert(0, str(ROOT / "backend"))

        import django
        from django.conf import settings

        django.setup()
        settings.MEDIA_ROOT = str(self.workdir / "media")
        settings.ALLOWED_HOSTS = ["testserver"]
        from django.core.management import call_command

        call_command("migrate", verbosity=0, interactive=False)
        # A refused read (403) is an expected outcome here, not something to log.
        import logging

        logging.getLogger("django.request").setLevel(logging.ERROR)

        self.registered: set[str] = set()
        self._counter = 0

    def close(self):
        shutil.rmtree(self.workdir, ignore_errors=True)

    # -- users ---------------------------------------------------------------

    def member(self, index: int) -> str:
        return f"m{index:05d}"

    def ensure_members(self, count: int, transport) -> list[str]:
        """Register members m00000 .. m<count-1>, reusing cached key files."""
        import client_keystore
        import owner_client

        KEY_CACHE.mkdir(exist_ok=True)
        names = [self.member(i) for i in range(count)]
        fresh = 0
        for name in names:
            if name in self.registered:
                continue
            cached = KEY_CACHE / f"{name}.json"
            target = client_keystore.path_for(name)
            if cached.exists() and not target.exists():
                shutil.copyfile(cached, target)
                target.chmod(0o600)
            with quiet():
                owner_client.register(name, transport=transport)
            if not cached.exists():
                shutil.copyfile(target, cached)
                fresh += 1
            self.registered.add(name)
        if fresh:
            print(f"    (generated and cached {fresh} new user identities)")
        return names

    def new_owner(self, transport) -> str:
        """A brand-new owner, so every configuration starts from a clean slate."""
        import owner_client

        self._counter += 1
        name = f"owner{self._counter:04d}"
        with quiet():
            owner_client.register(name, transport=transport)
            transport.act_as(name)
        return name


@contextlib.contextmanager
def quiet():
    """The client modules print progress lines; keep them out of the output."""
    with contextlib.redirect_stdout(io.StringIO()):
        yield


def make_transport():
    """A client transport over Django's test client that meters what crosses it."""
    import owner_client
    from rest_framework.test import APIClient

    class MeteredTransport(owner_client.Session):
        def __init__(self):
            self.client = APIClient()
            self.reset()

        def reset(self):
            self.requests = 0
            self.bytes_up = 0
            self.bytes_down = 0
            self.server_seconds = 0.0

        def _auth(self):
            return {f"HTTP_{k.upper()}": v for k, v in self.auth_headers().items()}

        def _timed(self, call, sent: int):
            start = time.perf_counter()
            response = call()
            self.server_seconds += time.perf_counter() - start
            self.requests += 1
            self.bytes_up += sent
            return response

        @staticmethod
        def _body(response):
            return response.data if hasattr(response, "data") else {}

        def get(self, path, params=None):
            response = self._timed(lambda: self.client.get(path, params or {}, **self._auth()), 0)
            self.bytes_down += len(getattr(response, "content", b"") or b"")
            return response.status_code, self._body(response)

        def post_json(self, path, payload):
            sent = len(json.dumps(payload))
            response = self._timed(
                lambda: self.client.post(path, payload, format="json", **self._auth()), sent)
            return response.status_code, self._body(response)

        def put_bytes(self, path, data, headers=None):
            extra = {"HTTP_" + k.upper().replace("-", "_"): v for k, v in (headers or {}).items()}
            response = self._timed(
                lambda: self.client.put(path, data=bytes(data),
                                        content_type="application/octet-stream",
                                        **extra, **self._auth()), len(data))
            return response.status_code, self._body(response)

        def delete(self, path):
            response = self._timed(lambda: self.client.delete(path, **self._auth()), 0)
            return response.status_code, self._body(response)

        def get_stream(self, path):
            response = self._timed(lambda: self.client.get(path, **self._auth()), 0)
            if response.status_code >= 400:
                return response.status_code, self._body(response)

            def pieces():
                # Reading the stream IS server work (it reads storage), so it
                # is timed as such.
                iterator = iter(response.streaming_content)
                while True:
                    start = time.perf_counter()
                    try:
                        piece = next(iterator)
                    except StopIteration:
                        return
                    finally:
                        self.server_seconds += time.perf_counter() - start
                    self.bytes_down += len(piece)
                    yield piece

            return response.status_code, pieces()

    return MeteredTransport()


def measure(transport, operation) -> dict:
    """Run `operation()` once and return its costs."""
    transport.reset()
    start = time.perf_counter()
    with quiet():
        result = operation()
    total = time.perf_counter() - start
    return {
        "total_ms": total * 1000,
        "client_ms": (total - transport.server_seconds) * 1000,
        "server_ms": transport.server_seconds * 1000,
        "requests": transport.requests,
        "bytes_up": transport.bytes_up,
        "key_ops": key_ops(result),
        "_result": result,
    }


def key_ops(result) -> int | None:
    """How many key operations the mechanism says it performed."""
    if not isinstance(result, dict):
        return None
    for field in ("key_wraps", "key_encryptions", "keys_reissued"):
        if field in result:
            return result[field]
    if result.get("mechanism") == "pre" and "revoked" in result:
        return 0
    return None


def median_row(samples: list[dict]) -> dict:
    """Median of each numeric field across repetitions."""
    row = {}
    for field in ("total_ms", "client_ms", "server_ms", "requests", "bytes_up", "key_ops"):
        values = [s[field] for s in samples if s.get(field) is not None]
        row[field] = statistics.median(values) if values else None
    row["reps"] = len(samples)
    return row


# ===========================================================================
# The operations, one name per mechanism
# ===========================================================================


def do_upload(mechanism, file_id, owner, source, recipients, transport, split=(1, 1)):
    import owner_client

    return owner_client.upload(mechanism, file_id, owner, source, recipients,
                               threshold=split[0], shares=split[1], transport=transport)


def do_read(mechanism, file_id, reader, transport, destination=None):
    import pre_recipient_client
    import recipient_client

    module = pre_recipient_client if mechanism == "pre" else recipient_client
    extra = {} if mechanism == "pre" else {"mechanism": mechanism}
    if destination is not None:
        got = module.download_to(file_id, reader, destination, transport=transport, **extra)
    else:
        got = module.download(file_id, reader, transport=transport, **extra)
    if got is None:
        raise RuntimeError(f"{reader} could not read {file_id} ({mechanism})")
    return got


def do_denied(mechanism, file_id, reader, transport) -> bool:
    import pre_recipient_client
    import recipient_client

    module = pre_recipient_client if mechanism == "pre" else recipient_client
    with quiet():
        return module.download(file_id, reader, transport=transport) is None


def available_mechanisms() -> list[str]:
    import abe_sharing

    if abe_sharing.AVAILABLE:
        return list(MECHANISMS)
    print("NOTE: charm-crypto is not installed, so ABE is skipped (SETUP.md section D).")
    return [m for m in MECHANISMS if m != "abe"]


# ===========================================================================
# Experiment 1: everything, as the GROUP grows
# ===========================================================================


def run_groups(harness, sizes, abe_cap, reps) -> list[dict]:
    import owner_client

    rows = []
    transport = make_transport()
    mechanisms = available_mechanisms()
    for n in sizes:
        members = harness.ensure_members(n + reps, transport)
        group, newcomers = members[:n - 1], members[n - 1:n - 1 + reps]
        for mechanism in mechanisms:
            if mechanism == "abe" and n > abe_cap:
                continue
            owner = harness.new_owner(transport)
            for name in group[:1]:
                with quiet():
                    transport.act_as(name)          # log in outside the timings
            with quiet():
                transport.act_as(owner)
            file_id = f"{mechanism}-{n}.bin"

            upload = measure(transport, lambda: do_upload(
                mechanism, file_id, owner, SMALL_FILE, group, transport))
            read = median_row([measure(transport, lambda: do_read(
                mechanism, file_id, group[0], transport)) for _ in range(reps)])

            # Each repetition revokes one member (n -> n-1) and then adds one
            # (n-1 -> n), so every measurement is taken at the stated size.
            # group[0] is never revoked: it is the reader used above and below.
            victims = (group[1:][::-1] + newcomers)[:reps]
            revokes, shares = [], []
            for victim, newcomer in zip(victims, newcomers):
                revokes.append(measure(transport, lambda: owner_client.revoke(
                    file_id, owner, victim, mechanism, transport=transport)))
                shares.append(measure(transport, lambda: owner_client.share(
                    file_id, owner, newcomer, mechanism, transport=transport)))
            revoke, share = median_row(revokes), median_row(shares)

            # A benchmark of a revocation that does not revoke is worthless.
            assert do_denied(mechanism, file_id, victims[0], transport), "revocation failed"
            with quiet():
                assert do_read(mechanism, file_id, group[0], transport) == SMALL_FILE

            for operation, row in (("upload", median_row([upload])), ("read", read),
                                   ("share", share), ("revoke", revoke)):
                rows.append({"experiment": "groups", "operation": operation,
                             "mechanism": mechanism, "group": n, **row})
            print(f"    n={n:<5} {LABELS[mechanism]:<9} upload {upload['total_ms']:9.1f} ms   "
                  f"read {read['total_ms']:7.1f}   share {share['total_ms']:7.1f}   "
                  f"revoke {revoke['total_ms']:9.1f} ms  ({fmt_ops(revoke['key_ops'])} key ops)")
    return rows


def fmt_ops(value):
    return "-" if value is None else f"{value:g}"


# ===========================================================================
# Experiment 2: revocation as the FILE grows
# ===========================================================================


def run_files(harness, sizes_mib) -> list[dict]:
    import owner_client

    rows = []
    transport = make_transport()
    members = harness.ensure_members(FILE_GROUP, transport)
    group = members[:FILE_GROUP - 1]
    for name in group:
        with quiet():
            transport.act_as(name)
    block = os.urandom(1024 * 1024)
    for size in sizes_mib:
        source = harness.workdir / f"source-{size}.bin"
        with open(source, "wb") as handle:
            for _ in range(size):
                handle.write(block)
        for mechanism in available_mechanisms():
            owner = harness.new_owner(transport)
            file_id = f"{mechanism}-{size}mib.bin"
            out = harness.workdir / "read.out"

            upload = measure(transport, lambda: do_upload(
                mechanism, file_id, owner, source, group, transport))
            read = measure(transport, lambda: do_read(
                mechanism, file_id, group[0], transport, out))
            revoke = measure(transport, lambda: owner_client.revoke(
                file_id, owner, group[-1], mechanism, transport=transport))
            assert do_read(mechanism, file_id, group[0], transport, out) == size * 1024 * 1024
            out.unlink(missing_ok=True)

            for operation, sample in (("upload", upload), ("read", read), ("revoke", revoke)):
                rows.append({"experiment": "files", "operation": operation,
                             "mechanism": mechanism, "group": FILE_GROUP, "file_mib": size,
                             **median_row([sample])})
            print(f"    {size:>5} MiB {LABELS[mechanism]:<9} upload {upload['total_ms']/1000:7.2f} s   "
                  f"read {read['total_ms']/1000:7.2f} s   revoke {revoke['total_ms']/1000:8.3f} s")
        source.unlink()
        shutil.rmtree(harness.workdir / "media", ignore_errors=True)
    return rows


# ===========================================================================
# Experiment 3: PRE split T-of-N across proxies
# ===========================================================================


def run_threshold(harness, reps) -> list[dict]:
    import owner_client

    rows = []
    transport = make_transport()
    members = harness.ensure_members(FILE_GROUP + reps, transport)
    group, newcomers = members[:FILE_GROUP - 1], members[FILE_GROUP - 1:FILE_GROUP - 1 + reps]
    for name in members[:FILE_GROUP - 1 + reps]:
        with quiet():
            transport.act_as(name)
    for threshold, shares in SPLITS:
        owner = harness.new_owner(transport)
        file_id = f"pre-{threshold}of{shares}.bin"
        with quiet():
            do_upload("pre", file_id, owner, SMALL_FILE, group, transport, (threshold, shares))
        read = median_row([measure(transport, lambda: do_read(
            "pre", file_id, group[0], transport)) for _ in range(reps)])
        revoke_samples, share_samples = [], []
        for victim, newcomer in zip(group[1:][::-1], newcomers):
            revoke_samples.append(measure(transport, lambda: owner_client.revoke(
                file_id, owner, victim, "pre", transport=transport)))
            share_samples.append(measure(transport, lambda: owner_client.share(
                file_id, owner, newcomer, "pre", transport=transport)))
        revoke, share = median_row(revoke_samples), median_row(share_samples)
        assert do_denied("pre", file_id, group[-1], transport)
        for operation, row in (("read", read), ("share", share), ("revoke", revoke)):
            rows.append({"experiment": "threshold", "operation": operation, "mechanism": "pre",
                         "split": f"{threshold}-of-{shares}", "threshold": threshold,
                         "shares": shares, **row})
        print(f"    {threshold}-of-{shares}   share {share['total_ms']:7.1f} ms   "
              f"read {read['total_ms']:7.1f} ms   revoke {revoke['total_ms']:6.1f} ms "
              f"({revoke['requests']:g} requests)")
    return rows


# ===========================================================================
# Experiment 4: one new person, F existing files
# ===========================================================================


def run_manyfiles(harness, counts) -> list[dict]:
    """Give ONE newcomer access to F files that already exist.

    naive / tree / PRE share file by file.  ABE files are uploaded under a
    policy ("team"), so the newcomer is issued ONE key and can read them all.
    """
    import owner_client

    rows = []
    transport = make_transport()
    members = harness.ensure_members(FILE_GROUP + 1, transport)
    group, newcomer = members[:FILE_GROUP - 1], members[FILE_GROUP]
    with quiet():
        transport.act_as(newcomer)
    for count in counts:
        for mechanism in available_mechanisms():
            owner = harness.new_owner(transport)
            files = [f"{mechanism}-many{count}-{i}.bin" for i in range(count)]
            with quiet():
                if mechanism == "abe":
                    for name in [owner, *group]:
                        owner_client.grant_attributes(owner, name, ["team"], transport=transport)
                    for file_id in files:
                        owner_client.upload_abe(file_id, owner, SMALL_FILE, "team",
                                                transport=transport)
                else:
                    for file_id in files:
                        do_upload(mechanism, file_id, owner, SMALL_FILE, group, transport)

            if mechanism == "abe":
                def operation():
                    return owner_client.grant_attributes(owner, newcomer, ["team"],
                                                         transport=transport)
            else:
                def operation():
                    for file_id in files:
                        owner_client.share(file_id, owner, newcomer, mechanism,
                                           transport=transport)
            sample = measure(transport, operation)
            with quiet():
                for file_id in (files[0], files[-1]):
                    assert do_read(mechanism, file_id, newcomer, transport) == SMALL_FILE
            sample["key_ops"] = 1 if mechanism == "abe" else count
            rows.append({"experiment": "manyfiles", "operation": "share",
                         "mechanism": mechanism, "files": count, **median_row([sample])})
            print(f"    {count:>4} files  {LABELS[mechanism]:<9} {sample['total_ms']:9.1f} ms   "
                  f"{sample['requests']:>4} requests")
    return rows


# ===========================================================================
# Output: JSON, CSV, a Markdown summary
# ===========================================================================

FIELDS = ["experiment", "operation", "mechanism", "group", "file_mib", "split", "files",
          "total_ms", "client_ms", "server_ms", "key_ops", "requests", "bytes_up", "reps"]


def environment(profile: str) -> dict:
    import cryptography
    import django

    import abe_sharing

    return {
        "profile": profile,
        "when": time.strftime("%Y-%m-%d %H:%M:%S"),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "cpus": os.cpu_count(),
        "django": django.get_version(),
        "cryptography": cryptography.__version__,
        "abe": abe_sharing.AVAILABLE,
        "note": "client and server in one process; no network latency or bandwidth limit",
    }


def save(rows: list[dict], env: dict) -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    clean = [{k: v for k, v in row.items() if not k.startswith("_")} for row in rows]
    (RESULTS / "results.json").write_text(json.dumps({"environment": env, "rows": clean}, indent=1))
    for experiment in sorted({row["experiment"] for row in clean}):
        with open(RESULTS / f"{experiment}.csv", "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=FIELDS, extrasaction="ignore")
            writer.writeheader()
            for row in clean:
                if row["experiment"] == experiment:
                    writer.writerow({k: round(v, 3) if isinstance(v, float) else v
                                     for k, v in row.items()})
    (RESULTS / "tables.md").write_text(tables_markdown(clean, env))


def pick(rows, **where):
    return [r for r in rows if all(r.get(k) == v for k, v in where.items())]


def cell(rows, field, digits=1, **where):
    found = pick(rows, **where)
    if not found or found[0].get(field) is None:
        return "—"
    value = found[0][field]
    return f"{value:,.{digits}f}" if digits else f"{value:,.0f}"


def table(header: list[str], body: list[list[str]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join(" ---: " for _ in header) + "|"]
    lines += ["| " + " | ".join(row) + " |" for row in body]
    return "\n".join(lines) + "\n"


def tables_markdown(rows, env) -> str:
    mechanisms = [m for m in MECHANISMS if pick(rows, mechanism=m)]
    names = [LABELS[m] for m in mechanisms]
    out = ["# Benchmark results\n",
           f"Run {env['when']} · profile `{env['profile']}` · Python {env['python']} · "
           f"{env['cpus']} CPUs · {env['platform']}\n",
           "**How to read these.** Client and server ran in one process on one machine, so "
           "times are compute and local storage only — there is no network in them. "
           "`bytes sent` and `requests` show what a network would add to. Absolute times "
           "depend on the machine; how each cost *grows* is the result.\n"]

    groups = sorted({r["group"] for r in pick(rows, experiment="groups")})
    if groups:
        for operation, title, note in (
            ("revoke", "Revoking one member, by group size",
             "Small file (4 KiB), so this is the cost of re-keying, not of re-encrypting."),
            ("share", "Adding one member, by group size", ""),
            ("read", "Reading the file, by group size", ""),
            ("upload", "Uploading (creating the group), by group size", ""),
        ):
            out.append(f"## {title}\n")
            if note:
                out.append(note + "\n")
            out.append("Time (ms):\n")
            out.append(table(["Group size", *names], [
                [str(n)] + [cell(rows, "total_ms", experiment="groups", operation=operation,
                                 mechanism=m, group=n) for m in mechanisms] for n in groups]))
            if operation == "revoke":
                out.append("Key operations performed by the owner:\n")
                out.append(table(["Group size", *names], [
                    [str(n)] + [cell(rows, "key_ops", 0, experiment="groups", operation="revoke",
                                     mechanism=m, group=n) for m in mechanisms] for n in groups]))
                out.append("Bytes sent to the server:\n")
                out.append(table(["Group size", *names], [
                    [str(n)] + [cell(rows, "bytes_up", 0, experiment="groups", operation="revoke",
                                     mechanism=m, group=n) for m in mechanisms] for n in groups]))

    sizes = sorted({r["file_mib"] for r in pick(rows, experiment="files")})
    if sizes:
        for operation, title in (("revoke", "Revoking one member, by file size"),
                                 ("upload", "Uploading, by file size"),
                                 ("read", "Reading, by file size")):
            out.append(f"## {title}\n")
            out.append(f"Group of {FILE_GROUP}. Time (seconds):\n")
            body = []
            for size in sizes:
                line = [f"{size} MiB"]
                for m in mechanisms:
                    found = pick(rows, experiment="files", operation=operation,
                                 mechanism=m, file_mib=size)
                    line.append(f"{found[0]['total_ms'] / 1000:,.3f}" if found else "—")
                body.append(line)
            out.append(table(["File size", *names], body))

    splits = [r["split"] for r in pick(rows, experiment="threshold", operation="read")]
    if splits:
        out.append("## Proxy re-encryption split across proxies\n")
        out.append("Time (ms). A reader needs cfrags from T of the N proxies; a revocation "
                   "tells every proxy to delete its fragment.\n")
        out.append(table(["Split", "Share", "Read", "Revoke", "Revoke requests"], [
            [s] + [cell(rows, "total_ms", experiment="threshold", operation=op, split=s)
                   for op in ("share", "read", "revoke")]
            + [cell(rows, "requests", 0, experiment="threshold", operation="revoke", split=s)]
            for s in splits]))

    counts = sorted({r["files"] for r in pick(rows, experiment="manyfiles")})
    if counts:
        out.append("## Giving one new person access to F existing files\n")
        out.append("Time (ms). Naive, tree and PRE share file by file. ABE files were uploaded "
                   "under a policy, so the newcomer is issued one key.\n")
        out.append(table(["Files", *names], [
            [str(c)] + [cell(rows, "total_ms", experiment="manyfiles", mechanism=m, files=c)
                        for m in mechanisms] for c in counts]))
    return "\n".join(out)


# ===========================================================================
# Charts (optional: needs matplotlib)
# ===========================================================================

# One fixed colour per mechanism, in every chart.
COLORS = {"naive": "#257de0", "tree": "#f47230", "pre": "#00b894", "abe": "#f2a600"}
MARKERS = {"naive": "o", "tree": "s", "pre": "^", "abe": "D"}
INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"


def draw_charts(rows) -> list[Path]:
    try:
        import matplotlib
    except ImportError:
        print("matplotlib is not installed -- tables were written, charts were not "
              "(pip install -r requirements-bench.txt).")
        return []
    matplotlib.use("Agg")
    import math

    import matplotlib.pyplot as plt
    import matplotlib.ticker

    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 10, "text.color": INK,
        "axes.edgecolor": GRID, "axes.labelcolor": MUTED, "axes.titlecolor": INK,
        "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False,
        "axes.spines.right": False, "figure.facecolor": "white", "axes.facecolor": "white",
    })
    written = []

    def lines(filename, title, subtitle, series, xlabel, ylabel, *, xticks, ylog=True,
              zero_floor=None):
        """series: {mechanism: [(x, y), ...]}.  Every line is named at its end."""
        figure, axis = plt.subplots(figsize=(7.2, 4.4), dpi=160)
        ends = []
        for mechanism in MECHANISMS:
            points = series.get(mechanism)
            if not points:
                continue
            xs, ys = zip(*points)
            shown = [max(y, zero_floor) if zero_floor else y for y in ys]
            axis.plot(xs, shown, color=COLORS[mechanism], marker=MARKERS[mechanism],
                      linewidth=2, markersize=6, markeredgecolor="white", markeredgewidth=1.2,
                      label=LABELS[mechanism], zorder=3)
            ends.append((shown[-1], xs[-1], mechanism, ys[-1]))
        axis.set_xscale("log", base=2)
        if ylog:
            axis.set_yscale("log")
        axis.set_xticks(xticks)
        axis.set_xticklabels([f"{x:,}" for x in xticks])
        axis.minorticks_off()
        axis.grid(axis="y", color=GRID, linewidth=1)
        axis.set_axisbelow(True)
        axis.set_xlabel(xlabel)
        axis.set_ylabel(ylabel)
        axis.tick_params(length=0)
        figure.suptitle(title, x=0.02, y=0.98, ha="left", fontsize=13, fontweight="bold")
        axis.set_title(subtitle, loc="left", fontsize=9.5, color=MUTED, pad=10)

        axis.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(
            lambda value, _: f"{value:,.0f}" if value >= 1 else f"{value:g}"))

        # Name each line where it ENDS.  Lines that end together at the right
        # edge share one label; a line that stops early is named at its last
        # point, so nothing suggests data that was not measured.
        last_x = max(x for _, x, _, _ in ends)
        low, high = axis.get_ylim()

        def height(y):
            if ylog:
                return (math.log10(y) - math.log10(low)) / (math.log10(high) - math.log10(low))
            return (y - low) / (high - low)

        clusters = []
        for y, x, mechanism, _ in sorted(e for e in ends if e[1] == last_x):
            if clusters and height(y) - height(clusters[-1][0][-1]) < 0.06:
                clusters[-1][0].append(y)
                clusters[-1][1].append(mechanism)
            else:
                clusters.append(([y], [mechanism]))
        for ys, names in clusters:
            middle = math.exp(sum(map(math.log, ys)) / len(ys)) if ylog else sum(ys) / len(ys)
            axis.annotate(", ".join(LABELS[m] for m in reversed(names)), xy=(last_x, middle),
                          xytext=(9, 0), textcoords="offset points", va="center", ha="left",
                          fontsize=9.5, color=INK, annotation_clip=False)
        for y, x, mechanism, _ in ends:
            if x != last_x:
                axis.annotate(f"{LABELS[mechanism]} (measured to {x:,})", xy=(x, y),
                              xytext=(-12, 3), textcoords="offset points", va="bottom",
                              ha="right", fontsize=9.5, color=INK)
        axis.legend(loc="upper left", frameon=False, fontsize=9, ncol=4,
                    bbox_to_anchor=(0, -0.16), handlelength=1.8, columnspacing=1.6)
        figure.subplots_adjust(left=0.13, right=0.8, top=0.84, bottom=0.2)
        path = RESULTS / filename
        figure.savefig(path)
        plt.close(figure)
        written.append(path)

    def series_for(experiment, operation, field, xfield, scale=1.0):
        result = {}
        for row in pick(rows, experiment=experiment, operation=operation):
            if row.get(field) is not None:
                result.setdefault(row["mechanism"], []).append((row[xfield], row[field] * scale))
        return {m: sorted(points) for m, points in result.items()}

    groups = sorted({r["group"] for r in pick(rows, experiment="groups")})
    if groups:
        lines("revoke_time_by_group.png", "Revoking one member: time",
              "4 KiB file, so this is the cost of re-keying. Log scales. No network in these times.",
              series_for("groups", "revoke", "total_ms", "group"),
              "Group size (members)", "Time (ms)", xticks=groups)
        lines("revoke_keyops_by_group.png", "Revoking one member: key operations",
              "What the owner must compute. ABE equals naive (n - 1). PRE performs none, "
              "drawn at the bottom.",
              series_for("groups", "revoke", "key_ops", "group"),
              "Group size (members)", "Key operations", xticks=groups, zero_floor=0.5)
        lines("revoke_bytes_by_group.png", "Revoking one member: data sent to the server",
              "Bytes uploaded by the owner. This is what a real network adds cost in proportion to.",
              series_for("groups", "revoke", "bytes_up", "group"),
              "Group size (members)", "Bytes sent", xticks=groups)
        lines("share_time_by_group.png", "Adding one member: time",
              "Nothing is re-encrypted in any mechanism. Log scales.",
              series_for("groups", "share", "total_ms", "group"),
              "Group size (members)", "Time (ms)", xticks=groups)
        lines("read_time_by_group.png", "Reading the file: time",
              "One reader fetching and decrypting a 4 KiB file. Log scales.",
              series_for("groups", "read", "total_ms", "group"),
              "Group size (members)", "Time (ms)", xticks=groups)
        lines("upload_time_by_group.png", "Uploading (creating the group): time",
              "Encrypting a 4 KiB file and giving every member a key. Log scales.",
              series_for("groups", "upload", "total_ms", "group"),
              "Group size (members)", "Time (ms)", xticks=groups)

    sizes = sorted({r["file_mib"] for r in pick(rows, experiment="files")})
    if sizes:
        lines("revoke_time_by_filesize.png", "Revoking one member: time, by file size",
              f"Group of {FILE_GROUP}. Naive, tree and ABE re-encrypt the file; PRE does not. "
              "Log scales.",
              series_for("files", "revoke", "total_ms", "file_mib", 0.001),
              "File size (MiB)", "Time (seconds)", xticks=sizes)

    counts = sorted({r["files"] for r in pick(rows, experiment="manyfiles")})
    if counts:
        lines("share_time_by_files.png", "Giving one new person access to F existing files",
              "Naive, tree and PRE share file by file; ABE issues one key. Log scales.",
              series_for("manyfiles", "share", "total_ms", "files"),
              "Existing files (F)", "Time (ms)", xticks=counts)

    threshold = pick(rows, experiment="threshold", operation="read")
    if threshold:
        figure, axis = plt.subplots(figsize=(7.2, 3.9), dpi=160)
        splits = [r["split"] for r in threshold]
        values = [r["total_ms"] for r in threshold]
        bars = axis.bar(splits, values, width=0.42, color=COLORS["pre"], zorder=3)
        for bar, value in zip(bars, values):
            axis.annotate(f"{value:.1f} ms", (bar.get_x() + bar.get_width() / 2, value),
                          xytext=(0, 4), textcoords="offset points", ha="center",
                          fontsize=9.5, color=INK)
        axis.grid(axis="y", color=GRID, linewidth=1)
        axis.set_axisbelow(True)
        axis.tick_params(length=0)
        axis.set_xlabel("Split (T-of-N proxies)")
        axis.set_ylabel("Time to read (ms)")
        axis.set_ylim(0, max(values) * 1.18)
        figure.suptitle("Proxy re-encryption: reading through T-of-N proxies",
                        x=0.02, y=0.98, ha="left", fontsize=13, fontweight="bold")
        axis.set_title("A reader collects re-encrypted fragments from T proxies. 4 KiB file.",
                       loc="left", fontsize=9.5, color=MUTED, pad=10)
        figure.subplots_adjust(left=0.11, right=0.97, top=0.82, bottom=0.15)
        path = RESULTS / "pre_read_by_split.png"
        figure.savefig(path)
        plt.close(figure)
        written.append(path)
    return written


# ===========================================================================
# Entry point
# ===========================================================================

EXPERIMENTS = ["groups", "files", "threshold", "manyfiles"]


def shown(path: Path) -> str:
    """A path relative to the repository when it is inside it."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark the four revocation mechanisms.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--quick", action="store_true", help="small sizes, about a minute")
    group.add_argument("--full", action="store_true", help="larger groups and files; slow")
    parser.add_argument("--only", default=",".join(EXPERIMENTS),
                        help=f"comma-separated subset of: {', '.join(EXPERIMENTS)}")
    parser.add_argument("--charts-only", action="store_true",
                        help="redraw charts and tables from the results.json already there")
    parser.add_argument("--out", default=None,
                        help="output directory (default: see 'Where results go' above)")
    arguments = parser.parse_args(argv)

    chosen = [name.strip() for name in arguments.only.split(",") if name.strip()]
    unknown = [name for name in chosen if name not in EXPERIMENTS]
    if unknown:
        parser.error(f"unknown experiment(s): {', '.join(unknown)}")
    profile = "quick" if arguments.quick else "full" if arguments.full else "standard"

    # The complete standard run is the reference set the report quotes, so
    # nothing else is allowed to overwrite it by accident.
    global RESULTS
    if arguments.out:
        RESULTS = Path(arguments.out).resolve()
    else:
        if profile != "standard":
            RESULTS = RESULTS / profile
        if set(chosen) != set(EXPERIMENTS):
            RESULTS = RESULTS / "partial"

    if arguments.charts_only:
        stored = json.loads((RESULTS / "results.json").read_text())
        (RESULTS / "tables.md").write_text(tables_markdown(stored["rows"], stored["environment"]))
        for path in draw_charts(stored["rows"]):
            print("wrote", shown(path))
        return 0

    sizes, abe_cap, file_sizes, reps, counts = PROFILES[profile]

    harness = Harness()
    rows = []
    try:
        env = environment(profile)
        print(f"profile: {profile}   ({env['cpus']} CPUs, Python {env['python']})")
        print("client and server run in one process: times exclude any network.\n")
        started = time.time()
        if "groups" in chosen:
            print(f"[groups] group sizes {sizes} (ABE up to {abe_cap}), {reps} repetitions")
            rows += run_groups(harness, sizes, abe_cap, reps)
        if "files" in chosen:
            print(f"\n[files] file sizes {file_sizes} MiB, group of {FILE_GROUP}")
            rows += run_files(harness, file_sizes)
        if "threshold" in chosen:
            print("\n[threshold] PRE split across proxies")
            rows += run_threshold(harness, reps)
        if "manyfiles" in chosen:
            print(f"\n[manyfiles] one newcomer, F existing files, F in {counts}")
            rows += run_manyfiles(harness, counts)
        env["seconds"] = round(time.time() - started, 1)
        save(rows, env)
    finally:
        harness.close()

    print(f"\nfinished in {env['seconds']} s")
    print("wrote", shown(RESULTS / "results.json"))
    print("wrote", shown(RESULTS / "tables.md"))
    for path in draw_charts(rows):
        print("wrote", shown(path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
