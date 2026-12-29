"""
Demonstration console: server-rendered pages over the existing vault API.

This module contains NO cryptography.  Every operation is delegated to the
client scripts, which talk to the API exactly as they would from another
machine -- including logging in:

    register  -> owner_client.register(...)      (keys generated in THIS machine's
                                                  keystore; public keys sent to the API)
    uploads   -> owner_client.upload(...)        (encrypts as the owner, then POSTs
                                                  ciphertext to /api/<mechanism>/upload/)
    shares    -> owner_client.share(...)         (naive: one wrapped key; pre: one kfrag)
    revokes   -> owner_client.revoke(...)        (all three mechanisms)
    reads     -> recipient_client.download(...) / pre_recipient_client.download(...)
    metadata  -> vault.views._file_summary(...)

THE HONESTY RULE FOR THIS PACKAGE
---------------------------------
One banner, defined in templates/console/_banner_demo_mode.html:

  BANNER_DEMO_MODE ("Demonstration mode", amber)
      Shown on every page that runs owner_client / recipient_client logic.
      Those scripts represent a user's own device; here they run inside the
      server process, using the keystore on the server machine, so the device
      separation is SIMULATED.

Every view below that causes an encrypt, a decrypt or a re-encrypt, or that
uses a user's private key, sets it.  A view that does not set it does none of
that -- see console/tests.py, which asserts that page-by-page.

There used to be a second, red banner for pages where the SERVER decrypted a
file via a /demo-*-shortcut/ endpoint.  Those endpoints are gone: the vault
holds no private key, so it has nothing to decrypt with.  The console can still
show plaintext only because it is standing in for a user's device and that
user's key is in the local keystore.
"""

import base64

from django.contrib import messages
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse

import client_keystore
import lkh_topology
import owner_client
import pre_recipient_client
import recipient_client
from vault.models import File, PREGrant, TreeState, UserAccount
from vault.views import _file_summary

from .transport import InProcessTransport

# Banner identifier. Templates switch on it; tests assert on it.
BANNER_DEMO_MODE = "demo_mode"

MECHANISM_LABELS = {
    File.NAIVE: "Naive re-encryption",
    File.TREE: "Key tree",
    File.PRE: "Proxy re-encryption",
    File.ABE: "Attribute-based encryption",
}


# ===========================================================================
# Helpers
# ===========================================================================


def _summaries():
    """Every file, described using the API's own summary shape."""
    return [_file_summary(f) for f in File.objects.all().order_by("-created_at")]


def _get_file(file_id):
    file = File.objects.filter(file_id=file_id).first()
    if file is None:
        raise Http404(f"no such file '{file_id}'")
    return file


def _members(file):
    """Who currently has access, per the mechanism's own notion of access."""
    summary = _file_summary(file)
    if file.mechanism == File.TREE:
        return sorted(summary["authorized"] or [])
    return summary["recipients"]


def _blob_fingerprint(file):
    """Short hash of the stored ciphertext -- used to show what revocation did."""
    from vault import blobs

    return blobs.digest_of(file)[:16]


def _tree_nodes(file):
    """The key tree's shape: {node: key version}, for nodes some member is under.

    Versions are not secret -- they only say how many times a node's key has
    been replaced -- which makes them the honest way to SHOW a rotation: the
    console cannot show the keys themselves, because nobody but the members
    has them.
    """
    if file.mechanism != File.TREE:
        return {}
    state = TreeState.objects.get(file=file)
    live = lkh_topology.occupied(state.members, state.height)
    return {node: version for node, version in state.versions.items() if node in live}


def _node_order(node):
    height, index = lkh_topology.parse(node)
    return (-height, index)      # root first, then down, left to right


def _tree_rows(file):
    """Rows for the 'Key tree' table: one per level, root first."""
    if file.mechanism != File.TREE:
        return []
    state = TreeState.objects.get(file=file)
    at_leaf = {leaf: name for name, leaf in state.members.items()}
    rows = []
    for node in sorted(_tree_nodes(file), key=_node_order)[:31]:
        height, index = lkh_topology.parse(node)
        rows.append({
            "name": node,
            "version": state.versions[node],
            "role": ("root (wraps the DEK)" if height == state.height
                     else f"leaf of {at_leaf.get(index, '?')}" if height == 0
                     else "inner node"),
        })
    return rows


def _candidate_users(file=None):
    """Usernames the 'view as' selector should offer."""
    names = set(UserAccount.objects.values_list("username", flat=True))
    if file is not None:
        names.add(file.owner_username)
        names |= set(_members(file))
    return sorted(names)


def _reader_for(file):
    """Which client script reads this mechanism."""
    return pre_recipient_client if file.mechanism == File.PRE else recipient_client


def _image_mime(data):
    """Sniff a browser-renderable image type from the decrypted bytes.

    Sniffed rather than looked up: the vault stores no content type. A file_id
    is just a name the uploader chose, and the ciphertext carries nothing but
    ciphertext -- so the only place the format can come from is the plaintext
    itself, which exists solely at this point in the flow.
    """
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _rendered(plaintext):
    """Describe decrypted bytes for the result panel: text, image, or neither.

    Every branch returns bytes that were already decrypted -- this decides how
    to SHOW them, never whether the read was allowed. Access was settled by the
    cryptography before we got here.
    """
    try:
        return {"content": plaintext.decode()}
    except UnicodeDecodeError:
        pass

    mime = _image_mime(plaintext)
    if mime is None:
        return {"content": f"<{len(plaintext)} bytes of binary content>"}

    # Inlined as a data URI on purpose: serving it from a URL would mean the
    # server holding decrypted bytes for a second request to fetch, which is
    # the exact property these pages exist to demonstrate the absence of.
    return {
        "image_src": f"data:{mime};base64,{base64.b64encode(plaintext).decode()}",
        "image_mime": mime,
    }


# ===========================================================================
# 1. Dashboard
# ===========================================================================


def dashboard(request):
    """All uploaded files: mechanism, owner, current members.

    Metadata only. Nothing is decrypted here, so neither banner is shown --
    and console/tests.py asserts that.
    """
    files = []
    for summary in _summaries():
        file = File.objects.get(file_id=summary["file_id"])
        files.append({
            "summary": summary,
            "label": MECHANISM_LABELS[file.mechanism],
            "members": _members(file),
            "blob": _blob_fingerprint(file),
        })

    return render(request, "console/dashboard.html", {
        "files": files,
        "user_count": UserAccount.objects.count(),
    })


# ===========================================================================
# 2. Upload
# ===========================================================================


def upload(request):
    """Upload a file under a chosen mechanism, with optional initial recipients.

    Runs owner_client.upload() in this process: the file is encrypted and its
    DEK wrapped (or sealed) by the same client code the tests drive, and only
    ciphertext and wrapped keys are POSTed to /api/<mechanism>/upload/.  The
    vault API never receives the plaintext.

    This page therefore simulates the OWNER'S device, and carries the
    DEMONSTRATION MODE banner: the browser hands the file to this console
    process, which stands in for the owner's local app.  In a real deployment
    that encryption would happen on the owner's own machine.
    """
    owner = ""
    if request.method == "POST":
        mechanism = request.POST.get("mechanism", File.NAIVE)
        upload_file = request.FILES.get("file")
        owner = (request.POST.get("owner") or "").strip()
        recipients = [r.strip() for r in request.POST.get("recipients", "").split(",") if r.strip()]
        file_id = (request.POST.get("file_id") or "").strip() or (
            upload_file.name if upload_file else "")
        try:
            threshold = int(request.POST.get("threshold") or 1)
            shares = int(request.POST.get("shares") or 1)
        except ValueError:
            threshold = shares = 0

        if not upload_file or not owner:
            messages.error(request, "A file and an owner are both required.")
        elif File.objects.filter(file_id=file_id).exists():
            messages.error(request, f"Upload failed: file_id '{file_id}' already exists.")
        else:
            transport = InProcessTransport(request)
            try:
                # The real client-side flow: encrypt locally -> POST ciphertext.
                # The uploaded file is handed over as a stream, so a large
                # one is encrypted and sent a chunk at a time.
                owner_client.upload(mechanism, file_id, owner, upload_file,
                                    recipients, threshold=threshold, shares=shares,
                                    transport=transport)
            except owner_client.OwnerClientError as exc:
                messages.error(request, f"Upload failed: {exc}")
            else:
                messages.success(request, f"Uploaded '{file_id}' under the {mechanism} mechanism.")
                return redirect(reverse("console:file-detail", args=[file_id]))

    return render(request, "console/upload.html", {
        "mechanisms": [(key, MECHANISM_LABELS[key]) for key in MECHANISM_LABELS],
        "users": sorted(UserAccount.objects.values_list("username", flat=True)),
        "banner": BANNER_DEMO_MODE,
        "banner_user": owner or "the owner",
    })


# ===========================================================================
# 3. File detail -- share and revoke
# ===========================================================================


def file_detail(request, file_id):
    """Members, share controls, and a Revoke button per member.

    Revoking a naive/tree file runs owner_client.revoke() in this process --
    fetch -> local re-encrypt -> commit.  Sharing a naive or PRE file runs
    owner_client.share() in this process -- it uses the owner's own private
    key to wrap the DEK for one more person, or to mint a kfrag.  Every
    mechanism has at least one such control, so this page always carries the
    DEMONSTRATION MODE banner.

    Revoking a PRE file is the exception among the controls: it calls
    /api/pre/revoke/, which performs no cryptography at all (it deletes one
    row).  The page says that explicitly in body text.
    """
    file = _get_file(file_id)
    result = None

    if request.method == "POST":
        action = request.POST.get("action")
        target = (request.POST.get("username") or "").strip()

        if action == "revoke":
            result = _do_revoke(request, file, target)
        elif action == "share":
            result = _do_share(request, file, target)

        if result is not None and result.get("redirect"):
            return redirect(reverse("console:file-detail", args=[file_id]))
        file.refresh_from_db()

    # The banner is about what this page's controls DO. Each mechanism has a
    # control that runs the owner's client code here: revoke (naive, tree) and
    # share (naive, pre) both simulate the owner's device.
    banner = BANNER_DEMO_MODE

    return render(request, "console/file_detail.html", {
        "file": file,
        "summary": _file_summary(file),
        "label": MECHANISM_LABELS[file.mechanism],
        "members": _members(file),
        "blob": _blob_fingerprint(file),
        "tree_rows": _tree_rows(file),
        "candidates": _candidate_users(file),
        "banner": banner,
        "banner_user": file.owner_username,
        "result": result,
    })


def _do_revoke(request, file, username):
    """Run the real revocation for this mechanism and report what it changed."""
    if not username:
        messages.error(request, "Pick a member to revoke.")
        return None

    blob_before = _blob_fingerprint(file)
    nodes_before = _tree_nodes(file)

    # The real client-side flow, for every mechanism. The owner logs in with
    # their own key, then:
    #   naive/tree -> fetch -> local re-encrypt -> commit
    #   pre        -> one request asking the proxy to delete a kfrag
    transport = InProcessTransport(request)
    try:
        owner_client.revoke(file.file_id, file.owner_username, username,
                            file.mechanism, transport=transport)
    except owner_client.OwnerClientError as exc:
        messages.error(request, f"Revoke failed: {exc}")
        return None

    if file.mechanism == File.PRE:
        crypto_note = "0 cryptographic operations -- one kfrag row deleted."
    else:
        crypto_note = ("new DEK, whole file re-encrypted, keys re-wrapped "
                       "for everyone who kept access.")
    if file.mechanism == File.ABE:
        crypto_note = ("the file's reader attribute moved to a new version: a fresh ABE key "
                       "was issued to every remaining reader and the file was re-encrypted "
                       "under the new version.")
    if file.mechanism == File.TREE:
        crypto_note = ("new DEK, whole file re-encrypted; only the keys on the revoked "
                       "member's path were replaced -- at most two encryptions per level.")

    file.refresh_from_db()
    blob_after = _blob_fingerprint(file)
    nodes_after = _tree_nodes(file)

    # For the tree: exactly which node keys were replaced and which were not.
    # (The revoked member's own leaf is simply gone, so it is not listed.)
    tree_changes = [
        {"name": node,
         "before": nodes_before.get(node, "-"),
         "after": nodes_after[node],
         "rotated": nodes_before.get(node) != nodes_after[node]}
        for node in sorted(nodes_after, key=_node_order)
    ]
    rotated = [row for row in tree_changes if row["rotated"]]
    untouched = [row for row in tree_changes if not row["rotated"]]

    messages.success(request, f"Revoked '{username}'.")
    return {
        "kind": "revoke",
        "username": username,
        "mechanism": file.mechanism,
        "crypto_note": crypto_note,
        "blob_before": blob_before,
        "blob_after": blob_after,
        "blob_changed": blob_before != blob_after,
        # Every replaced key, and a sample of the ones left alone.
        "tree_changes": rotated + untouched[:12],
        "tree_rotated": len(rotated),
        "tree_untouched": len(untouched),
        "exchanges": transport.exchanges,
        "redirect": False,
    }


def _do_share(request, file, username):
    """Add a recipient after upload, by running the owner's client code here.

    naive -> owner_client.share_naive: unwrap the DEK, wrap it for one more key.
    tree  -> owner_client.share_tree:  put the newcomer at a free leaf of the tree.
    pre   -> owner_client.share_pre:   mint a kfrag with the owner's secret key.
    """
    if not username:
        messages.error(request, "Pick a user to share with.")
        return None

    blob_before = _blob_fingerprint(file)
    transport = InProcessTransport(request)
    try:
        owner_client.share(file.file_id, file.owner_username, username,
                           file.mechanism, transport=transport)
    except owner_client.OwnerClientError as exc:
        messages.error(request, f"Share failed: {exc}")
        return None

    file.refresh_from_db()
    if file.mechanism == File.PRE:
        crypto_note = ("one kfrag minted with the owner's Umbral secret key and stored. "
                       "The file, its DEK and the capsule are untouched.")
        messages.success(
            request, f"Shared with '{username}' -- one kfrag stored, nothing re-encrypted.")
    elif file.mechanism == File.ABE:
        crypto_note = ("the newcomer was issued an attribute key carrying this file's reader "
                       "attribute. The file and its sealed DEK are untouched.")
        messages.success(
            request, f"Shared with '{username}' -- one attribute key issued, nothing re-encrypted.")
    elif file.mechanism == File.TREE:
        crypto_note = ("the newcomer was put at a free leaf of the key tree and connected "
                       "to the keys already in use. No key was replaced and the file is "
                       "untouched.")
        messages.success(
            request, f"Shared with '{username}' -- joined the key tree, nothing re-encrypted.")
    else:
        crypto_note = ("the owner unwrapped the existing DEK and wrapped it for one more "
                       "public key. The file and everyone else's keys are untouched.")
        messages.success(
            request, f"Shared with '{username}' -- one wrapped key stored, nothing re-encrypted.")

    blob_after = _blob_fingerprint(file)
    return {
        "kind": "share",
        "username": username,
        "mechanism": file.mechanism,
        "crypto_note": crypto_note,
        "blob_before": blob_before,
        "blob_after": blob_after,
        "blob_changed": blob_before != blob_after,
        "exchanges": transport.exchanges,
        "redirect": False,
    }


# ===========================================================================
# 4. View as user
# ===========================================================================


# The largest file this page will decrypt in order to display it.
PREVIEW_LIMIT_BYTES = 8 * 1024 * 1024


def view_as(request):
    """Act as any user and try to read a file, via the real client scripts.

    This runs recipient_client.download() (or pre_recipient_client for PRE) in
    this process, so the DEMONSTRATION MODE banner is always shown: in a real
    deployment that decryption would happen on the reader's own device.

    A denied read is reported explicitly -- never silently blank.
    """
    files = _summaries()
    selected_id = request.GET.get("file_id") or request.POST.get("file_id") or ""
    as_user = request.GET.get("as_user") or request.POST.get("as_user") or ""

    file = File.objects.filter(file_id=selected_id).first() if selected_id else None
    outcome = None
    transport = InProcessTransport(request)

    if request.method == "POST" and file is not None and as_user \
            and file.blob_size > PREVIEW_LIMIT_BYTES:
        # Showing a file on this page means holding all of it in memory. A
        # large file is read to disk by the reader's own client instead.
        outcome = {"state": "too_large", "size": file.blob_size, "limit": PREVIEW_LIMIT_BYTES}
    elif request.method == "POST" and file is not None and as_user:
        reader = _reader_for(file)
        try:
            if file.mechanism == File.PRE:
                plaintext = reader.download(file.file_id, as_user, transport=transport)
            else:
                plaintext = reader.download(file.file_id, as_user, file.mechanism,
                                            transport=transport)
        except Exception as exc:
            outcome = {"state": "error", "detail": f"{type(exc).__name__}: {exc}"}
        else:
            if plaintext is None:
                outcome = {
                    "state": "denied",
                    "detail": f"Access Denied - this user has been revoked, or was "
                              f"never shared with '{file.file_id}'.",
                }
            else:
                outcome = {"state": "allowed", "size": len(plaintext),
                           **_rendered(plaintext)}

    return render(request, "console/view_as.html", {
        "files": files,
        "file": file,
        "selected_id": selected_id,
        "as_user": as_user,
        "candidates": _candidate_users(file),
        "outcome": outcome,
        "exchanges": transport.exchanges,
        "banner": BANNER_DEMO_MODE,
        "banner_user": as_user or "the selected user",
    })


# ===========================================================================
# 5. Users -- register an identity on this machine
# ===========================================================================


def users(request):
    """Who is registered, and whose keys this machine holds.

    Registering runs owner_client.register() in this process: the keypairs are
    generated into THIS machine's keystore and only the public keys are sent
    to the API.  That is the console standing in for a user's device, so the
    page carries the DEMONSTRATION MODE banner.

    The "key on this device" column is the whole story of what the console can
    do: it can act as a user only if their key is in the local keystore.  The
    vault's database has no private key for anybody.
    """
    username = ""
    if request.method == "POST":
        username = (request.POST.get("username") or "").strip()
        if not username:
            messages.error(request, "A username is required.")
        else:
            try:
                owner_client.register(username, transport=InProcessTransport(request))
            except owner_client.OwnerClientError as exc:
                messages.error(request, f"Registration failed: {exc}")
            else:
                messages.success(
                    request, f"Registered '{username}'. Public keys sent to the vault; "
                             f"private keys stored only in this machine's keystore.")
                return redirect(reverse("console:users"))

    held = set(client_keystore.usernames())
    return render(request, "console/users.html", {
        "accounts": [
            {"username": name, "key_here": name in held}
            for name in sorted(UserAccount.objects.values_list("username", flat=True))
        ],
        "keystore": str(client_keystore.directory()),
        "banner": BANNER_DEMO_MODE,
        "banner_user": username or "the new user",
    })


# ===========================================================================
# 6. Mechanism comparison
# ===========================================================================


def mechanisms(request):
    """What each mechanism's revocation actually costs.

    Explanatory copy is taken from BACKEND.md (sections 5 and 7) rather than
    reinvented, so the docs and the UI cannot drift apart. Read-only: nothing
    is decrypted, so neither banner is shown.
    """
    active = request.GET.get("m") or File.NAIVE
    if active not in MECHANISM_LABELS:
        active = File.NAIVE

    # Live examples from whatever has actually been uploaded.
    examples = {
        mechanism: [_file_summary(f) for f in File.objects.filter(mechanism=mechanism)]
        for mechanism in MECHANISM_LABELS
    }

    tree_files = [
        {"file_id": f.file_id, "rows": _tree_rows(f),
         "height": TreeState.objects.get(file=f).height,
         "authorized": sorted(TreeState.objects.get(file=f).members)}
        for f in File.objects.filter(mechanism=File.TREE)
    ]
    pre_files = [
        {"file_id": f.file_id, "blob": _blob_fingerprint(f),
         "threshold": f.pre_state.threshold, "shares": f.pre_state.shares,
         "grants": sorted(set(PREGrant.objects.filter(file=f)
                              .values_list("recipient_username", flat=True)))}
        for f in File.objects.filter(mechanism=File.PRE)
    ]

    return render(request, "console/mechanisms.html", {
        "active": active,
        "labels": MECHANISM_LABELS,
        "examples": examples,
        "tree_files": tree_files,
        "pre_files": pre_files,
    })
