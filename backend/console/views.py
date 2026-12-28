"""
Demonstration console: server-rendered pages over the existing vault API.

This module contains NO cryptography.  Every operation is delegated to code
that already exists and is unmodified:

    uploads   -> owner_client.upload(...)        (encrypts as the owner, then POSTs
                                                  ciphertext to /api/<mechanism>/upload/)
    shares    -> owner_client.share(...)         (naive: one wrapped key; pre: one kfrag)
    revokes   -> owner_client.revoke(...)        (naive/tree) or /api/pre/revoke/
    reads     -> recipient_client.download(...) / pre_recipient_client.download(...)
    metadata  -> vault.views._file_summary(...)

THE HONESTY RULE FOR THIS PACKAGE
---------------------------------
Two banners, visually distinct, defined in templates/console/_banner_*.html:

  BANNER_DEMO_MODE ("Demonstration mode", amber)
      Shown on every page that runs owner_client / recipient_client logic.
      Those scripts represent a user's own device; here they run inside the
      server process, so the device separation is SIMULATED.

  BANNER_DEMO_SHORTCUT ("Demo shortcut", red)
      Shown on pages that call a /api/*/demo-*-shortcut/ endpoint, where the
      server genuinely decrypts and hands back plaintext.

Every view below that causes an encrypt, a decrypt or a re-encrypt, or that
uses a user's private key, sets exactly one of these. A view that sets neither
does none of that -- see console/tests.py, which asserts that page-by-page.
"""

import base64
import hashlib

from django.contrib import messages
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse

import key_tree
import owner_client
import pre_recipient_client
import recipient_client
from vault.models import File, PREGrant, TreeState, UserAccount
from vault.views import _file_summary

from .transport import InProcessTransport

# Banner identifiers. Templates switch on these; tests assert on them.
BANNER_DEMO_MODE = "demo_mode"
BANNER_DEMO_SHORTCUT = "demo_shortcut"

MECHANISM_LABELS = {
    File.NAIVE: "Naive re-encryption",
    File.TREE: "Key tree",
    File.PRE: "Proxy re-encryption",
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
    from vault.services import read_blob

    return hashlib.sha256(read_blob(file.storage_path)).hexdigest()[:16]


def _branch_fingerprints(file):
    """Short hash per tree branch key, so rotation is visible."""
    if file.mechanism != File.TREE:
        return {}
    state = TreeState.objects.get(file=file)
    return {
        name: hashlib.sha256(key.encode()).hexdigest()[:12]
        for name, key in sorted(state.node_keys.items())
        if name in {"n1", "n2"}
    }


def _candidate_users(file=None):
    """Usernames the 'view as' selector should offer."""
    names = set(UserAccount.objects.values_list("username", flat=True))
    names |= set(key_tree.known_paths)          # tree members need no registration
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

        if not upload_file or not owner:
            messages.error(request, "A file and an owner are both required.")
        elif File.objects.filter(file_id=file_id).exists():
            messages.error(request, f"Upload failed: file_id '{file_id}' already exists.")
        else:
            transport = InProcessTransport(request)
            try:
                # The real client-side flow: encrypt locally -> POST ciphertext.
                owner_client.upload(mechanism, file_id, owner, upload_file.read(),
                                    recipients, transport=transport)
            except owner_client.OwnerClientError as exc:
                messages.error(request, f"Upload failed: {exc}")
            else:
                messages.success(request, f"Uploaded '{file_id}' under the {mechanism} mechanism.")
                return redirect(reverse("console:file-detail", args=[file_id]))

    return render(request, "console/upload.html", {
        "mechanisms": [(key, MECHANISM_LABELS[key]) for key in MECHANISM_LABELS],
        "users": sorted(UserAccount.objects.values_list("username", flat=True)),
        "tree_members": sorted(key_tree.known_paths),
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
        "branches": _branch_fingerprints(file),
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
    branches_before = _branch_fingerprints(file)

    if file.mechanism == File.PRE:
        # No client simulation: this is a plain server-side delete, no crypto.
        transport = InProcessTransport(request)
        status, body = transport.post_json("/api/pre/revoke/", {
            "file_id": file.file_id, "owner": file.owner_username, "revoke": username,
        })
        if status != 200:
            messages.error(request, f"Revoke failed ({status}): {body.get('detail', body)}")
            return None
        crypto_note = "0 cryptographic operations -- one kfrag row deleted."
    else:
        # The real client-side flow: fetch -> local re-encrypt -> commit.
        transport = InProcessTransport(request)
        try:
            owner_client.revoke(file.file_id, file.owner_username, username,
                                file.mechanism, transport=transport)
        except owner_client.OwnerClientError as exc:
            messages.error(request, f"Revoke failed: {exc}")
            return None
        crypto_note = ("new DEK, whole file re-encrypted, keys re-wrapped "
                       "for everyone who kept access.")

    file.refresh_from_db()
    blob_after = _blob_fingerprint(file)
    branches_after = _branch_fingerprints(file)

    messages.success(request, f"Revoked '{username}'.")
    return {
        "kind": "revoke",
        "username": username,
        "mechanism": file.mechanism,
        "crypto_note": crypto_note,
        "blob_before": blob_before,
        "blob_after": blob_after,
        "blob_changed": blob_before != blob_after,
        # For the tree: exactly which branch key rotated and which did not.
        "branches": [
            {"name": name,
             "before": branches_before.get(name),
             "after": branches_after.get(name),
             "rotated": branches_before.get(name) != branches_after.get(name)}
            for name in sorted(set(branches_before) | set(branches_after))
        ],
        "exchanges": transport.exchanges,
        "redirect": False,
    }


def _do_share(request, file, username):
    """Add a recipient after upload, by running the owner's client code here.

    naive -> owner_client.share_naive: unwrap the DEK, wrap it for one more key.
    pre   -> owner_client.share_pre:   mint a kfrag with the owner's secret key.
    tree  -> not possible: key_tree.py has no join operation.
    """
    if not username:
        messages.error(request, "Pick a user to share with.")
        return None

    if file.mechanism == File.TREE:
        messages.error(
            request,
            "The tree mechanism has no incremental share step in this backend -- "
            "members are fixed at upload time, because key_tree.py has no join "
            "operation. Naive and proxy re-encryption files can be shared after upload.")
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

    if request.method == "POST" and file is not None and as_user:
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


def view_as_shortcut(request):
    """The same read, via the server-side demo shortcut -- for contrast.

    This calls /api/<mechanism>/demo-download-shortcut/, where the SERVER
    decrypts and returns plaintext over HTTP. It exists here purely so the
    difference between the two guarantees is visible side by side, and it
    carries the DEMO SHORTCUT banner rather than the demonstration-mode one.
    """
    files = _summaries()
    selected_id = request.GET.get("file_id") or request.POST.get("file_id") or ""
    as_user = request.GET.get("as_user") or request.POST.get("as_user") or ""

    file = File.objects.filter(file_id=selected_id).first() if selected_id else None
    outcome = None
    transport = InProcessTransport(request)

    if request.method == "POST" and file is not None and as_user:
        status, body = transport.get(
            f"/api/{file.mechanism}/demo-download-shortcut/{file.file_id}/",
            {"as_user": as_user})
        if status == 200:
            # content_b64, not content_utf8: the endpoint sets the latter to
            # None for anything that is not valid UTF-8, and rendering an image
            # needs the raw bytes anyway.
            plaintext = base64.b64decode(body.get("content_b64", ""))
            outcome = {"state": "allowed", "warning": body.get("warning"),
                       **_rendered(plaintext)}
        elif status == 403:
            outcome = {"state": "denied",
                       "detail": f"Access Denied - {body.get('detail', 'no valid key')}"}
        else:
            outcome = {"state": "error", "detail": f"({status}) {body.get('detail', body)}"}

    return render(request, "console/view_as_shortcut.html", {
        "files": files,
        "file": file,
        "selected_id": selected_id,
        "as_user": as_user,
        "candidates": _candidate_users(file),
        "outcome": outcome,
        "exchanges": transport.exchanges,
        "banner": BANNER_DEMO_SHORTCUT,
    })


# ===========================================================================
# 5. Mechanism comparison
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
        {"file_id": f.file_id, "branches": _branch_fingerprints(f),
         "authorized": sorted(TreeState.objects.get(file=f).known_paths)}
        for f in File.objects.filter(mechanism=File.TREE)
    ]
    pre_files = [
        {"file_id": f.file_id, "blob": _blob_fingerprint(f),
         "grants": list(PREGrant.objects.filter(file=f)
                        .values_list("recipient_username", flat=True))}
        for f in File.objects.filter(mechanism=File.PRE)
    ]

    return render(request, "console/mechanisms.html", {
        "active": active,
        "labels": MECHANISM_LABELS,
        "examples": examples,
        "tree_files": tree_files,
        "pre_files": pre_files,
    })
