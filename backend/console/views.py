"""
Demonstration console: server-rendered pages over the existing vault API.

This module contains NO cryptography.  Every operation is delegated to code
that already exists and is unmodified:

    uploads   -> POST /api/<mechanism>/upload/   (the same path the tests use)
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

Every view below that causes a decrypt or a re-encrypt sets exactly one of
these. A view that sets neither performs neither -- see console/tests.py,
which asserts that page-by-page.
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

    Posts multipart to the same /api/<mechanism>/upload/ endpoint the tests
    use. No decryption happens here, so neither banner applies. Upload *is*
    plaintext-in by design (BACKEND.md section 5a) -- the page says so in body
    text rather than in a banner, so the two banners keep their exact meanings.
    """
    if request.method == "POST":
        mechanism = request.POST.get("mechanism", File.NAIVE)
        upload_file = request.FILES.get("file")
        owner = (request.POST.get("owner") or "").strip()
        recipients = [r.strip() for r in request.POST.get("recipients", "").split(",") if r.strip()]
        file_id = (request.POST.get("file_id") or "").strip() or (
            upload_file.name if upload_file else "")

        if not upload_file or not owner:
            messages.error(request, "A file and an owner are both required.")
        else:
            transport = InProcessTransport(request)
            payload = {
                "file": upload_file,
                "file_id": file_id,
                "owner": owner,
                "recipients": ",".join(recipients) if recipients else "",
            }
            if mechanism == File.PRE and not recipients:
                payload.pop("recipients")   # PRE allows an empty recipient list

            status, body = transport.post_multipart(f"/api/{mechanism}/upload/", payload)
            if status == 201:
                messages.success(request, f"Uploaded '{file_id}' under the {mechanism} mechanism.")
                return redirect(reverse("console:file-detail", args=[file_id]))
            messages.error(request, f"Upload failed ({status}): {body.get('detail', body)}")

    return render(request, "console/upload.html", {
        "mechanisms": [(key, MECHANISM_LABELS[key]) for key in MECHANISM_LABELS],
        "users": sorted(UserAccount.objects.values_list("username", flat=True)),
        "tree_members": sorted(key_tree.known_paths),
    })


# ===========================================================================
# 3. File detail -- share and revoke
# ===========================================================================


def file_detail(request, file_id):
    """Members, share controls, and a Revoke button per member.

    Revoking a naive/tree file runs owner_client.revoke() in this process --
    fetch -> local re-encrypt -> commit -- so this page carries the
    DEMONSTRATION MODE banner whenever that is what its buttons will do.

    Revoking a PRE file calls /api/pre/revoke/, which performs no cryptography
    at all (it deletes one row), so no simulation is involved and no banner is
    needed. The page says that explicitly in body text instead.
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

    # The banner is about what this page's controls DO, so it is shown for the
    # mechanisms whose revoke button simulates the owner's device.
    banner = BANNER_DEMO_MODE if file.mechanism in (File.NAIVE, File.TREE) else None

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
    """Add a recipient. Only the PRE mechanism supports this after upload."""
    if not username:
        messages.error(request, "Pick a user to share with.")
        return None

    if file.mechanism != File.PRE:
        messages.error(
            request,
            f"The {file.mechanism} mechanism has no incremental share step in this "
            f"backend -- recipients are fixed at upload time. Proxy re-encryption "
            f"is the mechanism that makes sharing cheap and additive.")
        return None

    transport = InProcessTransport(request)
    status, body = transport.post_json("/api/pre/share/", {
        "file_id": file.file_id, "owner": file.owner_username, "recipient": username,
    })
    if status != 201:
        messages.error(request, f"Share failed ({status}): {body.get('detail', body)}")
        return None

    messages.success(request, f"Shared with '{username}' -- one kfrag stored, nothing re-encrypted.")
    return {"kind": "share", "username": username, "redirect": True}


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
