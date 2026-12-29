"""Serve the built web app (web/dist) under /app/.

The web app is a CLIENT of the API, like the Python scripts: it is static
files -- HTML, JavaScript, a WebAssembly module -- that run in the user's
browser, where all encryption happens.  Serving them needs no access to any
key and no logic; this module only hands out files.

Build it first:  cd web && npm install && npm run build
In development `npm run dev` serves it instead (with live reload) and this
module is not used.
"""

from pathlib import Path

from django.conf import settings
from django.http import FileResponse, HttpResponse
from django.urls import re_path
from django.views.static import serve

DIST = Path(settings.BASE_DIR).parent / "web" / "dist"

NOT_BUILT = (
    "<!doctype html><title>SecureShare</title><p style='font-family:sans-serif;margin:3rem'>"
    "The web app has not been built yet. Run <code>cd web &amp;&amp; npm install &amp;&amp; "
    "npm run build</code>, then reload this page.</p>"
)


def index(request, path=""):
    """The single page: every /app/... address that is not a file gets it."""
    page = DIST / "index.html"
    if not page.is_file():
        return HttpResponse(NOT_BUILT, status=503)
    response = FileResponse(page.open("rb"), content_type="text/html; charset=utf-8")
    # The page names its scripts by content hash, so it must never be cached
    # itself or a browser would keep loading an old build.
    response["Cache-Control"] = "no-cache"
    return response


urlpatterns = [
    re_path(r"^app/assets/(?P<path>.*)$", serve, {"document_root": DIST / "assets"}),
    re_path(r"^app/(?P<path>.*)$", index),
    re_path(r"^app$", index),
]
