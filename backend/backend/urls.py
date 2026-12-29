"""Root URL configuration: everything the vault app exposes lives under /api/."""

from django.conf import settings
from django.contrib import admin
from django.urls import include, path

from . import webapp

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/", include("vault.urls")),
    # The web app: static files that run in the user's browser (web/dist).
    *webapp.urlpatterns,
]

if settings.VAULT_ENABLE_CONSOLE:
    # The demonstration console UI lives at the root. It is a CLIENT of the
    # API above -- it drives the same endpoints and the same client scripts,
    # acting as users whose keys are on this machine.  A deployed server holds
    # no user keys, so the console is off there (VAULT_ENABLE_CONSOLE).
    urlpatterns.append(path("", include("console.urls")))
