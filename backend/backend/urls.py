"""Root URL configuration: everything the vault app exposes lives under /api/."""

from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/", include("vault.urls")),

    # The demonstration console UI lives at the root. It is a CLIENT of the
    # API above -- it drives the same endpoints and the same client scripts.
    path("", include("console.urls")),
]
