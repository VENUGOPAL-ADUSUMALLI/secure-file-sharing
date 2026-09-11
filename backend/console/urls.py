"""URL routing for the demonstration console UI (mounted at the site root)."""

from django.urls import path

from . import views

app_name = "console"

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("upload/", views.upload, name="upload"),
    path("file/<path:file_id>/", views.file_detail, name="file-detail"),
    path("view-as/", views.view_as, name="view-as"),
    # Deliberately a separate URL from view-as: different guarantee, different
    # banner. Keeping them apart means a page can never show the wrong one.
    path("view-as/shortcut/", views.view_as_shortcut, name="view-as-shortcut"),
    path("mechanisms/", views.mechanisms, name="mechanisms"),
]
