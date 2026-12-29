"""URL routing for the demonstration console UI (mounted at the site root)."""

from django.urls import path

from . import views

app_name = "console"

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("upload/", views.upload, name="upload"),
    path("file/<path:file_id>/", views.file_detail, name="file-detail"),
    path("view-as/", views.view_as, name="view-as"),
    path("users/", views.users, name="users"),
    path("mechanisms/", views.mechanisms, name="mechanisms"),
]
