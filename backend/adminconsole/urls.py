from django.urls import path, re_path

from . import views

urlpatterns = [
    path("overview", views.overview),
    path("users", views.users),
    re_path(r"^users/(?P<account_id>[0-9a-f-]{36})/(?P<action>disable|enable|revoke-sessions)$", views.user_action),
    path("incidents", views.incidents),
    path("orgs", views.orgs),
    path("audit/verify", views.audit_verify),
]
