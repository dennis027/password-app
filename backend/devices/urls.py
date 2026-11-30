from django.urls import path

from . import views

urlpatterns = [
    path("", views.list_devices),
    path("approve-by-email", views.approve_by_email),
    path("revoke-all", views.revoke_all),
    path("login-history", views.login_history),
    path("sessions/<uuid:session_id>/revoke", views.revoke_session),
    path("<uuid:device_id>/approve", views.approve),
    path("<uuid:device_id>/reject", views.reject),
    path("<uuid:device_id>/revoke", views.revoke),
    path("<uuid:device_id>/rename", views.rename),
]
