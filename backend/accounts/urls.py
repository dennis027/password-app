from django.urls import path

from . import views

urlpatterns = [
    path("register", views.register),
    path("verify-email", views.verify_email),
    path("resend-verification", views.resend_verification),
    path("prelogin", views.prelogin),
    path("login", views.login),
    path("mfa/totp", views.mfa_totp),
    path("mfa/recovery-code", views.mfa_recovery_code),
    path("mfa/webauthn/options", views.mfa_webauthn_options),
    path("mfa/webauthn/verify", views.mfa_webauthn_verify),
    path("device-status", views.device_status),
    path("refresh", views.refresh),
    path("logout", views.logout),
    path("recover/start", views.recover_start),
    path("recover/complete", views.recover_complete),
    path("reset/request", views.reset_request),
    path("reset/info", views.reset_info),
    path("reset/confirm", views.reset_confirm),
]
