from django.urls import path

from . import account_views as v

urlpatterns = [
    path("me", v.me),
    path("notifications", v.notifications),
    path("notifications/read", v.notifications_read),
    path("master-password", v.change_master_password),
    path("rotate-keys", v.rotate_keys),
    path("delete", v.delete_account),
    path("mfa", v.mfa_status),
    path("mfa/totp/setup", v.totp_setup),
    path("mfa/totp/enable", v.totp_enable),
    path("mfa/totp/disable", v.totp_disable),
    path("mfa/webauthn/options", v.webauthn_register_options),
    path("mfa/webauthn/verify", v.webauthn_register_verify),
    path("mfa/webauthn/<uuid:cred_id>/delete", v.webauthn_delete),
    path("mfa/recovery-codes", v.regenerate_recovery_codes),
    path("health-report", v.health_report),
    path("security-report", v.security_report),
]
