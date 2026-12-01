"""Authenticated account management: profile, MFA, master password, key rotation."""

from __future__ import annotations

import json
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.db.models import Count
from django.db.models.functions import TruncDate
from django.utils import timezone
from rest_framework import serializers
from rest_framework.decorators import api_view
from rest_framework.response import Response
from webauthn import generate_registration_options, options_to_json, verify_registration_response
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from audit.services import record
from core.auth import require_reauth, revoke_sessions
from core.errors import ApiError
from core.models import Notification
from core.notify import notify
from core.redis_client import r
from core.validators import envelope_field
from denpass_crypto.encoding import b64d, b64e
from denpass_crypto.server import auth_verifier
from devices.models import LoginEvent
from vault.models import HealthReport, VaultGrant

from . import services
from .models import WebAuthnCredential
from .serializers import MasterSerializer, RecoverySerializer, account_payload

ALLOWED_SETTINGS = {
    "vault_timeout_minutes": (int, lambda v: 1 <= v <= 1440),
    "lock_on_hidden": (bool, None),
    "clipboard_clear_seconds": (int, lambda v: 5 <= v <= 600),
    "theme": (str, lambda v: v in {"system", "dark", "light"}),
    "breach_check": (bool, None),
}


@api_view(["GET", "PATCH"])
def me(request):
    account = request.user
    if request.method == "PATCH":
        if "name" in request.data:
            account.name = str(request.data["name"])[:120]
        new_settings = request.data.get("settings") or {}
        if not isinstance(new_settings, dict):
            raise ApiError("invalid", "settings must be an object")
        for key, value in new_settings.items():
            spec = ALLOWED_SETTINGS.get(key)
            if not spec or not isinstance(value, spec[0]) or (spec[1] and not spec[1](value)):
                raise ApiError("invalid", f"invalid setting {key!r}")
            account.settings[key] = value
        account.save(update_fields=["name", "settings"])
    from orgs.access import effective_policies

    return Response({**account_payload(account), "session_id": str(request.auth.pk), "device_id": str(request.auth.device_id),
                     "policies": effective_policies(account)})


@api_view(["GET"])
def notifications(request):
    qs = Notification.objects.filter(account=request.user)[:100]
    return Response([
        {"id": str(n.id), "kind": n.kind, "severity": n.severity, "title": n.title, "body": n.body,
         "created_at": n.created_at, "read": n.read_at is not None} for n in qs
    ])


@api_view(["POST"])
def notifications_read(request):
    Notification.objects.filter(account=request.user, read_at__isnull=True).update(read_at=timezone.now())
    return Response({"status": "ok"})


# ------------------------------------------------------------------ master password / rotation


class ChangePasswordSerializer(serializers.Serializer):
    current_auth_key = serializers.CharField(max_length=64)
    master = MasterSerializer()


@api_view(["POST"])
def change_master_password(request):
    services.forbid_demo(request.user)
    s = ChangePasswordSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    require_reauth(request, s.validated_data["current_auth_key"])
    m = s.validated_data["master"]
    account = request.user
    with transaction.atomic():
        account.kdf_params = m["kdf_params"]
        account.auth_verifier = auth_verifier(settings.DENPASS_PEPPER, b64d(m["auth_key"]))
        account.wrapped_account_key = m["wrapped_account_key"]
        account.save(update_fields=["kdf_params", "auth_verifier", "wrapped_account_key"])
        revoked = revoke_sessions(account.sessions.exclude(pk=request.auth.pk), "password_changed")
    record("account.master_password_changed", request=request, severity="warning", metadata={"other_sessions_revoked": revoked})
    notify(account, "account.password_changed", "Master password changed",
           f"Your master password was changed and {revoked} other session(s) were signed out.", severity="warning", email=True)
    return Response({"status": "ok", "sessions_revoked": revoked})


class RotateSerializer(serializers.Serializer):
    current_auth_key = serializers.CharField(max_length=64)
    master = MasterSerializer()
    recovery = RecoverySerializer()
    wrapped_identity = envelope_field(1024)
    vault_keys = serializers.DictField(child=envelope_field(1024))


@api_view(["POST"])
def rotate_keys(request):
    """Atomically replace the account key: every own-kind vault grant must be re-wrapped."""
    services.forbid_demo(request.user)
    s = RotateSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    require_reauth(request, d["current_auth_key"])
    account = request.user
    with transaction.atomic():
        grants = {str(g.vault_id): g for g in VaultGrant.objects.select_for_update().filter(account=account, kind="own")}
        if set(grants) != set(d["vault_keys"]):
            raise ApiError("incomplete_rotation", "vault_keys must cover exactly your own vault grants", 409,
                           expected=sorted(grants))
        for vid, wrapped in d["vault_keys"].items():
            grants[vid].wrapped_key = wrapped
            grants[vid].save(update_fields=["wrapped_key"])
        account.kdf_params = d["master"]["kdf_params"]
        account.auth_verifier = auth_verifier(settings.DENPASS_PEPPER, b64d(d["master"]["auth_key"]))
        account.wrapped_account_key = d["master"]["wrapped_account_key"]
        account.recovery_wrapped_account_key = d["recovery"]["wrapped_account_key"]
        account.recovery_verifier = auth_verifier(settings.DENPASS_PEPPER, b64d(d["recovery"]["auth_key"]))
        account.wrapped_identity = d["wrapped_identity"]
        account.save()
        revoked = revoke_sessions(account.sessions.exclude(pk=request.auth.pk), "keys_rotated")
    record("account.keys_rotated", request=request, severity="warning", metadata={"vaults": len(grants)})
    notify(account, "account.keys_rotated", "Encryption keys rotated",
           "Your account key was rotated and a new recovery key issued. Other sessions were signed out.",
           severity="warning", email=True)
    return Response({"status": "ok", "sessions_revoked": revoked})


@api_view(["POST"])
def delete_account(request):
    services.forbid_demo(request.user)
    require_reauth(request, request.data.get("auth_key"))
    account = request.user
    record("account.deleted", request=request, severity="critical")
    owned_orgs = account.memberships.filter(role="owner").values_list("organization_id", flat=True)
    from orgs.models import Membership

    for org_id in owned_orgs:
        if not Membership.objects.filter(organization_id=org_id, role="owner").exclude(account=account).exists():
            raise ApiError("sole_owner", "Transfer or delete organizations you solely own first", 409)
    account.delete()
    return Response(status=204)


# ------------------------------------------------------------------ MFA management


@api_view(["GET"])
def mfa_status(request):
    a = request.user
    return Response({
        "totp_enabled": a.totp_enabled,
        "webauthn": [{"id": str(c.id), "name": c.name, "created_at": c.created_at, "last_used_at": c.last_used_at,
                      "backed_up": c.backed_up} for c in a.webauthn_credentials.order_by("created_at")],
        "recovery_codes_remaining": a.recovery_codes.filter(used_at__isnull=True).count(),
    })


def _first_factor_codes(account) -> list[str] | None:
    if account.recovery_codes.filter(used_at__isnull=True).exists():
        return None
    return services.generate_recovery_codes(account)


@api_view(["POST"])
def totp_setup(request):
    services.forbid_demo(request.user)
    require_reauth(request, request.data.get("auth_key"))
    account = request.user
    secret = services.new_totp_secret()
    r().set(f"totp-setup:{account.pk}", services.seal_totp(account, secret), ex=600)
    return Response({"secret": secret, "otpauth_uri": services.totp_uri(account, secret)})


@api_view(["POST"])
def totp_enable(request):
    services.forbid_demo(request.user)
    account = request.user
    sealed = r().get(f"totp-setup:{account.pk}")
    if not sealed:
        raise ApiError("setup_expired", "Start TOTP setup again", 400)
    from core import secretbox

    secret = secretbox.open_("totp", str(account.pk), sealed).decode()
    if not services.verify_totp(account, str(request.data.get("code", "")), secret):
        raise ApiError("invalid_mfa", "Code is incorrect; check your device clock", 400)
    account.totp_secret_sealed, account.totp_enabled = sealed, True
    account.save(update_fields=["totp_secret_sealed", "totp_enabled"])
    r().delete(f"totp-setup:{account.pk}")
    codes = _first_factor_codes(account)
    record("mfa.totp_enabled", request=request)
    notify(account, "mfa.enabled", "Authenticator app enabled", "Two-step verification with an authenticator app is on.", email=True)
    return Response({"status": "enabled", "recovery_codes": codes})


@api_view(["POST"])
def totp_disable(request):
    services.forbid_demo(request.user)
    require_reauth(request, request.data.get("auth_key"))
    account = request.user
    account.totp_enabled, account.totp_secret_sealed = False, ""
    account.save(update_fields=["totp_enabled", "totp_secret_sealed"])
    record("mfa.totp_disabled", request=request, severity="warning")
    notify(account, "mfa.disabled", "Authenticator app removed", "If this wasn't you, change your master password now.",
           severity="warning", email=True)
    return Response({"status": "disabled"})


@api_view(["POST"])
def webauthn_register_options(request):
    services.forbid_demo(request.user)
    require_reauth(request, request.data.get("auth_key"))
    account = request.user
    options = generate_registration_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        rp_name=settings.WEBAUTHN_RP_NAME,
        user_id=account.pk.bytes,
        user_name=account.email,
        user_display_name=account.name or account.email,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=bytes(c.credential_id)) for c in account.webauthn_credentials.all()],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED, user_verification=UserVerificationRequirement.PREFERRED),
    )
    r().set(f"wa-reg:{account.pk}", b64e(options.challenge), ex=300)
    return Response(json.loads(options_to_json(options)))


@api_view(["POST"])
def webauthn_register_verify(request):
    services.forbid_demo(request.user)
    account = request.user
    challenge = r().getdel(f"wa-reg:{account.pk}")
    if not challenge:
        raise ApiError("setup_expired", "Start passkey registration again", 400)
    try:
        v = verify_registration_response(
            credential=request.data.get("credential") or {}, expected_challenge=b64d(challenge),
            expected_rp_id=settings.WEBAUTHN_RP_ID, expected_origin=settings.WEBAUTHN_ORIGINS,
        )
    except Exception as exc:
        raise ApiError("invalid_passkey", f"Passkey registration failed: {exc}", 400)
    if WebAuthnCredential.objects.filter(credential_id=v.credential_id).exists():
        raise ApiError("duplicate", "This passkey is already registered", 409)
    cred = WebAuthnCredential.objects.create(
        account=account, credential_id=v.credential_id, public_key=v.credential_public_key, sign_count=v.sign_count,
        name=str(request.data.get("name") or "Passkey")[:80], backed_up=v.credential_backed_up,
        transports=(request.data.get("credential") or {}).get("response", {}).get("transports", [])[:5],
    )
    codes = _first_factor_codes(account)
    record("mfa.webauthn_added", request=request, metadata={"credential": str(cred.id), "name": cred.name})
    notify(account, "mfa.enabled", "Passkey added", f"Passkey '{cred.name}' can now be used to sign in.", email=True)
    return Response({"status": "registered", "id": str(cred.id), "recovery_codes": codes})


@api_view(["POST"])
def webauthn_delete(request, cred_id):
    services.forbid_demo(request.user)
    require_reauth(request, request.data.get("auth_key"))
    deleted, _ = WebAuthnCredential.objects.filter(account=request.user, pk=cred_id).delete()
    if not deleted:
        raise ApiError("not_found", "No such passkey", 404)
    record("mfa.webauthn_removed", request=request, severity="warning", metadata={"credential": str(cred_id)})
    notify(request.user, "mfa.disabled", "Passkey removed", "A passkey was removed from your account.", severity="warning", email=True)
    return Response(status=204)


@api_view(["POST"])
def regenerate_recovery_codes(request):
    services.forbid_demo(request.user)
    require_reauth(request, request.data.get("auth_key"))
    if not request.user.mfa_enabled:
        raise ApiError("mfa_disabled", "Enable a second factor first", 400)
    codes = services.generate_recovery_codes(request.user)
    record("mfa.recovery_codes_regenerated", request=request, severity="warning")
    return Response({"recovery_codes": codes})


# ------------------------------------------------------------------ security report


class HealthSerializer(serializers.Serializer):
    score = serializers.IntegerField(min_value=0, max_value=100)
    total = serializers.IntegerField(min_value=0)
    weak = serializers.IntegerField(min_value=0)
    reused = serializers.IntegerField(min_value=0)
    breached = serializers.IntegerField(min_value=0)
    old = serializers.IntegerField(min_value=0)


@api_view(["POST"])
def health_report(request):
    """Client-computed aggregate counts only (no hashes, no item ids)."""
    s = HealthSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    HealthReport.objects.update_or_create(account=request.user, defaults=s.validated_data)
    return Response({"status": "ok"})


@api_view(["GET"])
def security_report(request):
    a = request.user
    since = timezone.now() - timedelta(days=30)
    events = LoginEvent.objects.filter(account=a, ts__gte=since)
    hr = HealthReport.objects.filter(account=a).first()
    devices = a.devices.exclude(status__in=["revoked", "rejected"])
    checks = [
        {"id": "mfa", "ok": a.mfa_enabled, "weight": 25, "title": "Two-step verification enabled"},
        {"id": "passkey", "ok": a.webauthn_credentials.exists(), "weight": 15, "title": "Phishing-resistant passkey registered"},
        {"id": "recovery_codes", "ok": a.recovery_codes.filter(used_at__isnull=True).count() >= 3,
         "weight": 5, "title": "MFA recovery codes available", "applicable": a.mfa_enabled},
        {"id": "pending_devices", "ok": not devices.filter(status="pending").exists(), "weight": 10, "title": "No unapproved devices"},
        {"id": "password_health", "ok": bool(hr and hr.score >= 80), "weight": 30, "title": "Vault password health ≥ 80"},
        {"id": "breaches", "ok": not a.breaches_seen, "weight": 15, "title": "Email not found in monitored breaches",
         "applicable": bool(settings.HIBP_API_KEY)},
    ]
    # Checks that can't be evaluated (feature disabled / prerequisite missing) are shown as such and
    # excluded from the score rather than silently counted as passing.
    for c in checks:
        c.setdefault("applicable", True)
    possible = sum(c["weight"] for c in checks if c["applicable"])
    score = round(100 * sum(c["weight"] for c in checks if c["ok"] and c["applicable"]) / possible)
    return Response({
        "score": score,
        "checks": checks,
        "health": {k: getattr(hr, k) for k in ("score", "total", "weak", "reused", "breached", "old", "updated_at")} if hr else None,
        "logins_30d": {"success": events.filter(success=True, stage="complete").count(), "failed": events.filter(success=False).count(),
                       "high_risk": events.filter(risk_score__gte=60).count()},
        "login_timeline": list(
            events.annotate(day=TruncDate("ts")).values("day", "success").annotate(n=Count("id")).order_by("day")
        ),
        "devices": {"approved": devices.filter(status="approved").count(), "pending": devices.filter(status="pending").count()},
        "breaches": a.breaches_seen,
        "breach_monitoring_enabled": bool(settings.HIBP_API_KEY),
    })
