"""Authentication endpoints (unauthenticated or partially-authenticated stages).

Login state machine::

    prelogin ─▶ login(auth_key + device proof) ─┬─▶ [mfa_required] ─▶ mfa/* ─┐
                                                └────────────────────────────┴─▶ device approved? ─┬─ yes ─▶ session
                                                                                                    └─ no ──▶ [device_approval_required]
                                                                                                              ─▶ device-status (poll) ─▶ session
"""

from __future__ import annotations

import json
import logging
import secrets
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework import serializers
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from webauthn import generate_authentication_options, options_to_json, verify_authentication_response
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from audit.services import record
from core import ratelimit
from core.auth import clear_refresh_cookie, issue_session, revoke_sessions, rotate_session, set_refresh_cookie, token_hash
from core.errors import ApiError
from core.net import client_ip, ip_prefix, user_agent
from core.notify import notify, push
from core.redis_client import r
from core.tasks import send_email
from denpass_crypto.encoding import b64d, b64e
from denpass_crypto.errors import CryptoError
from denpass_crypto.server import auth_verifier, check_auth, decoy_kdf_params
from devices import proof
from devices.models import Device, LoginEvent
from devices.risk import Risk, assess
from orgs.models import Plan, Subscription
from vault.models import Vault, VaultGrant

from . import services
from .models import Account, AuthSession, UsedRefreshToken
from .serializers import LoginSerializer, RecoverySerializer, MasterSerializer, RegisterSerializer, ResetSerializer, account_payload

log = logging.getLogger("denpass")

LOGIN_IP_LIMIT = (30, 300)
ACCOUNT_FAIL_LIMIT = 10
ACCOUNT_FAIL_WINDOW = 900
ACCOUNT_LOCK_SECONDS = 900
MFA_MAX_ATTEMPTS = 5

public = [api_view(["POST"]), authentication_classes([]), permission_classes([AllowAny])]


def public_post(fn):
    for deco in reversed(public):
        fn = deco(fn)
    return fn


def _b64key(value) -> bytes:
    try:
        raw = b64d(value or "")
    except CryptoError:
        return b""
    return raw if len(raw) == 32 else b""


# ====================================================================== registration


def _apply_crypto_material(account: Account, data: dict) -> None:
    account.kdf_params = data["master"]["kdf_params"]
    account.auth_verifier = auth_verifier(settings.DENPASS_PEPPER, b64d(data["master"]["auth_key"]))
    account.wrapped_account_key = data["master"]["wrapped_account_key"]
    account.recovery_wrapped_account_key = data["recovery"]["wrapped_account_key"]
    account.recovery_verifier = auth_verifier(settings.DENPASS_PEPPER, b64d(data["recovery"]["auth_key"]))
    account.public_encryption_key = b64d(data["public_identity"]["encryption_key"])
    account.public_verify_key = b64d(data["public_identity"]["verify_key"])
    account.wrapped_identity = data["wrapped_identity"]


def _create_personal_vault(account: Account, pv: dict) -> None:
    vault = Vault.objects.create(id=pv["id"], kind="personal", owner=account, name_ciphertext=pv["name_ciphertext"])
    VaultGrant.objects.create(vault=vault, account=account, wrapped_key=pv["wrapped_key"], kind="own", role="manage")


@public_post
def register(request):
    ratelimit.enforce(f"register:{client_ip(request)}", 5, 3600)
    s = RegisterSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    email = d["email"].strip().lower()
    generic = Response({"status": "check_email",
                        "detail": "If this address can be registered, we've sent a verification link."}, status=202)
    if Account.objects.filter(email=email).exists():
        # Anti-enumeration: same response; the real owner is told someone tried.
        send_email.delay(email, "[DenPass] Registration attempt",
                         "Someone tried to create a DenPass account with your email address. "
                         "You already have an account. If this was you, sign in or use your recovery key.")
        return generic
    try:
        with transaction.atomic():
            account = Account(id=d["account_id"], email=email, name=d.get("name", ""))
            account.set_unusable_password()
            _apply_crypto_material(account, d)
            account.save(force_insert=True)
            _create_personal_vault(account, d["personal_vault"])
            Subscription.objects.create(account=account, plan=Plan.objects.get(code="free"))
    except IntegrityError:
        raise ApiError("conflict", "Identifier collision; generate new identifiers and retry", 409)
    token = services.make_email_token("verify_email", account=account)
    send_email.delay(email, "[DenPass] Verify your email",
                     f"Welcome to DenPass. Confirm your email address:\n\n{services.link('/verify-email', token)}\n\n"
                     "This link expires in 24 hours.")
    record("account.registered", request=request, actor=account, account=account)
    return generic


@public_post
def verify_email(request):
    ratelimit.enforce(f"verify:{client_ip(request)}", 20, 3600)
    et = services.consume_email_token("verify_email", request.data.get("token", ""))
    if not et or not et.account:
        raise ApiError("invalid_token", "This verification link is invalid or has expired", 400)
    et.account.email_verified = True
    et.account.save(update_fields=["email_verified"])
    record("account.email_verified", account=et.account, actor=et.account, ip=client_ip(request))
    return Response({"status": "verified"})


@public_post
def resend_verification(request):
    ratelimit.enforce(f"resend:{client_ip(request)}", 5, 3600)
    email = str(request.data.get("email", "")).strip().lower()
    account = Account.objects.filter(email=email, email_verified=False).first()
    if account and ratelimit.hit(f"resend-acct:{account.pk}", 3, 3600)[0]:
        token = services.make_email_token("verify_email", account=account)
        send_email.delay(email, "[DenPass] Verify your email", f"Confirm your email address:\n\n{services.link('/verify-email', token)}")
    return Response({"status": "check_email"}, status=202)


# ====================================================================== login


@public_post
def prelogin(request):
    ratelimit.enforce(f"prelogin:{client_ip(request)}", 60, 60)
    email = str(request.data.get("email", "")).strip().lower()
    if not email or len(email) > 254:
        raise ApiError("invalid", "email required")
    account = Account.objects.filter(email=email).only("kdf_params").first()
    params = account.kdf_params if account else decoy_kdf_params(settings.DENPASS_PEPPER, email).to_dict()
    challenge = b64e(secrets.token_bytes(32))
    r().set(f"chal:{challenge}", email, ex=300)
    return Response({"kdf_params": params, "challenge": challenge})


def _log_event(request, *, account, email, device, success, stage, reason="", risk: Risk | None = None):
    ip = client_ip(request)
    LoginEvent.objects.create(
        account=account, email_attempted=email[:254], device=device, ip=ip, ip_prefix=ip_prefix(ip),
        user_agent=user_agent(request), success=success, stage=stage, failure_reason=reason,
        risk_score=risk.score if risk else 0, risk_factors=risk.factors if risk else [],
        country=risk.geo.country if risk else "", latitude=risk.geo.lat if risk else None,
        longitude=risk.geo.lon if risk else None,
    )


def _login_failed(request, email, account, reason, device=None, stage="password"):
    _log_event(request, account=account, email=email, device=device, success=False, stage=stage, reason=reason)
    if account is None:
        return
    record("auth.login_failed", account=account, ip=client_ip(request), severity="warning",
           metadata={"reason": reason, "stage": stage})
    allowed, _ = ratelimit.hit(f"login-fail:{email}", ACCOUNT_FAIL_LIMIT - 1, ACCOUNT_FAIL_WINDOW)  # lock on the Nth failure
    if not allowed and not ratelimit.locked_for(f"acct:{email}"):
        ratelimit.lock(f"acct:{email}", ACCOUNT_LOCK_SECONDS)
        record("auth.bruteforce_detected", account=account, ip=client_ip(request), severity="critical",
               metadata={"failures_in_window": ratelimit.count(f"login-fail:{email}")})
        notify(account, "auth.bruteforce", "Repeated failed sign-in attempts",
               f"We blocked sign-ins from new devices for {ACCOUNT_LOCK_SECONDS // 60} minutes after repeated failures "
               f"(latest from {client_ip(request)}). Your trusted devices are not affected. "
               "If this wasn't you, your master password is still safe as long as it's strong, "
               "but consider enabling a passkey.", severity="critical", email=True)


def _risk_dict(risk: Risk) -> dict:
    return {"score": risk.score, "factors": risk.factors, "geo": [risk.geo.country, risk.geo.lat, risk.geo.lon]}


def _risk_from(d: dict) -> Risk:
    from devices.risk import Geo

    return Risk(score=d["score"], factors=list(d["factors"]), geo=Geo(*d["geo"]))


@public_post
def login(request):
    ratelimit.enforce(f"login-ip:{client_ip(request)}", *LOGIN_IP_LIMIT)
    s = LoginSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    email = d["email"].strip().lower()
    challenge_email = r().getdel(f"chal:{d['challenge']}")
    if challenge_email != email:
        raise ApiError("invalid_challenge", "Login challenge missing or expired; restart sign-in", 400)
    try:
        der, _ = proof.load_public_key(d["device"]["public_key"])
    except ValueError:
        raise ApiError("invalid_device", "Invalid device key", 400)
    if not proof.verify(der, proof.login_message(d["challenge"], email), d["device"]["signature"]):
        raise ApiError("invalid_device_proof", "Device signature invalid", 400)

    account = Account.objects.filter(email=email).first()
    fp = proof.fingerprint(der)
    device = account.devices.filter(key_fingerprint=fp).first() if account else None
    trusted = bool(device and device.status == "approved")

    locked = ratelimit.locked_for(f"acct:{email}")
    if locked and not trusted:
        _log_event(request, account=account, email=email, device=device, success=False, stage="password", reason="locked")
        raise ApiError("account_locked", "Too many failed attempts. Try again later or use a trusted device.", 429,
                       retry_after=locked)

    presented = _b64key(d["auth_key"])
    if account is None:
        check_auth(settings.DENPASS_PEPPER, b"\0" * 32, presented or b"\1" * 32)  # equalize work
        _login_failed(request, email, None, "unknown_account")
        raise ApiError("invalid_credentials", "Email or master password is incorrect", 401)
    if not check_auth(settings.DENPASS_PEPPER, bytes(account.auth_verifier), presented):
        _login_failed(request, email, account, "bad_password", device)
        raise ApiError("invalid_credentials", "Email or master password is incorrect", 401)
    if not account.is_active:
        raise ApiError("account_disabled", "This account is disabled", 403)
    if not account.email_verified:
        raise ApiError("email_not_verified", "Verify your email address first", 403)
    ratelimit.reset(f"login-fail:{email}")

    info = d["device"]
    device_is_new = device is None
    if device is None:
        device = Device.objects.create(account=account, public_key=der, key_fingerprint=fp, name=info["name"],
                                       client_type=info["client_type"], os=info.get("os", ""), browser=info.get("browser", ""))
    elif device.status in ("rejected", "revoked"):
        _login_failed(request, email, account, f"device_{device.status}", device)
        raise ApiError("device_blocked", "This device was revoked. Reinstall or clear site data to register it again.", 403)
    else:
        device.name, device.os, device.browser = info["name"], info.get("os", ""), info.get("browser", "")
        device.save(update_fields=["name", "os", "browser"])

    risk = assess(account, device, client_ip(request), device_is_new or device.status == "pending")
    if account.mfa_enabled:
        _log_event(request, account=account, email=email, device=device, success=True, stage="password", risk=risk)
        token = services.put_state("mfa", {"account": str(account.pk), "device": str(device.pk), "risk": _risk_dict(risk),
                                           "attempts": 0}, 300)
        return Response({"status": "mfa_required", "mfa_token": token, "methods": account.mfa_methods()})
    return _after_mfa(request, account, device, risk, mfa_verified=False)


def _after_mfa(request, account, device, risk: Risk, *, mfa_verified: bool):
    if device.status == "pending":
        first = not account.devices.filter(status="approved").exists()
        if first or services.is_demo(account):
            via = "first_device" if first else "demo_account"  # shared demo: anyone with the password may sign in
            device.status, device.approved_via, device.approved_at = "approved", via, timezone.now()
            device.save(update_fields=["status", "approved_via", "approved_at"])
            record("device.approved", account=account, actor=account, device_id=device.pk, ip=client_ip(request),
                   metadata={"via": via, "device_name": device.name})
        else:
            return _request_device_approval(request, account, device, risk, mfa_verified)
    return _complete_login(request, account, device, risk, mfa_verified=mfa_verified)


def _request_device_approval(request, account, device, risk, mfa_verified):
    pending = services.put_state("pend", {"account": str(account.pk), "device": str(device.pk), "risk": _risk_dict(risk),
                                          "mfa": mfa_verified}, 900)
    email_token = services.make_email_token("approve_device", account=account, data={"device": str(device.pk)},
                                            ttl=timedelta(minutes=15))
    ip = client_ip(request)
    push(account.pk, {"type": "device.pending", "device_id": str(device.pk), "name": device.name, "ip": ip,
                      "os": device.os, "browser": device.browser})
    send_email.delay(account.email, "[DenPass] Approve new device?",
                     f"A sign-in from a new device needs approval.\n\nDevice: {device.name} ({device.os} / {device.browser})\n"
                     f"IP: {ip}\nRisk: {risk.level} ({', '.join(risk.factors) or 'none'})\n"
                     f"Device key fingerprint: {device.key_fingerprint[:16]}\n\n"
                     f"Approve from any trusted device (Devices page), or open this link within 15 minutes:\n"
                     f"{services.link('/approve-device', email_token)}\n\nIf this wasn't you, ignore this email and "
                     "change your master password.")
    record("device.approval_requested", account=account, device_id=device.pk, ip=ip, severity="warning" if risk.level != "low" else "info",
           metadata={"device_name": device.name, "risk_score": risk.score, "risk_factors": risk.factors})
    _log_event(request, account=account, email=account.email, device=device, success=True, stage="device_approval", risk=risk)
    return Response({"status": "device_approval_required", "pending_token": pending, "device_id": str(device.pk),
                     "device_fingerprint": device.key_fingerprint[:16]})


def _complete_login(request, account, device, risk: Risk, *, mfa_verified: bool):
    session, access, refresh = issue_session(account, device, request, mfa_verified=mfa_verified)
    ip = client_ip(request)
    _log_event(request, account=account, email=account.email, device=device, success=True, stage="complete", risk=risk)
    severity = {"high": "critical", "medium": "warning"}.get(risk.level, "info")
    record("auth.login_success", account=account, actor=account, device_id=device.pk, ip=ip, severity=severity,
           metadata={"risk_score": risk.score, "risk_factors": risk.factors, "mfa": mfa_verified})
    if risk.level == "high":
        record("auth.suspicious_login", account=account, device_id=device.pk, ip=ip, severity="critical",
               metadata={"risk_score": risk.score, "risk_factors": risk.factors})
    if risk.level != "low":
        notify(account, "auth.new_signin", "New sign-in to your account",
               f"Signed in on '{device.name}' from {ip}. Risk factors: {', '.join(risk.factors)}. "
               "If this wasn't you, revoke the device and change your master password.",
               severity=severity, email=True, data={"device_id": str(device.pk)})
    device.last_seen, device.last_ip = timezone.now(), ip
    if risk.geo.country:
        device.last_country = risk.geo.country
    device.save(update_fields=["last_seen", "last_ip", "last_country"])
    resp = Response({
        "status": "ok",
        "session_id": str(session.id),
        "device_id": str(device.pk),
        "access_token": access,
        "expires_in": int(settings.ACCESS_TOKEN_TTL.total_seconds()),
        "account": account_payload(account),
        "risk": {"score": risk.score, "level": risk.level, "factors": risk.factors},
    })
    set_refresh_cookie(resp, refresh)
    return resp


# ---------------------------------------------------------------------- MFA stage


def _mfa_state(request):
    token = request.data.get("mfa_token", "")
    state = services.get_state("mfa", token)
    if not state:
        raise ApiError("mfa_expired", "MFA step expired; sign in again", 401)
    if state["attempts"] >= MFA_MAX_ATTEMPTS:
        services.drop_state("mfa", token)
        raise ApiError("mfa_expired", "Too many MFA attempts; sign in again", 401)
    account = Account.objects.get(pk=state["account"])
    device = Device.objects.get(pk=state["device"])
    return token, state, account, device


def _mfa_failed(request, token, state, account, device, method):
    state["attempts"] += 1
    services.update_state("mfa", token, state)
    _login_failed(request, account.email, account, f"bad_{method}", device, stage="mfa")
    raise ApiError("invalid_mfa", "Verification code is incorrect", 401, attempts_left=MFA_MAX_ATTEMPTS - state["attempts"])


def _mfa_ok(request, token, state, account, device, method):
    services.drop_state("mfa", token)
    record("auth.mfa_success", account=account, device_id=device.pk, ip=client_ip(request), metadata={"method": method})
    return _after_mfa(request, account, device, _risk_from(state["risk"]), mfa_verified=True)


@public_post
def mfa_totp(request):
    token, state, account, device = _mfa_state(request)
    if not account.totp_enabled or not services.verify_totp(account, str(request.data.get("code", ""))):
        _mfa_failed(request, token, state, account, device, "totp")
    return _mfa_ok(request, token, state, account, device, "totp")


@public_post
def mfa_recovery_code(request):
    token, state, account, device = _mfa_state(request)
    if not services.use_recovery_code(account, str(request.data.get("code", ""))):
        _mfa_failed(request, token, state, account, device, "recovery_code")
    remaining = account.recovery_codes.filter(used_at__isnull=True).count()
    notify(account, "mfa.recovery_code_used", "An MFA recovery code was used",
           f"{remaining} recovery codes remain. Generate new ones in Security settings if this is low.",
           severity="warning", email=True)
    return _mfa_ok(request, token, state, account, device, "recovery_code")


@public_post
def mfa_webauthn_options(request):
    token, state, account, device = _mfa_state(request)
    creds = list(account.webauthn_credentials.all())
    if not creds:
        raise ApiError("no_passkeys", "No passkeys registered", 400)
    options = generate_authentication_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        allow_credentials=[PublicKeyCredentialDescriptor(id=bytes(c.credential_id)) for c in creds],
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    state["webauthn_challenge"] = b64e(options.challenge)
    services.update_state("mfa", token, state)
    return Response(json.loads(options_to_json(options)))


@public_post
def mfa_webauthn_verify(request):
    token, state, account, device = _mfa_state(request)
    credential = request.data.get("credential") or {}
    challenge = state.get("webauthn_challenge")
    try:
        raw_id = base64url_to_bytes(credential.get("rawId", ""))
    except Exception:
        raw_id = b""
    cred = account.webauthn_credentials.filter(credential_id=raw_id).first()
    if not challenge or not cred:
        _mfa_failed(request, token, state, account, device, "webauthn")
    try:
        verified = verify_authentication_response(
            credential=credential, expected_challenge=b64d(challenge), expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=settings.WEBAUTHN_ORIGINS, credential_public_key=bytes(cred.public_key),
            credential_current_sign_count=cred.sign_count,
        )
    except Exception:
        _mfa_failed(request, token, state, account, device, "webauthn")
    cred.sign_count, cred.last_used_at = verified.new_sign_count, timezone.now()
    cred.save(update_fields=["sign_count", "last_used_at"])
    return _mfa_ok(request, token, state, account, device, "webauthn")


# ---------------------------------------------------------------------- device approval stage


@public_post
def device_status(request):
    token = str(request.data.get("pending_token", ""))
    ratelimit.enforce(f"devstatus:{token[:16]}", 120, 900)
    state = services.get_state("pend", token)
    if not state:
        raise ApiError("approval_expired", "Approval window expired; sign in again", 401)
    device = Device.objects.select_related("account").get(pk=state["device"])
    if device.status == "approved":
        services.drop_state("pend", token)
        return _complete_login(request, device.account, device, _risk_from(state["risk"]), mfa_verified=state["mfa"])
    if device.status in ("rejected", "revoked"):
        services.drop_state("pend", token)
        raise ApiError("device_rejected", "This device was rejected", 403)
    return Response({"status": "pending"})


# ---------------------------------------------------------------------- refresh / logout


@public_post
def refresh(request):
    if request.META.get("HTTP_X_DENPASS_CLIENT") != "1":
        raise ApiError("csrf", "Missing client header", 403)
    origin = request.META.get("HTTP_ORIGIN")
    if origin and origin != settings.PUBLIC_ORIGIN:
        raise ApiError("csrf", "Cross-origin refresh refused", 403)
    token = request.COOKIES.get(settings.REFRESH_COOKIE_NAME, "")
    if not token.startswith("dpr_"):
        raise ApiError("no_session", "Not signed in", 401)
    h = token_hash(token)
    now = timezone.now()
    used = UsedRefreshToken.objects.select_related("session__account").filter(token_hash=h).first()
    if used:
        # A rotated-out refresh token was presented: someone holds a copy. Kill the session (committed
        # before we respond, so the error path cannot roll it back).
        s = used.session
        revoke_sessions(AuthSession.objects.filter(pk=s.pk), "refresh_reuse")
        record("session.refresh_reuse_detected", account=s.account, device_id=s.device_id, ip=client_ip(request),
               severity="critical", metadata={"session": str(s.pk)})
        notify(s.account, "session.token_reuse", "Possible session theft blocked",
               "An old session token was replayed, so we ended that session. If you didn't just restore "
               "a backup or another tab, review your devices.", severity="critical", email=True)
        raise ApiError("no_session", "Session expired", 401)
    with transaction.atomic():
        session = AuthSession.objects.select_for_update().select_related("device", "account").filter(refresh_hash=h).first()
        if session is None:
            raise ApiError("no_session", "Session expired", 401)
        if session.revoked_at or session.refresh_expires < now or session.absolute_expires < now:
            raise ApiError("no_session", "Session expired", 401)
        if session.device.status != "approved":
            raise ApiError("no_session", "Device not approved", 401)
        if str(request.data.get("session_id")) != str(session.pk) or not proof.verify_fresh(
            bytes(session.device.public_key), str(session.pk), int(request.data.get("ts") or 0), str(request.data.get("signature", ""))
        ):
            raise ApiError("invalid_device_proof", "Device proof failed", 401)
        UsedRefreshToken.objects.create(token_hash=h, session=session)
        access, new_refresh = rotate_session(session)
    resp = Response({"access_token": access, "expires_in": int(settings.ACCESS_TOKEN_TTL.total_seconds()),
                     "session_id": str(session.pk), "device_id": str(session.device_id)})
    set_refresh_cookie(resp, new_refresh)
    return resp


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def logout(request):
    revoke_sessions(AuthSession.objects.filter(pk=request.auth.pk), "logout")
    record("auth.logout", request=request)
    resp = Response({"status": "ok"})
    clear_refresh_cookie(resp)
    return resp


# ====================================================================== recovery (recovery key)


def _verify_mfa_inline(account, method, code) -> bool:
    if not account.mfa_enabled:
        return True
    if method == "totp" and account.totp_enabled:
        return services.verify_totp(account, code or "")
    if method == "recovery_code":
        return services.use_recovery_code(account, code or "")
    return False


@public_post
def recover_start(request):
    ip = client_ip(request)
    ratelimit.enforce(f"recover-ip:{ip}", 10, 3600)
    email = str(request.data.get("email", "")).strip().lower()
    ratelimit.enforce(f"recover-email:{email}", 5, 3600)
    account = Account.objects.filter(email=email).first()
    services.forbid_demo(account)
    presented = _b64key(request.data.get("recovery_auth_key"))
    if account is None or not check_auth(settings.DENPASS_PEPPER, bytes(account.recovery_verifier), presented):
        if account:
            record("account.recovery_failed", account=account, ip=ip, severity="warning")
        raise ApiError("invalid_recovery", "Recovery key does not match", 401)
    if account.mfa_enabled and not _verify_mfa_inline(account, request.data.get("mfa_method"), request.data.get("mfa_code")):
        raise ApiError("mfa_required", "Second factor required", 401, methods=[m for m in account.mfa_methods() if m != "webauthn"])
    token = services.put_state("recover", {"account": str(account.pk)}, 900)
    record("account.recovery_started", account=account, ip=ip, severity="warning")
    return Response({
        "recovery_token": token,
        "account_id": str(account.pk),
        "recovery_wrapped_account_key": account.recovery_wrapped_account_key,
        "wrapped_identity": account.wrapped_identity,
    })


class RecoverCompleteSerializer(serializers.Serializer):
    recovery_token = serializers.CharField(max_length=64)
    master = MasterSerializer()
    recovery = RecoverySerializer()


@public_post
def recover_complete(request):
    s = RecoverCompleteSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    state = services.get_state("recover", d["recovery_token"])
    if not state:
        raise ApiError("recovery_expired", "Recovery session expired", 401)
    services.drop_state("recover", d["recovery_token"])
    with transaction.atomic():
        account = Account.objects.select_for_update().get(pk=state["account"])
        account.kdf_params = d["master"]["kdf_params"]
        account.auth_verifier = auth_verifier(settings.DENPASS_PEPPER, b64d(d["master"]["auth_key"]))
        account.wrapped_account_key = d["master"]["wrapped_account_key"]
        account.recovery_wrapped_account_key = d["recovery"]["wrapped_account_key"]
        account.recovery_verifier = auth_verifier(settings.DENPASS_PEPPER, b64d(d["recovery"]["auth_key"]))
        account.save()
        revoke_sessions(account.sessions.all(), "account_recovered")
    record("account.recovered", account=account, actor=account, ip=client_ip(request), severity="critical")
    notify(account, "account.recovered", "Your account was recovered with your recovery key",
           "Your master password was reset using your recovery key and all sessions were signed out. "
           "A new recovery key was issued. If this wasn't you, contact support immediately.",
           severity="critical", email=True)
    return Response({"status": "recovered"})


# ====================================================================== account reset (data loss)


@public_post
def reset_request(request):
    ratelimit.enforce(f"reset-ip:{client_ip(request)}", 5, 3600)
    email = str(request.data.get("email", "")).strip().lower()
    account = Account.objects.filter(email=email).first()
    if account and ratelimit.hit(f"reset-acct:{account.pk}", 3, 86400)[0]:
        token = services.make_email_token("account_reset", account=account, ttl=timedelta(hours=1))
        send_email.delay(email, "[DenPass] Account reset requested",
                         "Someone asked to RESET your DenPass account. Resetting PERMANENTLY DELETES your vault, "
                         "because nobody (including us) can decrypt it without your master password or recovery key.\n\n"
                         f"If you really want this, open: {services.link('/reset-account', token)}\n\nOtherwise ignore this email.")
        record("account.reset_requested", account=account, ip=client_ip(request), severity="warning")
    return Response({"status": "check_email"}, status=202)


@public_post
def reset_info(request):
    """Inspect (without consuming) a reset token: the client needs the account id, which is
    bound into every encryption context, to generate the replacement keys."""
    ratelimit.enforce(f"reset-info:{client_ip(request)}", 20, 3600)
    import hashlib

    from .models import EmailToken

    token = str(request.data.get("token", ""))[:64]
    et = EmailToken.objects.select_related("account").filter(
        purpose="account_reset", token_hash=hashlib.sha256(token.encode()).digest(), used_at__isnull=True,
        expires_at__gt=timezone.now()).first()
    if not et:
        raise ApiError("invalid_token", "Reset link invalid or expired", 400)
    return Response({"account_id": str(et.account_id), "mfa_required": et.account.mfa_enabled,
                     "mfa_methods": [m for m in et.account.mfa_methods() if m != "webauthn"]})


@public_post
def reset_confirm(request):
    s = ResetSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    et = services.consume_email_token("account_reset", d["token"])
    if not et or not et.account:
        raise ApiError("invalid_token", "Reset link invalid or expired", 400)
    account = et.account
    if account.mfa_enabled and not _verify_mfa_inline(account, d.get("mfa_method"), d.get("mfa_code")):
        raise ApiError("mfa_required", "Second factor required to reset this account", 401)
    from sharing.models import EmergencyAccess, ItemShare
    from orgs.models import Membership

    with transaction.atomic():
        Vault.objects.filter(owner=account).delete()
        VaultGrant.objects.filter(account=account).delete()
        ItemShare.objects.filter(recipient=account).delete()
        EmergencyAccess.objects.filter(grantor=account).delete()
        EmergencyAccess.objects.filter(grantee=account).update(status="accepted", sealed_account_key="")
        Membership.objects.filter(account=account, status="confirmed").update(status="accepted", confirmed_at=None)
        revoke_sessions(account.sessions.all(), "account_reset")
        account.devices.all().delete()
        _apply_crypto_material(account, d)
        account.save()
        _create_personal_vault(account, d["personal_vault"])
    record("account.reset", account=account, actor=account, ip=client_ip(request), severity="critical")
    notify(account, "account.reset", "Your account was reset", "All vault data was deleted and new keys were created.",
           severity="critical", email=True)
    return Response({"status": "reset"})
