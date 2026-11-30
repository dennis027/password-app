from django.utils import timezone
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from accounts import services
from accounts.models import AuthSession
from audit.services import record
from core import ratelimit
from core.auth import revoke_sessions
from core.errors import ApiError
from core.net import client_ip
from core.notify import notify, push

from .models import Device, LoginEvent


def _device_json(d: Device, current_device_id) -> dict:
    active = d.sessions.filter(revoked_at__isnull=True, refresh_expires__gt=timezone.now())
    return {
        "id": str(d.id), "name": d.name, "client_type": d.client_type, "os": d.os, "browser": d.browser,
        "status": d.status, "approved_via": d.approved_via, "approved_at": d.approved_at, "created_at": d.created_at,
        "last_seen": d.last_seen, "last_ip": d.last_ip, "last_country": d.last_country,
        "key_fingerprint": d.key_fingerprint[:16], "current": str(d.id) == str(current_device_id),
        "sessions": [{"id": str(s.id), "created_at": s.created_at, "last_seen": s.last_seen, "ip": s.ip,
                      "user_agent": s.user_agent, "mfa_verified": s.mfa_verified, "anomalies": s.anomalies,
                      "current": s.pk == getattr(current_device_id, "session_pk", None)} for s in active],
    }


@api_view(["GET"])
def list_devices(request):
    devices = Device.objects.filter(account=request.user).exclude(status="rejected").order_by("-last_seen", "-created_at")
    data = [_device_json(d, request.auth.device_id) for d in devices]
    for d in data:
        for s in d["sessions"]:
            s["current"] = s["id"] == str(request.auth.pk)
    return Response(data)


def _get_device(request, device_id) -> Device:
    d = Device.objects.filter(account=request.user, pk=device_id).first()
    if not d:
        raise ApiError("not_found", "No such device", 404)  # IDOR-safe: other users' devices are invisible
    return d


@api_view(["POST"])
def approve(request, device_id):
    d = _get_device(request, device_id)
    if d.status != "pending":
        raise ApiError("invalid_state", f"Device is {d.status}", 409)
    if request.user.mfa_enabled and not request.auth.mfa_verified:
        raise ApiError("mfa_required", "Approve from a session that completed two-step verification", 403)
    d.status, d.approved_via, d.approved_at = "approved", f"device:{request.auth.device_id}", timezone.now()
    d.save(update_fields=["status", "approved_via", "approved_at"])
    record("device.approved", request=request, metadata={"approved_device": str(d.id), "via": "trusted_device"})
    notify(request.user, "device.approved", "New device approved", f"'{d.name}' can now access your vault.", email=True)
    return Response({"status": "approved"})


@api_view(["POST"])
def reject(request, device_id):
    d = _get_device(request, device_id)
    if d.status != "pending":
        raise ApiError("invalid_state", f"Device is {d.status}", 409)
    d.status = "rejected"
    d.save(update_fields=["status"])
    record("device.rejected", request=request, severity="warning", metadata={"rejected_device": str(d.id)})
    notify(request.user, "device.rejected", "Device sign-in rejected",
           f"You rejected '{d.name}'. If you didn't start that sign-in, change your master password.", severity="warning")
    return Response({"status": "rejected"})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def approve_by_email(request):
    ratelimit.enforce(f"approve-email:{client_ip(request)}", 10, 3600)
    et = services.consume_email_token("approve_device", str(request.data.get("token", "")))
    if not et:
        raise ApiError("invalid_token", "Approval link invalid or expired", 400)
    d = Device.objects.filter(pk=et.data.get("device"), account=et.account, status="pending").first()
    if not d:
        raise ApiError("invalid_state", "Device is no longer pending", 409)
    d.status, d.approved_via, d.approved_at = "approved", "email", timezone.now()
    d.save(update_fields=["status", "approved_via", "approved_at"])
    record("device.approved", account=et.account, ip=client_ip(request), severity="warning",
           metadata={"approved_device": str(d.id), "via": "email"})
    push(et.account.pk, {"type": "device.approved", "device_id": str(d.id)})
    return Response({"status": "approved", "device": d.name})


@api_view(["POST"])
def revoke(request, device_id):
    """Lost/stolen device: kill its sessions immediately and block its key from logging in again."""
    d = _get_device(request, device_id)
    n = revoke_sessions(d.sessions.all(), "device_revoked")
    d.status = "revoked"
    d.save(update_fields=["status"])
    record("device.revoked", request=request, severity="warning", metadata={"revoked_device": str(d.id), "sessions": n})
    notify(request.user, "device.revoked", "Device revoked", f"'{d.name}' was signed out and can no longer sign in.", severity="warning")
    return Response({"status": "revoked", "sessions_revoked": n})


@api_view(["POST"])
def rename(request, device_id):
    d = _get_device(request, device_id)
    d.name = str(request.data.get("name", ""))[:120] or d.name
    d.save(update_fields=["name"])
    return Response({"status": "ok"})


@api_view(["POST"])
def revoke_session(request, session_id):
    s = AuthSession.objects.filter(account=request.user, pk=session_id).first()
    if not s:
        raise ApiError("not_found", "No such session", 404)
    revoke_sessions(AuthSession.objects.filter(pk=s.pk), "user_revoked")
    record("session.revoked", request=request, metadata={"session": str(s.pk)})
    return Response({"status": "revoked"})


@api_view(["POST"])
def revoke_all(request):
    keep_current = bool(request.data.get("keep_current", True))
    qs = request.user.sessions.all()
    if keep_current:
        qs = qs.exclude(pk=request.auth.pk)
    n = revoke_sessions(qs, "revoke_all")
    record("session.revoked_all", request=request, severity="warning", metadata={"count": n, "kept_current": keep_current})
    return Response({"status": "ok", "sessions_revoked": n})


@api_view(["GET"])
def login_history(request):
    events = LoginEvent.objects.filter(account=request.user).select_related("device").order_by("-ts")[:100]
    return Response([{
        "ts": e.ts, "ip": e.ip, "country": e.country, "success": e.success, "stage": e.stage, "reason": e.failure_reason,
        "risk_score": e.risk_score, "risk_factors": e.risk_factors, "device": e.device.name if e.device else None,
        "user_agent": e.user_agent,
    } for e in events])
