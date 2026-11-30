"""Platform administration. Strictly metadata: no endpoint here returns ciphertext, wrapped
keys, or anything derived from vault contents (there is no plaintext on the server anyway).
Access requires is_staff + a session that completed MFA; every mutating action is audited."""

import time
from datetime import timedelta

from django.db import connection
from django.db.models import Count, Q, Sum
from django.db.models.functions import TruncHour
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import BasePermission
from rest_framework.response import Response

from accounts.models import Account, AuthSession
from audit.models import AuditEvent
from audit.services import audit_public_key_hex, record, verify_chain
from core.auth import require_reauth, revoke_sessions
from core.errors import ApiError
from core.redis_client import r
from devices.models import Device, LoginEvent
from orgs.models import Organization, Subscription
from vault.models import Attachment, Item


class IsPlatformAdmin(BasePermission):
    def has_permission(self, request, view):
        u = request.user
        if not (u and getattr(u, "is_staff", False)):
            return False
        if not request.auth.mfa_verified:
            raise ApiError("mfa_required", "Admin console requires a session with two-step verification", 403)
        return True


admin_only = permission_classes([IsPlatformAdmin])


def _system_health() -> dict:
    out = {}
    t = time.perf_counter()
    try:
        with connection.cursor() as c:
            c.execute("SELECT pg_database_size(current_database())")
            out["db_size_bytes"] = c.fetchone()[0]
        out["database"] = {"ok": True, "ms": round((time.perf_counter() - t) * 1000, 1)}
    except Exception:
        out["database"] = {"ok": False}
    t = time.perf_counter()
    try:
        r().ping()
        out["redis"] = {"ok": True, "ms": round((time.perf_counter() - t) * 1000, 1)}
    except Exception:
        out["redis"] = {"ok": False}
    try:
        from config.celery import app

        replies = app.control.ping(timeout=1.0)
        out["celery"] = {"ok": bool(replies), "workers": len(replies)}
    except Exception:
        out["celery"] = {"ok": False, "workers": 0}
    return out


def _api_usage(minutes=60) -> list[dict]:
    now = int(time.time() // 60)
    series = []
    pipe = r().pipeline()
    for m in range(now - minutes + 1, now + 1):
        pipe.hgetall(f"usage:{m}")
    for m, data in zip(range(now - minutes + 1, now + 1), pipe.execute()):
        total = sum(int(v) for k, v in data.items() if not k.startswith("status:"))
        series.append({"minute": m * 60, "total": total, "errors_4xx": int(data.get("status:4xx", 0)),
                       "errors_5xx": int(data.get("status:5xx", 0))})
    return series


@api_view(["GET"])
@admin_only
def overview(request):
    now = timezone.now()
    day, week = now - timedelta(days=1), now - timedelta(days=7)
    storage = {
        "items_bytes": Item.objects.aggregate(s=Sum("size"))["s"] or 0,
        "attachments_bytes": Attachment.objects.aggregate(s=Sum("size"))["s"] or 0,
    }
    subs = list(Subscription.objects.values("plan_id", "status").annotate(n=Count("id")))
    return Response({
        "users": {"total": Account.objects.count(), "verified": Account.objects.filter(email_verified=True).count(),
                  "new_7d": Account.objects.filter(created_at__gte=week).count(),
                  "mfa": Account.objects.filter(Q(totp_enabled=True) | Q(webauthn_credentials__isnull=False)).distinct().count(),
                  "disabled": Account.objects.filter(is_active=False).count()},
        "sessions": {"active": AuthSession.objects.filter(revoked_at__isnull=True, refresh_expires__gt=now).count()},
        "devices": {"total": Device.objects.count(), "pending": Device.objects.filter(status="pending").count(),
                    "new_24h": Device.objects.filter(created_at__gte=day).count()},
        "auth": {"failures_24h": LoginEvent.objects.filter(success=False, ts__gte=day).count(),
                 "success_24h": LoginEvent.objects.filter(success=True, stage="complete", ts__gte=day).count(),
                 "high_risk_24h": LoginEvent.objects.filter(risk_score__gte=60, ts__gte=day).count(),
                 "lockouts_24h": AuditEvent.objects.filter(event_type="auth.bruteforce_detected", ts__gte=day).count()},
        "incidents_24h": AuditEvent.objects.filter(severity="critical", ts__gte=day).count(),
        "organizations": Organization.objects.values("kind").annotate(n=Count("id")),
        "subscriptions": subs,
        "storage": storage,
        "api_usage": _api_usage(),
        "system": _system_health(),
        "auth_timeline": list(
            LoginEvent.objects.filter(ts__gte=week).annotate(hour=TruncHour("ts"))
            .values("hour", "success").annotate(n=Count("id")).order_by("hour")
        ),
    })


@api_view(["GET"])
@admin_only
def users(request):
    q = str(request.query_params.get("q", "")).strip().lower()
    qs = Account.objects.all().order_by("-created_at")
    if q:
        qs = qs.filter(email__icontains=q)
    qs = qs.annotate(n_devices=Count("devices", distinct=True)).select_related("subscription__plan")[:100]
    return Response([{
        "id": str(a.pk), "email": a.email, "created_at": a.created_at, "last_login": a.last_login,
        "email_verified": a.email_verified, "is_active": a.is_active, "is_staff": a.is_staff, "mfa": a.mfa_enabled,
        "devices": a.n_devices, "plan": a.subscription.plan_id if hasattr(a, "subscription") else "free",
    } for a in qs])


@api_view(["POST"])
@admin_only
def user_action(request, account_id, action):
    require_reauth(request, request.data.get("auth_key"))
    a = Account.objects.filter(pk=account_id).first()
    if not a:
        raise ApiError("not_found", "User not found", 404)
    if a.pk == request.user.pk:
        raise ApiError("invalid_state", "Cannot act on your own account here", 409)
    if action == "disable":
        a.is_active = False
        a.save(update_fields=["is_active"])
        revoke_sessions(a.sessions.all(), "admin_disabled")
    elif action == "enable":
        a.is_active = True
        a.save(update_fields=["is_active"])
    elif action == "revoke-sessions":
        revoke_sessions(a.sessions.all(), "admin_revoked")
    else:
        raise ApiError("invalid", "unknown action")
    record(f"admin.user_{action.replace('-', '_')}", request=request, account=a, severity="warning", metadata={"target": str(a.pk)})
    return Response({"status": "ok"})


@api_view(["GET"])
@admin_only
def incidents(request):
    sev = request.query_params.get("severity")
    qs = AuditEvent.objects.filter(severity__in=[sev] if sev else ["warning", "critical"]).select_related("account")[:200]
    return Response([{"id": e.id, "ts": e.ts, "type": e.event_type, "severity": e.severity, "ip": e.ip,
                      "account": e.account.email if e.account_id and e.account else None, "metadata": e.metadata} for e in qs])


@api_view(["GET"])
@admin_only
def orgs(request):
    qs = Organization.objects.annotate(n_members=Count("memberships", distinct=True), n_vaults=Count("vaults", distinct=True))
    return Response([{"id": str(o.id), "name": o.name, "kind": o.kind, "members": o.n_members, "collections": o.n_vaults,
                      "created_at": o.created_at,
                      "plan": o.subscription.plan_id if hasattr(o, "subscription") else None,
                      "status": o.subscription.status if hasattr(o, "subscription") else None} for o in qs])


@api_view(["GET"])
@admin_only
def audit_verify(request):
    result = verify_chain()
    record("admin.audit_verified", request=request, metadata={"ok": result["ok"], "checked": result["checked"]})
    return Response({**result, "audit_public_key": audit_public_key_hex()})
