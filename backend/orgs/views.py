"""Organizations (family / business / enterprise), RBAC, onboarding/offboarding, policies, billing."""

from __future__ import annotations

import csv
import io
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Avg, Count, Q, Sum
from django.http import HttpResponse
from django.utils import timezone
from rest_framework import serializers
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from accounts.models import Account
from audit.models import AuditEvent
from audit.services import record
from core.auth import require_reauth
from core.errors import ApiError
from core.notify import notify
from core.tasks import send_email
from core.validators import envelope_field
from devices.models import LoginEvent
from vault.models import HealthReport, Item, Vault, VaultGrant
from vault.views import _public

from .access import ORG_ROLE_ORDER, limit, membership, plan_for_account, plan_for_org
from .models import Membership, Organization, Plan, Subscription

POLICY_SPEC = {
    "require_mfa": bool,
    "disable_export": bool,
    "min_generated_length": int,
    "max_vault_timeout_minutes": int,
}


class GrantIn(serializers.Serializer):
    vault_id = serializers.UUIDField(required=False)
    account_id = serializers.UUIDField(required=False)
    wrapped_key = envelope_field(1024, sealed=True)
    role = serializers.ChoiceField(choices=["read", "write", "manage"], default="write")


class OrgCreateSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=120)
    kind = serializers.ChoiceField(choices=["family", "business", "enterprise"])
    collection_id = serializers.UUIDField()
    collection_name_ciphertext = envelope_field(2048)
    collection_wrapped_key = envelope_field(1024, sealed=True)


def _org_json(m: Membership) -> dict:
    o = m.organization
    return {"id": str(o.id), "name": o.name, "kind": o.kind, "role": m.role, "status": m.status, "policies": o.policies,
            "created_at": o.created_at, "plan": plan_for_org(o).code}


@api_view(["GET", "POST"])
def orgs(request):
    me = request.user
    if request.method == "GET":
        ms = Membership.objects.filter(Q(account=me) | Q(email=me.email, status="invited")).select_related("organization")
        return Response([_org_json(m) for m in ms])
    s = OrgCreateSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    with transaction.atomic():
        org = Organization.objects.create(name=d["name"], kind=d["kind"], created_by=me,
                                          policies={"require_mfa": d["kind"] != "family"})
        Membership.objects.create(organization=org, account=me, email=me.email, role="owner", status="confirmed",
                                  confirmed_at=timezone.now())
        Subscription.objects.create(organization=org, plan=Plan.objects.get(code=d["kind"]), status="trialing",
                                    current_period_end=timezone.now() + timedelta(days=14))
        v = Vault.objects.create(id=d["collection_id"], kind="org", organization=org, name_ciphertext=d["collection_name_ciphertext"])
        VaultGrant.objects.create(vault=v, account=me, wrapped_key=d["collection_wrapped_key"], kind="sealed", sealed_by=me, role="manage")
    record("org.created", request=request, organization_id=org.id, metadata={"kind": org.kind})
    return Response({"id": str(org.id)}, status=201)


@api_view(["GET", "PATCH", "DELETE"])
def org_detail(request, org_id):
    m = membership(request.user, org_id)
    org = m.organization
    if request.method == "PATCH":
        membership(request.user, org_id, "admin")
        if "name" in request.data:
            org.name = str(request.data["name"])[:120]
        pol = request.data.get("policies")
        if pol is not None:
            if not isinstance(pol, dict):
                raise ApiError("invalid", "policies must be an object")
            if org.kind == "family" and pol:
                raise ApiError("plan_limit", "Policies require a Business or Enterprise organization", 402)
            for k, v in pol.items():
                if k not in POLICY_SPEC or not isinstance(v, POLICY_SPEC[k]) or (isinstance(v, int) and not isinstance(v, bool) and not 0 <= v <= 1440):
                    raise ApiError("invalid", f"invalid policy {k!r}")
                org.policies[k] = v
        org.save()
        record("org.policies_updated", request=request, organization_id=org.id, metadata={"policies": org.policies})
        return Response({"status": "ok"})
    if request.method == "DELETE":
        membership(request.user, org_id, "owner")
        require_reauth(request, request.data.get("auth_key"))
        record("org.deleted", request=request, organization_id=org.id, severity="critical", metadata={"name": org.name})
        org.delete()
        return Response(status=204)
    data = _org_json(m)
    sub = getattr(org, "subscription", None)
    data["subscription"] = {"plan": sub.plan.code, "status": sub.status, "seats": sub.seats,
                            "current_period_end": sub.current_period_end} if sub else None
    data["collections"] = [{"id": str(v.id), "name_ciphertext": v.name_ciphertext, "rotation_recommended": v.rotation_recommended,
                            "members": v.grants.count(), "items": v.items.filter(deleted_at__isnull=True).count()}
                           for v in org.vaults.all()]
    if ORG_ROLE_ORDER[m.role] >= ORG_ROLE_ORDER["manager"]:
        data["members"] = [{
            "id": str(x.id), "email": x.email, "role": x.role, "status": x.status, "created_at": x.created_at,
            "mfa_enabled": x.account.mfa_enabled if x.account else None,
            **({"public": _public(x.account)} if x.account else {}),
            "collections": list(VaultGrant.objects.filter(vault__organization=org, account=x.account).values_list("vault_id", flat=True))
            if x.account else [],
        } for x in org.memberships.select_related("account")]
    return Response(data)


@api_view(["POST"])
def invite(request, org_id):
    m = membership(request.user, org_id, "admin")
    org = m.organization
    email = str(request.data.get("email", "")).strip().lower()
    role = request.data.get("role", "member")
    if role not in ORG_ROLE_ORDER or (role == "owner" and m.role != "owner"):
        raise ApiError("invalid", "invalid role")
    max_members = limit(plan_for_org(org), "max_members")
    if max_members is not None and org.memberships.count() >= max_members:
        raise ApiError("plan_limit", f"Your plan allows {max_members} members", 402)
    try:
        inv = Membership.objects.create(organization=org, email=email, role=role, invited_by=request.user,
                                        account=None)
    except IntegrityError:
        raise ApiError("conflict", "Already a member or invited", 409)
    send_email.delay(email, f"[DenPass] Join {org.name}",
                     f"{request.user.email} invited you to the '{org.name}' organization on DenPass.\n"
                     f"Sign in or register with this email, then accept under Organizations: {settings.PUBLIC_ORIGIN}/orgs")
    record("org.member_invited", request=request, organization_id=org.id, metadata={"membership": str(inv.id), "role": role})
    return Response({"id": str(inv.id)}, status=201)


@api_view(["POST"])
def accept(request, org_id):
    m = Membership.objects.filter(organization_id=org_id, email=request.user.email, status="invited").first()
    if not m:
        raise ApiError("not_found", "No pending invitation", 404)
    m.account, m.status = request.user, "accepted"
    m.save(update_fields=["account", "status"])
    for admin in Membership.objects.filter(organization_id=org_id, role__in=["owner", "admin"], status="confirmed").select_related("account"):
        notify(admin.account, "org.member_accepted", "Member awaiting confirmation",
               f"{request.user.email} accepted the invitation to {m.organization.name}. Verify their fingerprint and confirm them.")
    record("org.member_accepted", request=request, organization_id=m.organization_id)
    return Response({"status": "accepted", "fingerprint": request.user.public_identity.fingerprint()})


class ConfirmSerializer(serializers.Serializer):
    grants = GrantIn(many=True)


@api_view(["POST"])
def confirm_member(request, org_id, member_id):
    """Key exchange step: an admin who verified the member's fingerprint seals collection keys to them."""
    admin = membership(request.user, org_id, "admin")
    s = ConfirmSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    with transaction.atomic():
        m = Membership.objects.select_for_update().filter(organization_id=org_id, pk=member_id, status="accepted").first()
        if not m:
            raise ApiError("not_found", "No member awaiting confirmation", 404)
        for g in s.validated_data["grants"]:
            vault = Vault.objects.filter(pk=g.get("vault_id"), organization_id=org_id).first()
            if not vault or not VaultGrant.objects.filter(vault=vault, account=request.user, role="manage").exists():
                raise ApiError("not_found", "Collection not found or you cannot manage it", 404)
            VaultGrant.objects.update_or_create(vault=vault, account=m.account, defaults={
                "wrapped_key": g["wrapped_key"], "kind": "sealed", "sealed_by": request.user, "role": g["role"]})
        m.status, m.confirmed_at = "confirmed", timezone.now()
        m.save(update_fields=["status", "confirmed_at"])
    record("org.member_confirmed", request=request, organization_id=admin.organization_id,
           metadata={"membership": str(m.id), "collections": len(s.validated_data["grants"])})
    notify(m.account, "org.confirmed", f"You now have access to {admin.organization.name}", "Shared collections are in your vault.")
    return Response({"status": "confirmed"})


@api_view(["PATCH", "DELETE"])
def member_detail(request, org_id, member_id):
    me = membership(request.user, org_id, "admin")
    m = Membership.objects.filter(organization_id=org_id, pk=member_id).select_related("account").first()
    if not m:
        raise ApiError("not_found", "Member not found", 404)
    owners = Membership.objects.filter(organization_id=org_id, role="owner", status="confirmed")
    if m.role == "owner" and me.role != "owner":
        raise ApiError("forbidden", "Only owners can change owners", 403)
    if request.method == "PATCH":
        role = request.data.get("role")
        if role not in ORG_ROLE_ORDER or (role == "owner" and me.role != "owner"):
            raise ApiError("invalid", "invalid role")
        if m.role == "owner" and role != "owner" and owners.count() <= 1:
            raise ApiError("invalid_state", "An organization needs at least one owner", 409)
        m.role = role
        m.save(update_fields=["role"])
        record("org.member_role_changed", request=request, organization_id=m.organization_id, metadata={"membership": str(m.id), "role": role})
        return Response({"status": "ok"})
    # Offboarding
    if m.role == "owner" and owners.count() <= 1:
        raise ApiError("invalid_state", "Cannot remove the last owner", 409)
    with transaction.atomic():
        affected = []
        if m.account:
            grants = VaultGrant.objects.filter(vault__organization_id=org_id, account=m.account)
            affected = list(grants.values_list("vault_id", flat=True))
            grants.delete()
            Vault.objects.filter(pk__in=affected).update(rotation_recommended=True)
            from sharing.models import ItemShare

            ItemShare.objects.filter(item__vault__organization_id=org_id, recipient=m.account).update(revoked_at=timezone.now())
        m.delete()
    record("org.member_removed", request=request, organization_id=org_id, severity="warning",
           metadata={"email": m.email, "collections_flagged_for_rotation": len(affected)})
    if m.account:
        notify(m.account, "org.removed", "Removed from organization", f"You were removed from {me.organization.name}.")
    return Response({"status": "removed", "collections_needing_rotation": [str(v) for v in affected]})


class CollectionSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    name_ciphertext = envelope_field(2048)
    grants = GrantIn(many=True)


@api_view(["POST"])
def create_collection(request, org_id):
    membership(request.user, org_id, "manager")
    s = CollectionSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    confirmed = set(Membership.objects.filter(organization_id=org_id, status="confirmed").values_list("account_id", flat=True))
    if not any(str(g.get("account_id")) == str(request.user.pk) for g in d["grants"]):
        raise ApiError("invalid", "Include a grant for yourself")
    try:
        with transaction.atomic():
            v = Vault.objects.create(id=d["id"], kind="org", organization_id=org_id, name_ciphertext=d["name_ciphertext"])
            for g in d["grants"]:
                if g.get("account_id") not in confirmed:
                    raise ApiError("not_member", "All grantees must be confirmed members", 409)
                VaultGrant.objects.create(vault=v, account_id=g["account_id"], wrapped_key=g["wrapped_key"], kind="sealed",
                                          sealed_by=request.user, role="manage" if g["account_id"] == request.user.pk else g["role"])
    except IntegrityError:
        raise ApiError("conflict", "Collection id exists", 409)
    record("org.collection_created", request=request, organization_id=org_id, metadata={"vault": str(v.id)})
    return Response({"id": str(v.id)}, status=201)


@api_view(["DELETE"])
def delete_collection(request, org_id, vault_id):
    membership(request.user, org_id, "admin")
    v = Vault.objects.filter(pk=vault_id, organization_id=org_id).first()
    if not v:
        raise ApiError("not_found", "Collection not found", 404)
    record("org.collection_deleted", request=request, organization_id=org_id, severity="warning", metadata={"vault": str(v.id)})
    v.delete()
    return Response(status=204)


@api_view(["GET"])
def org_dashboard(request, org_id):
    m = membership(request.user, org_id, "admin")
    org = m.organization
    members = org.memberships.select_related("account")
    accounts = [x.account for x in members if x.account and x.status == "confirmed"]
    week = timezone.now() - timedelta(days=7)
    health = HealthReport.objects.filter(account__in=accounts).aggregate(
        avg=Avg("score"), weak=Sum("weak"), reused=Sum("reused"), breached=Sum("breached"), reporting=Count("account"))
    return Response({
        "members": {"total": members.count(), "confirmed": len(accounts),
                    "pending": members.exclude(status="confirmed").count(),
                    "mfa_enabled": sum(1 for a in accounts if a.mfa_enabled)},
        "health": health,
        "logins_7d": {"failed": LoginEvent.objects.filter(account__in=accounts, success=False, ts__gte=week).count(),
                      "high_risk": LoginEvent.objects.filter(account__in=accounts, risk_score__gte=60, ts__gte=week).count()},
        "collections": {"total": org.vaults.count(), "needing_rotation": org.vaults.filter(rotation_recommended=True).count(),
                        "items": Item.objects.filter(vault__organization=org, deleted_at__isnull=True).count()},
        "policies": org.policies,
        "non_compliant": [a.email for a in accounts if org.policies.get("require_mfa") and not a.mfa_enabled],
    })


@api_view(["GET"])
def org_audit(request, org_id):
    m = membership(request.user, org_id, "admin")
    events = AuditEvent.objects.filter(organization_id=org_id).select_related("actor")[:1000]
    rows = [{"id": e.id, "ts": e.ts, "type": e.event_type, "actor": e.actor.email if e.actor else None, "ip": e.ip,
             "severity": e.severity, "metadata": e.metadata, "hash": e.hash} for e in events]
    if request.query_params.get("format") == "csv":
        if m.organization.kind != "enterprise":
            raise ApiError("plan_limit", "Audit export requires Enterprise", 402)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "ts", "type", "actor", "ip", "severity", "metadata", "hash"])
        for r_ in rows:
            w.writerow([r_["id"], r_["ts"].isoformat(), r_["type"], r_["actor"], r_["ip"], r_["severity"], r_["metadata"], r_["hash"]])
        record("org.audit_exported", request=request, organization_id=org_id)
        resp = HttpResponse(buf.getvalue(), content_type="text/csv")
        resp["Content-Disposition"] = f'attachment; filename="denpass-audit-{org_id}.csv"'
        return resp
    return Response(rows[:200])


# ====================================================================== billing


@api_view(["GET"])
def plans(request):
    return Response([{"code": p.code, "name": p.name, "monthly_price_cents": p.monthly_price_cents, "per_seat": p.per_seat,
                      "limits": p.limits} for p in Plan.objects.order_by("monthly_price_cents")])


@api_view(["GET"])
def my_subscription(request):
    sub = Subscription.objects.select_related("plan").filter(account=request.user).first()
    plan = plan_for_account(request.user)
    used = Item.objects.filter(vault__owner=request.user, deleted_at__isnull=True).count()
    return Response({"plan": plan.code, "plan_name": plan.name, "status": sub.status if sub else "active",
                     "current_period_end": sub.current_period_end if sub else None, "limits": plan.limits,
                     "usage": {"items": used}, "billing_configured": bool(settings.STRIPE_SECRET_KEY),
                     "dev_mode": settings.BILLING_DEV_MODE})


@api_view(["POST"])
def checkout(request):
    code = request.data.get("plan")
    org_id = request.data.get("org_id")
    plan = Plan.objects.filter(code=code).first()
    if not plan or plan.code == "free":
        raise ApiError("invalid", "Unknown plan")
    if org_id:
        m = membership(request.user, org_id, "owner")
        target = {"organization": m.organization}
    else:
        if plan.code != "premium":
            raise ApiError("invalid", "Personal accounts can subscribe to Premium; create an organization for team plans")
        target = {"account": request.user}
    if settings.STRIPE_SECRET_KEY and settings.STRIPE_PRICE_IDS.get(plan.code):
        import stripe

        stripe.api_key = settings.STRIPE_SECRET_KEY
        session = stripe.checkout.Session.create(
            mode="subscription",
            line_items=[{"price": settings.STRIPE_PRICE_IDS[plan.code], "quantity": 1}],
            success_url=f"{settings.PUBLIC_ORIGIN}/billing?status=success",
            cancel_url=f"{settings.PUBLIC_ORIGIN}/billing?status=cancel",
            client_reference_id=str(org_id or request.user.pk),
            metadata={"plan": plan.code, "target": "org" if org_id else "account", "id": str(org_id or request.user.pk)},
        )
        return Response({"checkout_url": session.url})
    if settings.BILLING_DEV_MODE:
        Subscription.objects.update_or_create(**target, defaults={"plan": plan, "status": "active",
                                                                  "current_period_end": timezone.now() + timedelta(days=30)})
        record("billing.plan_changed_dev", request=request, organization_id=org_id, metadata={"plan": plan.code})
        return Response({"status": "active", "dev_mode": True})
    raise ApiError("billing_not_configured", "Billing is not configured on this server", 503)


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def stripe_webhook(request):
    if not settings.STRIPE_WEBHOOK_SECRET:
        raise ApiError("billing_not_configured", "Billing is not configured", 503)
    import stripe

    try:
        event = stripe.Webhook.construct_event(request.body, request.META.get("HTTP_STRIPE_SIGNATURE", ""),
                                               settings.STRIPE_WEBHOOK_SECRET)
    except Exception:
        raise ApiError("invalid_signature", "Invalid signature", 400)
    obj = event["data"]["object"]
    if event["type"] == "checkout.session.completed":
        md = obj.get("metadata") or {}
        plan = Plan.objects.filter(code=md.get("plan")).first()
        if plan:
            target = {"organization_id": md["id"]} if md.get("target") == "org" else {"account_id": md.get("id")}
            Subscription.objects.update_or_create(**target, defaults={
                "plan": plan, "status": "active", "stripe_customer_id": obj.get("customer") or "",
                "stripe_subscription_id": obj.get("subscription") or ""})
    elif event["type"] in ("customer.subscription.updated", "customer.subscription.deleted"):
        status = {"active": "active", "trialing": "trialing", "past_due": "past_due"}.get(obj.get("status"), "canceled")
        Subscription.objects.filter(stripe_subscription_id=obj.get("id")).update(status=status)
    record("billing.webhook", metadata={"stripe_event": event["type"]})
    return Response({"received": True})
