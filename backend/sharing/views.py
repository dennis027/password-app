"""Zero-knowledge sharing: item shares, link shares, emergency access.

The server stores signcrypted keys and ciphertext plus access metadata. It enforces
expiry, revocation, view limits, and waiting periods; it can never decrypt."""

from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import F
from django.utils import timezone
from rest_framework import serializers
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from accounts.models import Account
from accounts.serializers import KdfParamsField
from audit.services import record
from core import ratelimit
from core.errors import ApiError
from core.net import client_ip
from core.notify import notify
from core.tasks import send_email
from core.validators import b64_bytes_field, envelope_field
from denpass_crypto.encoding import b64d
from denpass_crypto.errors import CryptoError
from denpass_crypto.sharing import server_check_access
from orgs.access import limit, plan_for_account, vault_access
from vault.models import Item, Vault, VaultGrant
from vault.views import _item_json, _public

from .models import EmergencyAccess, ItemShare, LinkShare

# ====================================================================== item shares


class ItemShareSerializer(serializers.Serializer):
    item_id = serializers.UUIDField()
    recipient_id = serializers.UUIDField()
    sealed_item_key = envelope_field(1024, sealed=True)
    expires_in_hours = serializers.IntegerField(min_value=1, max_value=24 * 365, required=False)


def _share_json(s: ItemShare, *, received: bool) -> dict:
    out = {"id": str(s.id), "item_id": str(s.item_id), "created_at": s.created_at, "expires_at": s.expires_at,
           "revoked": s.revoked_at is not None, "last_accessed_at": s.last_accessed_at}
    if received:
        out.update({"sender": _public(s.sender), "sealed_item_key": s.sealed_item_key, "item": _item_json(s.item)})
    else:
        out.update({"recipient": {"account_id": str(s.recipient_id), "email": s.recipient.email}})
    return out


@api_view(["GET", "POST"])
def item_shares(request):
    if request.method == "GET":
        sent = ItemShare.objects.filter(sender=request.user, revoked_at__isnull=True).select_related("recipient")
        return Response([_share_json(s, received=False) for s in sent])
    s = ItemShareSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    item = Item.objects.select_related("vault").filter(pk=d["item_id"], deleted_at__isnull=True).first()
    if not item:
        raise ApiError("not_found", "Item not found", 404)
    vault_access(request.user, item.vault_id, "write")
    recipient = Account.objects.filter(pk=d["recipient_id"], is_active=True).exclude(pk=request.user.pk).first()
    if not recipient:
        raise ApiError("not_found", "Recipient not found", 404)
    expires = timezone.now() + timedelta(hours=d["expires_in_hours"]) if d.get("expires_in_hours") else None
    share = ItemShare.objects.create(item=item, sender=request.user, recipient=recipient,
                                     sealed_item_key=d["sealed_item_key"], expires_at=expires)
    record("share.item_created", request=request, metadata={"share": str(share.id), "item": str(item.pk), "recipient": str(recipient.pk)})
    notify(recipient, "share.item", "An item was shared with you", f"{request.user.email} shared a credential with you.")
    return Response({"id": str(share.id)}, status=201)


@api_view(["GET"])
def received_shares(request):
    now = timezone.now()
    qs = (ItemShare.objects.filter(recipient=request.user, revoked_at__isnull=True, item__deleted_at__isnull=True)
          .exclude(expires_at__lt=now).select_related("sender", "item").prefetch_related("item__attachments"))
    out = [_share_json(s, received=True) for s in qs]
    qs.update(last_accessed_at=now)
    return Response(out)


@api_view(["POST"])
def revoke_item_share(request, share_id):
    s = ItemShare.objects.filter(pk=share_id).filter(sender=request.user).first() or \
        ItemShare.objects.filter(pk=share_id, recipient=request.user).first()
    if not s:
        raise ApiError("not_found", "Share not found", 404)
    s.revoked_at = timezone.now()
    s.save(update_fields=["revoked_at"])
    record("share.item_revoked", request=request, metadata={"share": str(s.id)})
    return Response({"status": "revoked", "note": "The recipient may have copied the secret already; rotate it if needed."})


# ====================================================================== link shares


class LinkCreateSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    ciphertext = envelope_field(64 * 1024)
    access_verifier = b64_bytes_field(32)
    kdf_params = KdfParamsField(required=False, allow_null=True)
    expires_in_hours = serializers.IntegerField(min_value=1, max_value=24 * 30)
    max_views = serializers.IntegerField(min_value=1, max_value=1000, required=False, allow_null=True)
    label_ciphertext = envelope_field(2048, required=False, allow_blank=True)


@api_view(["GET", "POST"])
def links(request):
    if request.method == "GET":
        qs = LinkShare.objects.filter(owner=request.user, revoked_at__isnull=True, expires_at__gt=timezone.now()).order_by("-created_at")
        return Response([{"id": str(l.id), "label_ciphertext": l.label_ciphertext, "expires_at": l.expires_at, "views": l.views,
                          "max_views": l.max_views, "password_protected": l.kdf_params is not None, "created_at": l.created_at}
                         for l in qs])
    ratelimit.enforce(f"link-create:{request.user.pk}", 60, 3600)
    s = LinkCreateSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    try:
        link = LinkShare.objects.create(
            id=d["id"], owner=request.user, ciphertext=d["ciphertext"], access_verifier=b64d(d["access_verifier"]),
            kdf_params=d.get("kdf_params"), expires_at=timezone.now() + timedelta(hours=d["expires_in_hours"]),
            max_views=d.get("max_views"), label_ciphertext=d.get("label_ciphertext", ""))
    except IntegrityError:
        raise ApiError("conflict", "Link id exists", 409)
    record("share.link_created", request=request, metadata={"link": str(link.id), "max_views": link.max_views,
                                                             "pw_protected": link.kdf_params is not None})
    return Response({"id": str(link.id), "expires_at": link.expires_at}, status=201)


@api_view(["POST"])
def revoke_link(request, link_id):
    n = LinkShare.objects.filter(pk=link_id, owner=request.user, revoked_at__isnull=True).update(revoked_at=timezone.now())
    if not n:
        raise ApiError("not_found", "Link not found", 404)
    record("share.link_revoked", request=request, metadata={"link": str(link_id)})
    return Response({"status": "revoked"})


def _live_link(link_id):
    link = LinkShare.objects.filter(pk=link_id, revoked_at__isnull=True, expires_at__gt=timezone.now()).first()
    if not link or (link.max_views is not None and link.views >= link.max_views):
        raise ApiError("not_found", "This link has expired or does not exist", 404)
    return link


@api_view(["GET"])
@authentication_classes([])
@permission_classes([AllowAny])
def link_meta(request, link_id):
    ratelimit.enforce(f"link-meta:{client_ip(request)}", 60, 60)
    link = _live_link(link_id)
    return Response({"password_protected": link.kdf_params is not None, "kdf_params": link.kdf_params,
                     "expires_at": link.expires_at,
                     "views_left": None if link.max_views is None else link.max_views - link.views})


MAX_LINK_FAILURES = 10


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def link_open(request, link_id):
    ip = client_ip(request)
    ratelimit.enforce(f"link-open:{ip}", 30, 300)
    try:
        token = b64d(str(request.data.get("access_token", "")))
    except CryptoError:
        token = b""
    with transaction.atomic():
        link = LinkShare.objects.select_for_update().filter(pk=link_id).first()
        if not link or link.revoked_at or link.expires_at <= timezone.now() or (
                link.max_views is not None and link.views >= link.max_views):
            raise ApiError("not_found", "This link has expired or does not exist", 404)
        granted = server_check_access(bytes(link.access_verifier), token)
        if granted:
            link.views += 1
            link.save(update_fields=["views"])
        else:
            # Committed (not raised inside the transaction) so the guess counter cannot be rolled back.
            link.failed_attempts += 1
            if link.failed_attempts >= MAX_LINK_FAILURES:
                link.revoked_at = timezone.now()
            link.save(update_fields=["failed_attempts", "revoked_at"])
    if not granted:
        record("share.link_bad_password", account=link.owner, ip=ip, severity="warning",
               metadata={"link": str(link.id), "failures": link.failed_attempts})
        raise ApiError("invalid_access", "Wrong password", 403, attempts_left=max(0, MAX_LINK_FAILURES - link.failed_attempts))
    record("share.link_opened", account=link.owner, ip=ip, metadata={"link": str(link.id), "views": link.views})
    if link.max_views == 1:
        notify(link.owner, "share.link_opened", "Your one-time link was opened", "The secret was viewed and the link is now dead.")
    return Response({"ciphertext": link.ciphertext, "views_left": None if link.max_views is None else link.max_views - link.views})


# ====================================================================== emergency access


def _ea_json(e: EmergencyAccess, me) -> dict:
    other = e.grantee if e.grantor_id == me.pk else e.grantor
    out = {"id": str(e.id), "role": "grantor" if e.grantor_id == me.pk else "grantee", "status": e.status,
           "wait_days": e.wait_days, "grantee_email": e.grantee_email, "grantor_email": e.grantor.email,
           "requested_at": e.requested_at, "created_at": e.created_at,
           "auto_approve_at": e.requested_at + timedelta(days=e.wait_days) if e.requested_at else None}
    if other is not None:
        out["other"] = _public(other)
    return out


def _maybe_auto_approve(e: EmergencyAccess) -> None:
    if e.status == "recovery_requested" and e.requested_at and timezone.now() >= e.requested_at + timedelta(days=e.wait_days):
        e.status = "recovery_approved"
        e.save(update_fields=["status"])
        record("emergency.auto_approved", account=e.grantor, severity="critical", metadata={"grant": str(e.id)})


@api_view(["GET", "POST"])
def emergency(request):
    me = request.user
    if request.method == "GET":
        granted = EmergencyAccess.objects.filter(grantor=me).select_related("grantee", "grantor")
        received = EmergencyAccess.objects.filter(grantee=me).select_related("grantor", "grantee")
        for e in received:
            _maybe_auto_approve(e)
        return Response({"granted": [_ea_json(e, me) for e in granted], "received": [_ea_json(e, me) for e in received]})
    if not limit(plan_for_account(me), "emergency_access", False):
        raise ApiError("plan_limit", "Emergency access requires Premium", 402)
    email = str(request.data.get("email", "")).strip().lower()
    wait = int(request.data.get("wait_days") or 7)
    if not 1 <= wait <= 90 or not email or email == me.email:
        raise ApiError("invalid", "Provide a different email and a waiting period of 1–90 days")
    try:
        e = EmergencyAccess.objects.create(grantor=me, grantee_email=email, wait_days=wait)
    except IntegrityError:
        raise ApiError("conflict", "Already invited", 409)
    send_email.delay(email, "[DenPass] You were named an emergency contact",
                     f"{me.email} named you as an emergency contact on DenPass. Sign in (or create an account with this "
                     f"email) and accept it under Sharing → Emergency access: {settings.PUBLIC_ORIGIN}/sharing")
    record("emergency.invited", request=request, metadata={"grant": str(e.id), "wait_days": wait})
    return Response(_ea_json(e, me), status=201)


def _ea(request, ea_id, as_role):
    field = "grantor" if as_role == "grantor" else "grantee"
    e = EmergencyAccess.objects.select_related("grantor", "grantee").filter(pk=ea_id, **{field: request.user}).first()
    if not e:
        raise ApiError("not_found", "Not found", 404)
    return e


def _transition(e, frm, to, **fields):
    if e.status not in frm:
        raise ApiError("invalid_state", f"Cannot do that while status is {e.status}", 409)
    e.status = to
    for k, v in fields.items():
        setattr(e, k, v)
    e.save()


@api_view(["POST"])
def emergency_accept(request, ea_id):
    e = EmergencyAccess.objects.filter(pk=ea_id, grantee_email=request.user.email, status="invited").first()
    if not e:
        raise ApiError("not_found", "Not found", 404)
    _transition(e, {"invited"}, "accepted", grantee=request.user)
    notify(e.grantor, "emergency.accepted", "Emergency contact accepted",
           f"{request.user.email} accepted. Confirm them (check their fingerprint) to finish setup.")
    record("emergency.accepted", request=request, metadata={"grant": str(e.id)})
    return Response({"status": e.status})


@api_view(["POST"])
def emergency_confirm(request, ea_id):
    e = _ea(request, ea_id, "grantor")
    sealed = envelope_field(1024, sealed=True).run_validation(request.data.get("sealed_account_key"))
    _transition(e, {"accepted"}, "confirmed", sealed_account_key=sealed)
    record("emergency.confirmed", request=request, metadata={"grant": str(e.id)})
    return Response({"status": e.status})


@api_view(["POST"])
def emergency_request(request, ea_id):
    e = _ea(request, ea_id, "grantee")
    _transition(e, {"confirmed", "recovery_rejected"}, "recovery_requested", requested_at=timezone.now())
    notify(e.grantor, "emergency.requested", "Emergency access requested",
           f"{request.user.email} requested emergency access to your vault. It will be granted automatically in "
           f"{e.wait_days} day(s) unless you reject it.", severity="critical", email=True)
    record("emergency.requested", request=request, account=e.grantor, severity="critical", metadata={"grant": str(e.id)})
    return Response({"status": e.status})


@api_view(["POST"])
def emergency_decide(request, ea_id, decision):
    e = _ea(request, ea_id, "grantor")
    to = "recovery_approved" if decision == "approve" else "recovery_rejected"
    _transition(e, {"recovery_requested"}, to)
    record(f"emergency.{decision}d", request=request, severity="warning", metadata={"grant": str(e.id)})
    notify(e.grantee, f"emergency.{decision}", f"Emergency access {decision}d", f"{e.grantor.email} {decision}d your request.")
    return Response({"status": e.status})


@api_view(["DELETE"])
def emergency_delete(request, ea_id):
    e = EmergencyAccess.objects.filter(pk=ea_id).filter(grantor=request.user).first() or \
        EmergencyAccess.objects.filter(pk=ea_id, grantee=request.user).first()
    if not e:
        raise ApiError("not_found", "Not found", 404)
    e.delete()
    record("emergency.removed", request=request, metadata={"grant": str(ea_id)})
    return Response(status=204)


@api_view(["GET"])
def emergency_vault(request, ea_id):
    """Read-only view of the grantor's personal vaults, for an approved grantee."""
    e = _ea(request, ea_id, "grantee")
    _maybe_auto_approve(e)
    if e.status != "recovery_approved":
        raise ApiError("forbidden", "Emergency access not approved", 403)
    grantor = e.grantor
    vaults = Vault.objects.filter(owner=grantor, kind="personal")
    grants = {g.vault_id: g.wrapped_key for g in VaultGrant.objects.filter(account=grantor, kind="own", vault__in=vaults)}
    items = Item.objects.filter(vault__in=vaults, deleted_at__isnull=True).prefetch_related("attachments")
    record("emergency.vault_accessed", request=request, account=grantor, severity="critical", metadata={"grant": str(e.id)})
    return Response({
        "grantor": _public(grantor), "sealed_account_key": e.sealed_account_key,
        "vaults": [{"id": str(v.id), "name_ciphertext": v.name_ciphertext, "wrapped_key": grants.get(v.id)} for v in vaults],
        "items": [_item_json(i) for i in items],
    })
