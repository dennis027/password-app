"""Encrypted vault API. The server stores and authorizes ciphertext; it never decrypts."""

from __future__ import annotations

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import F
from django.http import HttpResponse
from django.utils import timezone
from rest_framework import serializers
from rest_framework.decorators import api_view
from rest_framework.response import Response

from accounts.models import Account
from audit.services import record
from core import ratelimit
from core.errors import ApiError
from core.notify import push
from core.validators import envelope_field
from denpass_crypto.encoding import b64d, b64e
from denpass_crypto.errors import CryptoError
from orgs.access import check_attachment_quota, check_item_quota, effective_policies, org_block_reason, vault_access

from .models import Attachment, Item, Vault, VaultGrant


def _public(account: Account) -> dict:
    return {"account_id": str(account.pk), "email": account.email, "name": account.name,
            "public_identity": {"encryption_key": b64e(bytes(account.public_encryption_key)),
                                "verify_key": b64e(bytes(account.public_verify_key))},
            "fingerprint": account.public_identity.fingerprint()}


def _item_json(i: Item) -> dict:
    return {"id": str(i.id), "vault_id": str(i.vault_id), "wrapped_item_key": i.wrapped_item_key, "ciphertext": i.ciphertext,
            "revision": i.revision, "created_at": i.created_at, "updated_at": i.updated_at, "deleted_at": i.deleted_at,
            "attachments": [{"id": str(a.id), "wrapped_key": a.wrapped_key, "metadata_ciphertext": a.metadata_ciphertext,
                             "size": a.size, "created_at": a.created_at} for a in i.attachments.all()]}


def _bump(vault: Vault, actor_id, kind: str = "items") -> None:
    Vault.objects.filter(pk=vault.pk).update(revision=F("revision") + 1, updated_at=timezone.now())
    for account_id in VaultGrant.objects.filter(vault=vault).values_list("account_id", flat=True):
        push(account_id, {"type": "vault.changed", "vault_id": str(vault.pk), "what": kind, "by": str(actor_id)})


@api_view(["GET"])
def sync(request):
    """Full encrypted snapshot for this account. Clients cache it (ciphertext only) for offline use."""
    account = request.user
    grants = VaultGrant.objects.filter(account=account).select_related("vault", "vault__organization", "sealed_by")
    vaults, readable = [], []
    for g in grants:
        v = g.vault
        blocked = None
        if v.kind == "org":
            from orgs.models import Membership

            if not Membership.objects.filter(organization=v.organization, account=account, status="confirmed").exists():
                continue
            blocked = org_block_reason(account, v.organization)
        vaults.append({
            "id": str(v.id), "kind": v.kind, "org_id": str(v.organization_id) if v.organization_id else None,
            "org_name": v.organization.name if v.organization_id else None, "revision": v.revision,
            "name_ciphertext": v.name_ciphertext, "rotation_recommended": v.rotation_recommended, "blocked": blocked,
            "grant": {"wrapped_key": g.wrapped_key, "kind": g.kind, "role": g.role,
                      "sealed_by": _public(g.sealed_by) if g.kind == "sealed" and g.sealed_by else None},
        })
        if not blocked:
            readable.append(v.id)
    items = Item.objects.filter(vault_id__in=readable).prefetch_related("attachments")
    return Response({"server_time": timezone.now(), "vaults": vaults, "items": [_item_json(i) for i in items],
                     "policies": effective_policies(account)})


class VaultCreateSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    name_ciphertext = envelope_field(2048)
    wrapped_key = envelope_field(1024)


@api_view(["POST"])
def create_vault(request):
    s = VaultCreateSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    if Vault.objects.filter(owner=request.user).count() >= 50:
        raise ApiError("plan_limit", "Too many vaults", 402)
    try:
        with transaction.atomic():
            v = Vault.objects.create(id=d["id"], kind="personal", owner=request.user, name_ciphertext=d["name_ciphertext"])
            VaultGrant.objects.create(vault=v, account=request.user, wrapped_key=d["wrapped_key"], kind="own", role="manage")
    except IntegrityError:
        raise ApiError("conflict", "Vault id already exists", 409)
    record("vault.created", request=request, metadata={"vault": str(v.id)})
    return Response({"id": str(v.id), "revision": v.revision}, status=201)


@api_view(["PATCH", "DELETE"])
def vault_detail(request, vault_id):
    vault, grant = vault_access(request.user, vault_id, "manage")
    if request.method == "PATCH":
        name = envelope_field(2048).run_validation(request.data.get("name_ciphertext"))
        vault.name_ciphertext = name
        vault.save(update_fields=["name_ciphertext"])
        _bump(vault, request.user.pk, "meta")
        return Response({"status": "ok"})
    if vault.kind != "personal" or vault.owner_id != request.user.pk:
        raise ApiError("forbidden", "Only the owner can delete a personal vault; org collections are deleted by org admins", 403)
    if Vault.objects.filter(owner=request.user).count() <= 1:
        raise ApiError("invalid_state", "You must keep at least one vault", 409)
    record("vault.deleted", request=request, severity="warning", metadata={"vault": str(vault.id), "items": vault.items.count()})
    vault.delete()
    return Response(status=204)


class ItemWriteSerializer(serializers.Serializer):
    wrapped_item_key = envelope_field(1024)
    ciphertext = envelope_field()
    base_revision = serializers.IntegerField(min_value=0)


@api_view(["PUT", "DELETE"])
def item_detail(request, vault_id, item_id):
    if request.method == "DELETE":
        return _delete_item(request, vault_id, item_id)
    s = ItemWriteSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    with transaction.atomic():
        vault, _ = vault_access(request.user, vault_id, "write")
        item = Item.objects.select_for_update().filter(pk=item_id).first()
        if item is None:
            if d["base_revision"] != 0:
                raise ApiError("conflict", "Item no longer exists", 409)
            check_item_quota(request.user, vault)
            item = Item(id=item_id, vault=vault, wrapped_item_key=d["wrapped_item_key"], ciphertext=d["ciphertext"],
                        size=len(d["ciphertext"]))
            try:
                with transaction.atomic():
                    item.save(force_insert=True)
            except IntegrityError:
                raise ApiError("conflict", "Item id already exists", 409)
            event = "item.created"
        else:
            if item.vault_id != vault.pk:
                raise ApiError("not_found", "Item not found", 404)
            if item.revision != d["base_revision"]:
                raise ApiError("conflict", "Item was changed elsewhere", 409, current=_item_json(item))
            item.wrapped_item_key, item.ciphertext = d["wrapped_item_key"], d["ciphertext"]
            item.size, item.revision = len(d["ciphertext"]), item.revision + 1
            item.save(update_fields=["wrapped_item_key", "ciphertext", "size", "revision", "updated_at"])
            event = "item.updated"
        _bump(vault, request.user.pk)
    record(event, request=request, organization_id=vault.organization_id, metadata={"vault": str(vault.pk), "item": str(item.pk)})
    return Response({"id": str(item.pk), "revision": item.revision, "updated_at": item.updated_at})


def _delete_item(request, vault_id, item_id):
    permanent = request.query_params.get("permanent") == "1"
    with transaction.atomic():
        vault, _ = vault_access(request.user, vault_id, "write")
        item = Item.objects.select_for_update().filter(pk=item_id, vault=vault).first()
        if not item:
            raise ApiError("not_found", "Item not found", 404)
        if permanent:
            item.delete()
        else:
            item.deleted_at = timezone.now()
            item.revision += 1
            item.save(update_fields=["deleted_at", "revision", "updated_at"])
        _bump(vault, request.user.pk)
    record("item.deleted", request=request, organization_id=vault.organization_id,
           metadata={"vault": str(vault.pk), "item": str(item_id), "permanent": permanent})
    return Response(status=204)


@api_view(["POST"])
def restore_item(request, vault_id, item_id):
    with transaction.atomic():
        vault, _ = vault_access(request.user, vault_id, "write")
        item = Item.objects.select_for_update().filter(pk=item_id, vault=vault, deleted_at__isnull=False).first()
        if not item:
            raise ApiError("not_found", "Item not found in trash", 404)
        check_item_quota(request.user, vault)
        item.deleted_at, item.revision = None, item.revision + 1
        item.save(update_fields=["deleted_at", "revision", "updated_at"])
        _bump(vault, request.user.pk)
    record("item.restored", request=request, metadata={"vault": str(vault.pk), "item": str(item_id)})
    return Response({"revision": item.revision})


@api_view(["POST"])
def move_item(request, vault_id, item_id):
    """Move between vaults: the client re-encrypts for the destination (contexts include vault id)."""
    s = ItemWriteSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    dest_id = request.data.get("dest_vault_id")
    with transaction.atomic():
        src, _ = vault_access(request.user, vault_id, "write")
        dst, _ = vault_access(request.user, dest_id, "write")
        item = Item.objects.select_for_update().filter(pk=item_id, vault=src).first()
        if not item:
            raise ApiError("not_found", "Item not found", 404)
        if item.revision != s.validated_data["base_revision"]:
            raise ApiError("conflict", "Item was changed elsewhere", 409)
        if item.attachments.exists():
            raise ApiError("invalid_state", "Remove attachments before moving an item", 409)
        check_item_quota(request.user, dst)
        item.vault = dst
        item.wrapped_item_key, item.ciphertext = s.validated_data["wrapped_item_key"], s.validated_data["ciphertext"]
        item.revision += 1
        item.save()
        item.shares.all().delete()  # item key changed; old shares can no longer decrypt
        _bump(src, request.user.pk)
        _bump(dst, request.user.pk)
    record("item.moved", request=request, metadata={"item": str(item_id), "from": str(src.pk), "to": str(dst.pk)})
    return Response({"revision": item.revision})


# ------------------------------------------------------------------ attachments


class AttachmentSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    wrapped_key = envelope_field(1024)
    metadata_ciphertext = envelope_field(4096)
    data = serializers.CharField(max_length=(settings.MAX_ATTACHMENT_BYTES * 4) // 3 + 200)


@api_view(["POST"])
def upload_attachment(request, vault_id, item_id):
    s = AttachmentSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    try:
        raw = b64d(d["data"])
    except CryptoError:
        raise ApiError("invalid", "data must be base64url")
    if raw[:2] != b"DP" or len(raw) > settings.MAX_ATTACHMENT_BYTES + 64:
        raise ApiError("invalid", "attachment must be a DenPass envelope ≤ 10 MiB")
    with transaction.atomic():
        vault, _ = vault_access(request.user, vault_id, "write")
        item = Item.objects.filter(pk=item_id, vault=vault, deleted_at__isnull=True).first()
        if not item:
            raise ApiError("not_found", "Item not found", 404)
        check_attachment_quota(request.user, vault, len(raw))
        try:
            with transaction.atomic():
                a = Attachment.objects.create(id=d["id"], item=item, wrapped_key=d["wrapped_key"],
                                              metadata_ciphertext=d["metadata_ciphertext"], data=raw, size=len(raw))
        except IntegrityError:
            raise ApiError("conflict", "Attachment id exists", 409)
        _bump(vault, request.user.pk)
    record("attachment.uploaded", request=request, metadata={"item": str(item.pk), "attachment": str(a.id), "bytes": a.size})
    return Response({"id": str(a.id), "size": a.size}, status=201)


@api_view(["GET", "DELETE"])
def attachment_detail(request, vault_id, item_id, attachment_id):
    vault, _ = vault_access(request.user, vault_id, "read" if request.method == "GET" else "write")
    a = Attachment.objects.filter(pk=attachment_id, item_id=item_id, item__vault=vault).first()
    if not a:
        raise ApiError("not_found", "Attachment not found", 404)
    if request.method == "DELETE":
        a.delete()
        _bump(vault, request.user.pk)
        record("attachment.deleted", request=request, metadata={"attachment": str(attachment_id)})
        return Response(status=204)
    return HttpResponse(bytes(a.data), content_type="application/octet-stream")


# ------------------------------------------------------------------ vault sharing (grants)


class GrantSerializer(serializers.Serializer):
    account_id = serializers.UUIDField()
    wrapped_key = envelope_field(1024, sealed=True)
    role = serializers.ChoiceField(choices=["read", "write", "manage"], default="read")


@api_view(["GET", "POST"])
def grants(request, vault_id):
    vault, my_grant = vault_access(request.user, vault_id, "manage" if request.method == "POST" else "read")
    if request.method == "GET":
        return Response([{**_public(g.account), "role": g.role, "kind": g.kind, "created_at": g.created_at}
                         for g in vault.grants.select_related("account")])
    s = GrantSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    target = Account.objects.filter(pk=d["account_id"], is_active=True).first()
    if not target or target.pk == request.user.pk:
        raise ApiError("not_found", "Recipient not found", 404)
    if vault.kind == "org":
        from orgs.models import Membership

        if not Membership.objects.filter(organization=vault.organization, account=target, status="confirmed").exists():
            raise ApiError("not_member", "Recipient must be a confirmed organization member", 409)
    grant, created = VaultGrant.objects.update_or_create(
        vault=vault, account=target,
        defaults={"wrapped_key": d["wrapped_key"], "kind": "sealed", "sealed_by": request.user, "role": d["role"]})
    _bump(vault, request.user.pk, "grants")
    record("vault.shared", request=request, organization_id=vault.organization_id,
           metadata={"vault": str(vault.pk), "recipient": str(target.pk), "role": d["role"]})
    from core.notify import notify

    notify(target, "share.vault", "A vault was shared with you", f"{request.user.email} shared a vault with you.")
    return Response({"status": "granted"}, status=201 if created else 200)


@api_view(["DELETE"])
def revoke_grant(request, vault_id, account_id):
    vault, _ = vault_access(request.user, vault_id, "manage")
    if str(account_id) == str(request.user.pk):
        raise ApiError("invalid_state", "Use leave instead", 409)
    deleted, _ = VaultGrant.objects.filter(vault=vault, account_id=account_id).delete()
    if not deleted:
        raise ApiError("not_found", "No such grant", 404)
    vault.rotation_recommended = True  # the removed member knew the vault key
    vault.save(update_fields=["rotation_recommended"])
    _bump(vault, request.user.pk, "grants")
    record("vault.unshared", request=request, organization_id=vault.organization_id, severity="warning",
           metadata={"vault": str(vault.pk), "removed": str(account_id)})
    return Response(status=204)


class RotateItemSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    wrapped_item_key = envelope_field(1024)
    ciphertext = envelope_field()


class RotateGrantSerializer(serializers.Serializer):
    account_id = serializers.UUIDField()
    wrapped_key = envelope_field(1024)
    kind = serializers.ChoiceField(choices=["own", "sealed"])


class RotateVaultSerializer(serializers.Serializer):
    name_ciphertext = envelope_field(2048)
    items = RotateItemSerializer(many=True)
    grants = RotateGrantSerializer(many=True)


@api_view(["POST"])
def rotate_vault(request, vault_id):
    """Atomic vault key rotation (after offboarding a member). The client re-encrypts every item
    with fresh item keys under a fresh vault key and re-wraps it for every remaining grantee."""
    s = RotateVaultSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    d = s.validated_data
    with transaction.atomic():
        vault, _ = vault_access(request.user, vault_id, "manage", lock=True)
        items = {str(i.pk): i for i in Item.objects.select_for_update().filter(vault=vault)}
        if set(items) != {str(i["id"]) for i in d["items"]}:
            raise ApiError("incomplete_rotation", "items must cover every item in the vault", 409)
        grants_now = {str(g.account_id): g for g in VaultGrant.objects.select_for_update().filter(vault=vault)}
        if set(grants_now) != {str(g["account_id"]) for g in d["grants"]}:
            raise ApiError("incomplete_rotation", "grants must cover every current grantee", 409)
        if Attachment.objects.filter(item__vault=vault).exists():
            raise ApiError("invalid_state", "Vaults with attachments must be rotated after removing attachments", 409)
        for i in d["items"]:
            it = items[str(i["id"])]
            it.wrapped_item_key, it.ciphertext, it.revision = i["wrapped_item_key"], i["ciphertext"], it.revision + 1
            it.save(update_fields=["wrapped_item_key", "ciphertext", "revision", "updated_at"])
        for g in d["grants"]:
            gr = grants_now[str(g["account_id"])]
            if g["kind"] == "own" and str(g["account_id"]) != str(request.user.pk):
                raise ApiError("invalid", "only your own grant can be kind=own")
            gr.wrapped_key, gr.kind = g["wrapped_key"], g["kind"]
            gr.sealed_by = request.user if g["kind"] == "sealed" else None
            gr.save(update_fields=["wrapped_key", "kind", "sealed_by"])
        from sharing.models import ItemShare

        ItemShare.objects.filter(item__vault=vault).delete()
        vault.name_ciphertext, vault.rotation_recommended = d["name_ciphertext"], False
        vault.save(update_fields=["name_ciphertext", "rotation_recommended"])
        _bump(vault, request.user.pk, "rotated")
    record("vault.key_rotated", request=request, organization_id=vault.organization_id, severity="warning",
           metadata={"vault": str(vault.pk), "items": len(items), "grantees": len(grants_now)})
    return Response({"status": "rotated"})


@api_view(["GET"])
def directory(request):
    """Look up a user's public keys for sharing. Exact match only; rate-limited."""
    ratelimit.enforce(f"directory:{request.user.pk}", 30, 60)
    email = str(request.query_params.get("email", "")).strip().lower()
    target = Account.objects.filter(email=email, is_active=True, email_verified=True).first()
    if not target:
        raise ApiError("not_found", "No DenPass user with that email", 404)
    return Response(_public(target))


@api_view(["POST"])
def export_event(request):
    """Exports happen client-side (the server cannot decrypt); clients report them for the audit trail."""
    fmt = str(request.data.get("format", ""))[:20]
    if effective_policies(request.user)["disable_export"]:
        raise ApiError("org_policy_export", "Your organization disallows vault export", 403)
    record("vault.exported", request=request, severity="warning", metadata={"format": fmt, "items": int(request.data.get("count") or 0)})
    from core.notify import notify

    notify(request.user, "vault.exported", "Vault exported", f"Your vault was exported ({fmt}).", severity="warning", email=True)
    return Response({"status": "ok"})
