"""Central authorization: every vault/org access goes through here (tenant isolation).

Objects a caller may not access are reported as 404, never 403, so ids cannot be probed."""

from __future__ import annotations

from core.errors import ApiError

ROLE_ORDER = {"read": 0, "write": 1, "manage": 2}
ORG_ROLE_ORDER = {"member": 0, "manager": 1, "admin": 2, "owner": 3}


def effective_policies(account) -> dict:
    from .models import Membership

    merged = {"require_mfa": False, "disable_export": False, "min_generated_length": 0, "max_vault_timeout_minutes": None,
              "sources": []}
    for m in Membership.objects.filter(account=account, status="confirmed").select_related("organization"):
        p = m.organization.policies or {}
        merged["require_mfa"] |= bool(p.get("require_mfa"))
        merged["disable_export"] |= bool(p.get("disable_export"))
        merged["min_generated_length"] = max(merged["min_generated_length"], int(p.get("min_generated_length") or 0))
        if p.get("max_vault_timeout_minutes"):
            cur = merged["max_vault_timeout_minutes"]
            merged["max_vault_timeout_minutes"] = min(cur, p["max_vault_timeout_minutes"]) if cur else p["max_vault_timeout_minutes"]
        merged["sources"].append(m.organization.name)
    return merged


def org_block_reason(account, org) -> str | None:
    if (org.policies or {}).get("require_mfa") and not account.mfa_enabled:
        return "org_policy_mfa"
    return None


def vault_access(account, vault_id, need: str = "read", *, lock: bool = False):
    from vault.models import Vault, VaultGrant

    qs = VaultGrant.objects.select_related("vault", "vault__organization")
    if lock:
        qs = qs.select_for_update(of=("self",))
    grant = qs.filter(account=account, vault_id=vault_id).first()
    if not grant:
        raise ApiError("not_found", "Vault not found", 404)
    vault: Vault = grant.vault
    if vault.kind == "org":
        from .models import Membership

        if not Membership.objects.filter(organization=vault.organization, account=account, status="confirmed").exists():
            raise ApiError("not_found", "Vault not found", 404)
        reason = org_block_reason(account, vault.organization)
        if reason:
            raise ApiError(reason, "Organization policy requires two-step verification", 403)
    if ROLE_ORDER[grant.role] < ROLE_ORDER[need]:
        raise ApiError("forbidden", f"This action needs '{need}' access to the vault", 403)
    return vault, grant


def membership(account, org_id, min_role: str = "member"):
    from .models import Membership

    m = Membership.objects.select_related("organization").filter(organization_id=org_id, account=account).first()
    if not m or m.status != "confirmed" and min_role != "invitee":
        raise ApiError("not_found", "Organization not found", 404)
    if ORG_ROLE_ORDER[m.role] < ORG_ROLE_ORDER.get(min_role, 0):
        raise ApiError("forbidden", f"Requires organization role '{min_role}' or higher", 403)
    return m


# ------------------------------------------------------------------ plans / limits


def plan_for_account(account):
    from .models import Plan, Subscription

    sub = Subscription.objects.select_related("plan").filter(account=account).first()
    if sub and sub.status in ("active", "trialing"):
        return sub.plan
    return Plan.objects.get(code="free")


def plan_for_org(org):
    from .models import Plan

    sub = getattr(org, "subscription", None)
    if sub and sub.status in ("active", "trialing"):
        return sub.plan
    return Plan.objects.get(code=org.kind)


def limit(plan, key, default=None):
    return (plan.limits or {}).get(key, default)


def check_item_quota(account, vault) -> None:
    from vault.models import Item

    if vault.kind != "personal":
        return
    max_items = limit(plan_for_account(account), "max_items")
    if max_items is not None and Item.objects.filter(vault__owner=vault.owner, deleted_at__isnull=True).count() >= max_items:
        raise ApiError("plan_limit", f"Your plan allows {max_items} items. Upgrade to add more.", 402)


def check_attachment_quota(account, vault, new_bytes: int) -> None:
    from django.db.models import Sum

    from vault.models import Attachment

    plan = plan_for_org(vault.organization) if vault.kind == "org" else plan_for_account(vault.owner)
    mb = limit(plan, "attachment_mb", 0)
    if not mb:
        raise ApiError("plan_limit", "File attachments require a paid plan", 402)
    owner_filter = {"item__vault__organization": vault.organization} if vault.kind == "org" else {"item__vault__owner": vault.owner}
    used = Attachment.objects.filter(**owner_filter).aggregate(s=Sum("size"))["s"] or 0
    if used + new_bytes > mb * 1024 * 1024:
        raise ApiError("plan_limit", f"Attachment storage limit ({mb} MB) reached", 402)
