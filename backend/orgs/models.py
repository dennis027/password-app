import uuid

from django.conf import settings
from django.db import models


class Plan(models.Model):
    code = models.CharField(primary_key=True, max_length=20)
    name = models.CharField(max_length=60)
    monthly_price_cents = models.PositiveIntegerField(default=0)
    per_seat = models.BooleanField(default=False)
    limits = models.JSONField(default=dict)  # max_items, max_members, attachment_mb, emergency_access, org_kind


class Organization(models.Model):
    KINDS = [("family", "family"), ("business", "business"), ("enterprise", "enterprise")]
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120)
    kind = models.CharField(max_length=16, choices=KINDS)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    policies = models.JSONField(default=dict)  # require_mfa, disable_export, min_generated_length, max_vault_timeout_minutes
    created_at = models.DateTimeField(auto_now_add=True)


class Membership(models.Model):
    ROLES = [("owner", "owner"), ("admin", "admin"), ("manager", "manager"), ("member", "member")]
    STATUS = [("invited", "invited"), ("accepted", "accepted"), ("confirmed", "confirmed")]
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="memberships")
    account = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.CASCADE, related_name="memberships")
    email = models.EmailField()
    role = models.CharField(max_length=10, choices=ROLES, default="member")
    status = models.CharField(max_length=10, choices=STATUS, default="invited")
    invited_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    confirmed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["organization", "email"], name="uniq_org_email")]


class Subscription(models.Model):
    STATUS = [("active", "active"), ("trialing", "trialing"), ("past_due", "past_due"), ("canceled", "canceled")]
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    account = models.OneToOneField(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.CASCADE, related_name="subscription")
    organization = models.OneToOneField(Organization, null=True, blank=True, on_delete=models.CASCADE, related_name="subscription")
    plan = models.ForeignKey(Plan, on_delete=models.PROTECT)
    status = models.CharField(max_length=12, choices=STATUS, default="active")
    seats = models.PositiveIntegerField(default=1)
    stripe_customer_id = models.CharField(max_length=64, blank=True)
    stripe_subscription_id = models.CharField(max_length=64, blank=True, db_index=True)
    current_period_end = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
