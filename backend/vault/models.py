import uuid

from django.conf import settings
from django.db import models


class Vault(models.Model):
    KINDS = [("personal", "personal"), ("org", "org")]
    id = models.UUIDField(primary_key=True, editable=False)  # client-generated (bound into AEAD contexts)
    kind = models.CharField(max_length=16, choices=KINDS)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.CASCADE, related_name="owned_vaults")
    organization = models.ForeignKey("orgs.Organization", null=True, blank=True, on_delete=models.CASCADE, related_name="vaults")
    name_ciphertext = models.TextField()
    revision = models.BigIntegerField(default=1)
    rotation_recommended = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(models.Q(kind="personal", owner__isnull=False, organization__isnull=True)
                           | models.Q(kind="org", owner__isnull=True, organization__isnull=False)),
                name="vault_owner_xor_org",
            )
        ]


class VaultGrant(models.Model):
    """Who can open a vault, and the vault key wrapped for them.

    kind=own: wrapped under the grantee's account key (only the grantee could have made it).
    kind=sealed: signcrypted to the grantee's X25519 key by ``sealed_by``."""

    ROLES = [("read", "read"), ("write", "write"), ("manage", "manage")]
    KINDS = [("own", "own"), ("sealed", "sealed")]
    vault = models.ForeignKey(Vault, on_delete=models.CASCADE, related_name="grants")
    account = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="vault_grants")
    wrapped_key = models.TextField()
    kind = models.CharField(max_length=8, choices=KINDS)
    sealed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    role = models.CharField(max_length=8, choices=ROLES, default="manage")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["vault", "account"], name="uniq_vault_grant")]


class Item(models.Model):
    id = models.UUIDField(primary_key=True, editable=False)
    vault = models.ForeignKey(Vault, on_delete=models.CASCADE, related_name="items")
    wrapped_item_key = models.TextField()
    ciphertext = models.TextField()
    revision = models.PositiveIntegerField(default=1)
    size = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True, db_index=True)
    deleted_at = models.DateTimeField(null=True, blank=True)


class Attachment(models.Model):
    id = models.UUIDField(primary_key=True, editable=False)
    item = models.ForeignKey(Item, on_delete=models.CASCADE, related_name="attachments")
    wrapped_key = models.TextField()  # file key wrapped under the item key
    metadata_ciphertext = models.TextField()  # file name + mime type, encrypted
    data = models.BinaryField()  # DP envelope bytes
    size = models.PositiveIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)


class HealthReport(models.Model):
    """Aggregate counts computed client-side. Contains no credential data."""

    account = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="health_report")
    score = models.PositiveSmallIntegerField()
    total = models.PositiveIntegerField()
    weak = models.PositiveIntegerField()
    reused = models.PositiveIntegerField()
    breached = models.PositiveIntegerField()
    old = models.PositiveIntegerField()
    updated_at = models.DateTimeField(auto_now=True)
