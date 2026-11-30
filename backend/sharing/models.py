import uuid

from django.conf import settings
from django.db import models


class ItemShare(models.Model):
    """One item shared read-only with one account: the item key, signcrypted to the recipient."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    item = models.ForeignKey("vault.Item", on_delete=models.CASCADE, related_name="shares")
    sender = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="shares_sent")
    recipient = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="shares_received")
    sealed_item_key = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    last_accessed_at = models.DateTimeField(null=True, blank=True)


class LinkShare(models.Model):
    id = models.UUIDField(primary_key=True, editable=False)  # client-generated, bound into the AEAD context
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="link_shares")
    label_ciphertext = models.TextField(blank=True)  # owner-only label, encrypted with the account key
    ciphertext = models.TextField()
    access_verifier = models.BinaryField()
    kdf_params = models.JSONField(null=True, blank=True)
    expires_at = models.DateTimeField()
    max_views = models.PositiveIntegerField(null=True, blank=True)
    views = models.PositiveIntegerField(default=0)
    failed_attempts = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    revoked_at = models.DateTimeField(null=True, blank=True)


class EmergencyAccess(models.Model):
    STATUS = [
        ("invited", "invited"),
        ("accepted", "accepted"),
        ("confirmed", "confirmed"),
        ("recovery_requested", "recovery_requested"),
        ("recovery_approved", "recovery_approved"),
        ("recovery_rejected", "recovery_rejected"),
    ]
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    grantor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="emergency_granted")
    grantee = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.CASCADE, related_name="emergency_received")
    grantee_email = models.EmailField()
    wait_days = models.PositiveSmallIntegerField(default=7)
    status = models.CharField(max_length=24, choices=STATUS, default="invited")
    sealed_account_key = models.TextField(blank=True)  # signcrypted grantor -> grantee
    requested_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["grantor", "grantee_email"], name="uniq_emergency_pair")]
