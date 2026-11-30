import uuid

from django.conf import settings
from django.db import models


class Device(models.Model):
    """A client installation. Identified by a non-extractable P-256 key held by the client
    (WebCrypto / OS keystore); every login and token refresh is signed with it."""

    STATUS = [("pending", "pending"), ("approved", "approved"), ("rejected", "rejected"), ("revoked", "revoked")]
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    account = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="devices")
    public_key = models.BinaryField()  # SubjectPublicKeyInfo DER
    key_fingerprint = models.CharField(max_length=64)
    name = models.CharField(max_length=120)
    client_type = models.CharField(max_length=20, default="web")
    os = models.CharField(max_length=60, blank=True)
    browser = models.CharField(max_length=60, blank=True)
    status = models.CharField(max_length=16, choices=STATUS, default="pending", db_index=True)
    approved_via = models.CharField(max_length=64, blank=True)  # first_device | device:<id> | email
    approved_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    last_ip = models.GenericIPAddressField(null=True, blank=True)
    last_country = models.CharField(max_length=2, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["account", "key_fingerprint"], name="uniq_device_key")]


class LoginEvent(models.Model):
    account = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.CASCADE, related_name="login_events")
    email_attempted = models.CharField(max_length=254, blank=True)
    device = models.ForeignKey(Device, null=True, blank=True, on_delete=models.SET_NULL)
    ts = models.DateTimeField(auto_now_add=True, db_index=True)
    ip = models.GenericIPAddressField()
    ip_prefix = models.CharField(max_length=64)
    country = models.CharField(max_length=2, blank=True)
    latitude = models.FloatField(null=True, blank=True)
    longitude = models.FloatField(null=True, blank=True)
    user_agent = models.CharField(max_length=300, blank=True)
    success = models.BooleanField()
    stage = models.CharField(max_length=32)  # password | mfa | device_approval | complete
    failure_reason = models.CharField(max_length=64, blank=True)
    risk_score = models.PositiveSmallIntegerField(default=0)
    risk_factors = models.JSONField(default=list, blank=True)
