from django.conf import settings
from django.db import models


class AuditEvent(models.Model):
    """Append-only, hash-chained security event. UPDATE/DELETE are blocked by a DB trigger."""

    id = models.BigAutoField(primary_key=True)
    ts = models.DateTimeField(db_index=True)
    event_type = models.CharField(max_length=64, db_index=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.DO_NOTHING, db_constraint=False, related_name="+")
    account = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.DO_NOTHING, db_constraint=False, related_name="+")
    organization_id = models.UUIDField(null=True, blank=True, db_index=True)
    device_id = models.UUIDField(null=True, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    severity = models.CharField(max_length=16, default="info")
    metadata = models.JSONField(default=dict)
    prev_hash = models.CharField(max_length=64)
    hash = models.CharField(max_length=64, unique=True)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["account", "-id"]), models.Index(fields=["organization_id", "-id"])]


class AuditCheckpoint(models.Model):
    last_event_id = models.BigIntegerField()
    last_hash = models.CharField(max_length=64)
    signature = models.CharField(max_length=128)
    created_at = models.DateTimeField(auto_now_add=True)
