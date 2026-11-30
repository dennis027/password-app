"""Tamper-evident audit log.

Each event stores ``hash = SHA-256(prev_hash || canonical_json(event))``, which forms a
single global chain. Inserts are serialized with a Postgres advisory lock. Hourly
checkpoints sign the chain head with the server's Ed25519 audit key, so truncating
or rewriting history is detectable even by someone with DB write access (unless they
also hold the signing key, which lives outside the DB).

Audit metadata must never contain secrets; ``record`` rejects suspicious keys outright."""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone
from nacl.signing import SigningKey

from core.net import client_ip

from .models import AuditCheckpoint, AuditEvent

GENESIS = "0" * 64
_LOCK_ID = 0x0DE9A55
FORBIDDEN_KEY = re.compile(r"(password|secret|auth_key|wrapped|ciphertext|private|token|recovery_key|plaintext|totp_code)", re.I)


def _canonical(ev: dict) -> bytes:
    return json.dumps(ev, sort_keys=True, separators=(",", ":"), default=str).encode()


def _event_body(e: AuditEvent) -> dict:
    return {
        "ts": e.ts.isoformat(),
        "type": e.event_type,
        "actor": str(e.actor_id) if e.actor_id else None,
        "account": str(e.account_id) if e.account_id else None,
        "org": str(e.organization_id) if e.organization_id else None,
        "device": str(e.device_id) if e.device_id else None,
        "ip": e.ip,
        "severity": e.severity,
        "metadata": e.metadata,
    }


def compute_hash(prev_hash: str, e: AuditEvent) -> str:
    return hashlib.sha256(prev_hash.encode() + _canonical(_event_body(e))).hexdigest()


def _check_metadata(meta: dict, path: str = "") -> None:
    for k, v in meta.items():
        if FORBIDDEN_KEY.search(str(k)):
            raise ValueError(f"audit metadata key {path}{k!r} looks sensitive; refusing to log it")
        if isinstance(v, dict):
            _check_metadata(v, f"{path}{k}.")


def record(event_type: str, *, request=None, actor=None, account=None, organization_id=None, device_id=None,
           ip: str | None = None, severity: str = "info", metadata: dict | None = None) -> AuditEvent:
    metadata = metadata or {}
    _check_metadata(metadata)
    if request is not None:
        ip = ip or client_ip(request)
        session = getattr(request, "auth", None)
        if device_id is None and session is not None and hasattr(session, "device_id"):
            device_id = session.device_id
        if actor is None and getattr(request, "user", None) is not None and getattr(request.user, "pk", None):
            actor = request.user
    if account is None:
        account = actor
    with transaction.atomic():
        with connection.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", [_LOCK_ID])
        last = AuditEvent.objects.order_by("-id").values_list("hash", flat=True).first() or GENESIS
        ev = AuditEvent(
            ts=timezone.now(),
            event_type=event_type,
            actor=actor,
            account=account,
            organization_id=organization_id,
            device_id=device_id,
            ip=ip,
            severity=severity,
            metadata=metadata,
            prev_hash=last,
        )
        ev.hash = compute_hash(last, ev)
        ev.save(force_insert=True)
    return ev


def verify_chain() -> dict:
    prev = GENESIS
    count = 0
    for e in AuditEvent.objects.order_by("id").iterator(chunk_size=2000):
        if e.prev_hash != prev or compute_hash(prev, e) != e.hash:
            return {"ok": False, "checked": count, "first_bad_id": e.id}
        prev = e.hash
        count += 1
    checkpoints_ok = all(verify_checkpoint(c) for c in AuditCheckpoint.objects.all())
    return {"ok": checkpoints_ok, "checked": count, "first_bad_id": None, "checkpoints_ok": checkpoints_ok, "head": prev}


@lru_cache(maxsize=1)
def _signing_key() -> SigningKey:
    return SigningKey(hashlib.sha256(b"denpass/v1/audit-signing" + settings.DENPASS_AUDIT_SIGNING_SEED).digest())


def audit_public_key_hex() -> str:
    return bytes(_signing_key().verify_key).hex()


def _checkpoint_msg(event_id: int, h: str) -> bytes:
    return f"denpass/v1/audit-checkpoint|{event_id}|{h}".encode()


def create_checkpoint() -> AuditCheckpoint | None:
    last = AuditEvent.objects.order_by("-id").first()
    if not last:
        return None
    sig = _signing_key().sign(_checkpoint_msg(last.id, last.hash)).signature.hex()
    return AuditCheckpoint.objects.create(last_event_id=last.id, last_hash=last.hash, signature=sig)


def verify_checkpoint(c: AuditCheckpoint) -> bool:
    try:
        _signing_key().verify_key.verify(_checkpoint_msg(c.last_event_id, c.last_hash), bytes.fromhex(c.signature))
    except Exception:
        return False
    return AuditEvent.objects.filter(id=c.last_event_id, hash=c.last_hash).exists()
