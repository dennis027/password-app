from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from datetime import timedelta

import pyotp
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from core import secretbox
from core.redis_client import r
from denpass_crypto.encoding import b64e

from .models import EmailToken, RecoveryCode

# ------------------------------------------------------------------ short-lived state in Redis


def put_state(prefix: str, data: dict, ttl: int) -> str:
    token = b64e(secrets.token_bytes(32))
    r().set(f"{prefix}:{token}", json.dumps(data), ex=ttl)
    return token


def get_state(prefix: str, token: str) -> dict | None:
    if not isinstance(token, str) or len(token) > 64:
        return None
    raw = r().get(f"{prefix}:{token}")
    return json.loads(raw) if raw else None


def update_state(prefix: str, token: str, data: dict) -> None:
    key = f"{prefix}:{token}"
    ttl = r().ttl(key)
    if ttl and ttl > 0:
        r().set(key, json.dumps(data), ex=ttl)


def drop_state(prefix: str, token: str) -> None:
    r().delete(f"{prefix}:{token}")


# ------------------------------------------------------------------ TOTP

TOTP_ISSUER = "DenPass"


def new_totp_secret() -> str:
    return pyotp.random_base32(length=32)  # 160 bits


def seal_totp(account, secret: str) -> str:
    return secretbox.seal("totp", str(account.pk), secret.encode())


def open_totp(account) -> str:
    return secretbox.open_("totp", str(account.pk), account.totp_secret_sealed).decode()


def totp_uri(account, secret: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account.email, issuer_name=TOTP_ISSUER)


def verify_totp(account, code: str, secret: str | None = None, *, commit: bool = True) -> bool:
    """RFC 6238 with ±1 step tolerance and replay protection (a code can be used once)."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return False
    secret = secret or open_totp(account)
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // 30
    for step in (now_step - 1, now_step, now_step + 1):
        if hmac.compare_digest(totp.at(step * 30), code) and step > account.totp_last_step:
            if commit:
                account.totp_last_step = step
                account.save(update_fields=["totp_last_step"])
            return True
    return False


# ------------------------------------------------------------------ MFA recovery codes

_RC_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def _rc_hash(code: str) -> bytes:
    normalized = code.replace("-", "").replace(" ", "").upper()
    return hmac.new(settings.DENPASS_PEPPER, b"denpass/v1/mfa-recovery|" + normalized.encode(), hashlib.sha256).digest()


def generate_recovery_codes(account, n: int = 10) -> list[str]:
    codes = []
    with transaction.atomic():
        RecoveryCode.objects.filter(account=account).delete()
        for _ in range(n):
            raw = "".join(secrets.choice(_RC_ALPHABET) for _ in range(10))  # ~49.5 bits
            code = f"{raw[:5]}-{raw[5:]}"
            RecoveryCode.objects.create(account=account, code_hash=_rc_hash(code))
            codes.append(code)
    return codes


def use_recovery_code(account, code: str) -> bool:
    h = _rc_hash(code or "")
    with transaction.atomic():
        rc = RecoveryCode.objects.select_for_update().filter(account=account, used_at__isnull=True, code_hash=h).first()
        if not rc:
            return False
        rc.used_at = timezone.now()
        rc.save(update_fields=["used_at"])
    return True


# ------------------------------------------------------------------ email tokens


def make_email_token(purpose: str, *, account=None, data: dict | None = None, ttl: timedelta = timedelta(hours=24)) -> str:
    token = b64e(secrets.token_bytes(32))
    EmailToken.objects.create(
        account=account, purpose=purpose, token_hash=hashlib.sha256(token.encode()).digest(),
        data=data or {}, expires_at=timezone.now() + ttl,
    )
    return token


def consume_email_token(purpose: str, token: str) -> EmailToken | None:
    if not isinstance(token, str) or len(token) > 64:
        return None
    with transaction.atomic():
        et = (EmailToken.objects.select_for_update()
              .filter(purpose=purpose, token_hash=hashlib.sha256(token.encode()).digest(),
                      used_at__isnull=True, expires_at__gt=timezone.now())
              .first())
        if et:
            et.used_at = timezone.now()
            et.save(update_fields=["used_at"])
        return et


def link(path: str, token: str) -> str:
    return f"{settings.APP_URL}{path}?token={token}"


def is_demo(account) -> bool:
    """Shared demo account (settings.DEMO_ACCOUNTS)."""
    return bool(account) and account.email.lower() in settings.DEMO_ACCOUNTS


def forbid_demo(account) -> None:
    """Refuse account-level changes on a shared demo account, so one visitor can't lock everyone else out."""
    if is_demo(account):
        from core.errors import ApiError

        raise ApiError("demo_account", "This is a shared demo account: password, two-step and account settings can't be changed.", 403)
