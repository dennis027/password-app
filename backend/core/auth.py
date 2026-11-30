"""Opaque bearer tokens bound to an AuthSession and a device key.

* access token: 15 min, sent in the Authorization header, held in memory by the client
* refresh token: rotating, httpOnly SameSite=Strict cookie scoped to /api/auth; reuse of
  an already-rotated refresh token revokes the session (token theft signal)
* both are stored server-side only as SHA-256 hashes
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.utils import timezone
from rest_framework import authentication, exceptions

from denpass_crypto.encoding import b64d, b64e
from denpass_crypto.errors import CryptoError
from denpass_crypto.server import check_auth

from .errors import ApiError
from .net import client_ip, ip_prefix, user_agent
from . import ratelimit


def new_token(prefix: str) -> str:
    return prefix + b64e(secrets.token_bytes(32))


def token_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def issue_session(account, device, request, *, mfa_verified: bool):
    from accounts.models import AuthSession

    now = timezone.now()
    access, refresh = new_token("dpa_"), new_token("dpr_")
    ip = client_ip(request)
    session = AuthSession.objects.create(
        account=account,
        device=device,
        access_hash=token_hash(access),
        access_expires=now + settings.ACCESS_TOKEN_TTL,
        refresh_hash=token_hash(refresh),
        refresh_expires=now + settings.REFRESH_TOKEN_TTL,
        absolute_expires=now + settings.SESSION_ABSOLUTE_TTL,
        mfa_verified=mfa_verified,
        ip=ip,
        ip_prefix=ip_prefix(ip),
        user_agent=user_agent(request),
    )
    account.last_login = now
    account.save(update_fields=["last_login"])
    return session, access, refresh


def rotate_session(session):
    now = timezone.now()
    access, refresh = new_token("dpa_"), new_token("dpr_")
    session.access_hash = token_hash(access)
    session.access_expires = now + settings.ACCESS_TOKEN_TTL
    session.refresh_hash = token_hash(refresh)
    session.refresh_expires = min(now + settings.REFRESH_TOKEN_TTL, session.absolute_expires)
    session.save(update_fields=["access_hash", "access_expires", "refresh_hash", "refresh_expires"])
    return access, refresh


def set_refresh_cookie(response, refresh_token: str) -> None:
    response.set_cookie(
        settings.REFRESH_COOKIE_NAME,
        refresh_token,
        max_age=int(settings.REFRESH_TOKEN_TTL.total_seconds()),
        httponly=True,
        secure=settings.REFRESH_COOKIE_SECURE,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
        path="/api/auth",
    )


def clear_refresh_cookie(response) -> None:
    response.delete_cookie(settings.REFRESH_COOKIE_NAME, path="/api/auth", samesite=settings.REFRESH_COOKIE_SAMESITE)


def revoke_sessions(qs, reason: str) -> int:
    from .notify import push_session

    ids = list(qs.filter(revoked_at__isnull=True).values_list("id", flat=True))
    qs.filter(id__in=ids).update(revoked_at=timezone.now(), revoke_reason=reason)
    for sid in ids:
        push_session(sid, {"type": "session.revoked", "reason": reason})
    return len(ids)


def session_for_access_token(token: str):
    from accounts.models import AuthSession

    if not token.startswith("dpa_") or len(token) > 100:
        return None
    now = timezone.now()
    return (
        AuthSession.objects.select_related("account", "device")
        .filter(
            access_hash=token_hash(token),
            revoked_at__isnull=True,
            access_expires__gt=now,
            absolute_expires__gt=now,
            device__status="approved",
            account__is_active=True,
        )
        .first()
    )


class TokenAuthentication(authentication.BaseAuthentication):
    keyword = "Bearer"

    def authenticate(self, request):
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if not header.startswith(self.keyword + " "):
            return None
        session = session_for_access_token(header[len(self.keyword) + 1 :].strip())
        if session is None:
            raise exceptions.AuthenticationFailed("invalid or expired token", code="invalid_token")
        self._touch(session, request)
        return session.account, session

    def authenticate_header(self, request):
        return self.keyword

    @staticmethod
    def _touch(session, request):
        now = timezone.now()
        ip = client_ip(request)
        prefix = ip_prefix(ip)
        changed = []
        if prefix != session.ip_prefix and prefix not in session.anomalies:
            # Session anomaly: the same token is now used from a different network.
            session.anomalies = (session.anomalies + [prefix])[-20:]
            changed.append("anomalies")
            from audit.services import record
            from .notify import notify

            record("session.anomaly", account=session.account, actor=session.account, device_id=session.device_id,
                   ip=ip, severity="warning", metadata={"session": str(session.id), "new_network": prefix,
                                                         "original_network": session.ip_prefix})
            notify(session.account, "session.anomaly", "Session used from a new network",
                   f"A session on device '{session.device.name}' was used from {prefix}. "
                   "If this wasn't you, revoke the session in Devices.", severity="warning")
        if now - session.last_seen > timedelta(seconds=60):
            session.last_seen = now
            changed.append("last_seen")
            session.device.last_seen = now
            session.device.last_ip = ip
            session.device.save(update_fields=["last_seen", "last_ip"])
        if changed:
            session.save(update_fields=changed)


def require_reauth(request, auth_key_b64) -> None:
    """Step-up for sensitive operations: the client re-derives auth_key from the master password."""
    account = request.user
    allowed, retry = ratelimit.hit(f"reauth:{account.pk}", 5, 900)
    if not allowed:
        raise ApiError("rate_limited", "Too many attempts", 429, retry_after=retry)
    try:
        key = b64d(auth_key_b64 or "")
    except CryptoError:
        key = b""
    if not check_auth(settings.DENPASS_PEPPER, bytes(account.auth_verifier), key):
        from audit.services import record

        record("auth.reauth_failed", request=request, severity="warning")
        raise ApiError("reauth_failed", "Master password confirmation failed", 403)
    ratelimit.reset(f"reauth:{account.pk}")
