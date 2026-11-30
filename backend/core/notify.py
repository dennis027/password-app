"""User-facing notifications: persisted, pushed over WebSocket, optionally emailed."""

import logging

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from .models import Notification

log = logging.getLogger("denpass")


def push(account_id, event: dict) -> None:
    try:
        layer = get_channel_layer()
        if layer is not None:
            async_to_sync(layer.group_send)(f"acct-{account_id}", {"type": "push", "event": event})
    except Exception:  # realtime is best-effort; the client also polls on focus
        log.warning("websocket push failed", extra={"event_type": event.get("type")})


def push_session(session_id, event: dict) -> None:
    try:
        layer = get_channel_layer()
        if layer is not None:
            async_to_sync(layer.group_send)(f"sess-{session_id}", {"type": "push", "event": event})
    except Exception:
        pass


def notify(account, kind: str, title: str, body: str = "", *, severity: str = "info", data: dict | None = None,
           email: bool = False) -> Notification:
    n = Notification.objects.create(account=account, kind=kind, title=title, body=body, severity=severity, data=data or {})
    push(account.pk, {"type": "notification", "id": str(n.id), "kind": kind, "title": title, "severity": severity})
    if email:
        from .tasks import send_email

        send_email.delay(account.email, f"[DenPass] {title}", body)
    return n
