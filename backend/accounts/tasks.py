"""Credential exposure intelligence (server side): monitor account *emails* against the
HIBP breach API. Requires HIBP_API_KEY (a paid HIBP key); without it the job is a no-op
and the UI reports the feature as disabled. Password breach checks are done client-side
via k-anonymity and never involve the server."""

import json
import logging
import time
import urllib.parse
import urllib.request

from celery import shared_task
from django.conf import settings

log = logging.getLogger("denpass")
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{}?truncateResponse=true"


def fetch_breaches(email: str) -> list[str]:
    req = urllib.request.Request(
        HIBP_URL.format(urllib.parse.quote(email)),
        headers={"hibp-api-key": settings.HIBP_API_KEY, "user-agent": "DenPass-BreachMonitor"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310 - constant https:// HIBP URL
            return sorted(b["Name"] for b in json.loads(resp.read()))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return []
        raise


@shared_task
def monitor_email_breaches():
    if not settings.HIBP_API_KEY:
        return "disabled"
    from accounts.models import Account
    from audit.services import record
    from core.notify import notify

    checked = 0
    for account in Account.objects.filter(is_active=True, email_verified=True).iterator():
        try:
            names = fetch_breaches(account.email)
        except Exception:
            log.warning("breach lookup failed", extra={"account": str(account.pk)})
            continue
        new = sorted(set(names) - set(account.breaches_seen))
        if new:
            account.breaches_seen = sorted(set(account.breaches_seen) | set(new))
            account.save(update_fields=["breaches_seen"])
            record("security.email_breach_detected", account=account, severity="warning", metadata={"breaches": new})
            notify(account, "security.breach", "Your email appeared in a data breach",
                   f"Found in: {', '.join(new)}. Change passwords for those services and check the health dashboard.",
                   severity="warning", email=True)
        checked += 1
        time.sleep(6.5)  # HIBP rate limit (10/min on the lowest tier)
    return checked
