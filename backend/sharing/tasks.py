from datetime import timedelta

from celery import shared_task
from django.utils import timezone


@shared_task
def process_emergency_timeouts():
    from core.notify import notify

    from .models import EmergencyAccess
    from .views import _maybe_auto_approve

    n = 0
    for e in EmergencyAccess.objects.filter(status="recovery_requested").select_related("grantor", "grantee"):
        _maybe_auto_approve(e)
        if e.status == "recovery_approved":
            n += 1
            notify(e.grantee, "emergency.approved", "Emergency access granted",
                   f"The waiting period passed; you can now view {e.grantor.email}'s vault.", email=True)
    return n
