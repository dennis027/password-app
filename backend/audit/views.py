from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import AuditEvent


@api_view(["GET"])
def my_events(request):
    qs = AuditEvent.objects.filter(account=request.user)
    t = request.query_params.get("type")
    if t:
        qs = qs.filter(event_type__startswith=t)
    sev = request.query_params.get("severity")
    if sev:
        qs = qs.filter(severity=sev)
    return Response([{"id": e.id, "ts": e.ts, "type": e.event_type, "ip": e.ip, "device_id": e.device_id,
                      "severity": e.severity, "metadata": e.metadata, "hash": e.hash[:16]} for e in qs[:200]])
