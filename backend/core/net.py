"""Client network metadata helpers."""

import ipaddress

from django.conf import settings


def client_ip(request) -> str:
    """Resolve the client IP, trusting exactly TRUSTED_PROXY_COUNT reverse proxies."""
    meta = getattr(request, "META", None) or request.scope_meta
    remote = meta.get("REMOTE_ADDR", "") or "0.0.0.0"  # nosec B104 - "unknown client" sentinel, not a socket bind
    hops = settings.TRUSTED_PROXY_COUNT
    if hops:
        chain = [p.strip() for p in meta.get("HTTP_X_FORWARDED_FOR", "").split(",") if p.strip()]
        if len(chain) >= hops:
            remote = chain[-hops]
    try:
        return str(ipaddress.ip_address(remote))
    except ValueError:
        return "0.0.0.0"  # nosec B104 - "unknown client" sentinel, not a socket bind


def ip_prefix(ip: str) -> str:
    """/24 for IPv4, /48 for IPv6: coarse enough to tolerate DHCP churn, fine enough to flag new networks."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    net = ipaddress.ip_network(f"{ip}/{24 if addr.version == 4 else 48}", strict=False)
    return str(net)


def user_agent(request) -> str:
    return (request.META.get("HTTP_USER_AGENT", "") or "")[:300]
