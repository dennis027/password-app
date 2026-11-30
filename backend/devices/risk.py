"""Login risk scoring (account takeover detection). Uses metadata only, never vault data.

Signals and weights are deliberately simple and explainable; every factor is
recorded on the LoginEvent so users and admins can see *why* a login was flagged.

Geo signals (new country, impossible travel) are only active when a MaxMind
GeoLite2-City database is mounted at GEOIP_PATH; otherwise they are skipped, not faked."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import timedelta
from functools import lru_cache

from django.conf import settings
from django.utils import timezone

from core.net import ip_prefix

from .models import LoginEvent

HIGH = 60
MEDIUM = 30
IMPOSSIBLE_KMH = 900


@dataclass
class Geo:
    country: str = ""
    lat: float | None = None
    lon: float | None = None


@dataclass
class Risk:
    score: int = 0
    factors: list[str] = field(default_factory=list)
    geo: Geo = field(default_factory=Geo)

    @property
    def level(self) -> str:
        return "high" if self.score >= HIGH else "medium" if self.score >= MEDIUM else "low"

    def add(self, points: int, factor: str):
        self.score = min(100, self.score + points)
        self.factors.append(factor)


@lru_cache(maxsize=1)
def _reader():
    if not settings.GEOIP_PATH:
        return None
    try:
        import geoip2.database

        return geoip2.database.Reader(settings.GEOIP_PATH)
    except Exception:
        return None


def geolocate(ip: str) -> Geo:
    reader = _reader()
    if reader is None:
        return Geo()
    try:
        resp = reader.city(ip)
        return Geo(resp.country.iso_code or "", resp.location.latitude, resp.location.longitude)
    except Exception:
        return Geo()


def haversine_km(a: tuple[float, float], b: tuple[float, float]) -> float:
    lat1, lon1, lat2, lon2 = map(math.radians, (*a, *b))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(h))


def assess(account, device, ip: str, device_is_new: bool) -> Risk:
    risk = Risk(geo=geolocate(ip))
    history = LoginEvent.objects.filter(account=account, success=True, stage="complete")
    if not history.exists():
        risk.factors.append("first_login")
        return risk
    if device_is_new:
        risk.add(35, "new_device")
    if not history.filter(ip_prefix=ip_prefix(ip)).exists():
        risk.add(20, "new_network")
    failures = LoginEvent.objects.filter(account=account, success=False, ts__gte=timezone.now() - timedelta(hours=1)).count()
    if failures:
        risk.add(min(25, 5 * failures), f"recent_failures:{failures}")
    if risk.geo.country:
        if not history.filter(country=risk.geo.country).exists():
            risk.add(20, f"new_country:{risk.geo.country}")
        last = history.exclude(latitude=None).order_by("-ts").first()
        if last and risk.geo.lat is not None:
            hours = max((timezone.now() - last.ts).total_seconds() / 3600, 1 / 60)
            speed = haversine_km((last.latitude, last.longitude), (risk.geo.lat, risk.geo.lon)) / hours
            if speed > IMPOSSIBLE_KMH:
                risk.add(40, "impossible_travel")
    return risk
