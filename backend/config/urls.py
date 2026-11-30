from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularRedocView, SpectacularSwaggerView

from core.views import health

urlpatterns = [
    path("api/health", health, name="health"),
    path("api/auth/", include("accounts.urls")),
    path("api/account/", include("accounts.account_urls")),
    path("api/devices/", include("devices.urls")),
    path("api/", include("vault.urls")),
    path("api/audit/", include("audit.urls")),
    path("api/", include("sharing.urls")),
    path("api/", include("orgs.urls")),
    path("api/admin/", include("adminconsole.urls")),
    path("api/schema", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs", SpectacularSwaggerView.as_view(url_name="schema"), name="swagger"),
    path("api/redoc", SpectacularRedocView.as_view(url_name="schema"), name="redoc"),
    path("", include("django_prometheus.urls")),  # /metrics (blocked publicly by nginx)
]
