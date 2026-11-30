import time
import uuid

from .redis_client import r


class RequestIdMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.request_id = uuid.uuid4().hex
        response = self.get_response(request)
        response["X-Request-ID"] = request.request_id
        return response


class SecurityHeadersMiddleware:
    """API responses are JSON; the SPA's CSP is set by nginx. Here we lock the API down."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("Cache-Control", "no-store")
        response.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        response.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        if not request.path.startswith(("/api/docs", "/api/redoc", "/static/")):
            response.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        return response


class ApiUsageMiddleware:
    """Per-minute request counters in Redis for the admin dashboard (no PII stored)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if request.path.startswith("/api/"):
            minute = int(time.time() // 60)
            group = request.path.split("/")[2] if request.path.count("/") >= 2 else "root"
            try:
                key = f"usage:{minute}"
                pipe = r().pipeline()
                pipe.hincrby(key, group, 1)
                pipe.hincrby(key, f"status:{response.status_code // 100}xx", 1)
                pipe.expire(key, 26 * 3600)
                pipe.execute()
            except Exception:  # metrics must never break requests
                pass
        return response
