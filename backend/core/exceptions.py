from rest_framework.views import exception_handler as drf_handler

from .errors import ApiError


def exception_handler(exc, context):
    response = drf_handler(exc, context)
    if response is None:
        return None
    if isinstance(exc, ApiError):
        response.data = {"error": exc.default_code, "detail": str(exc.detail), **exc.extra}
    elif isinstance(response.data, dict) and "detail" in response.data:
        codes = exc.get_codes() if hasattr(exc, "get_codes") else "error"
        response.data = {"error": codes if isinstance(codes, str) else "error", "detail": str(response.data["detail"])}
    else:
        response.data = {"error": "invalid", "detail": "Validation failed", "fields": response.data}
    return response
