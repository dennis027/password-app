from rest_framework import status
from rest_framework.exceptions import APIException


class ApiError(APIException):
    """Error with a stable machine-readable code the frontend can switch on."""

    def __init__(self, code: str, detail: str, http_status: int = status.HTTP_400_BAD_REQUEST, **extra):
        self.status_code = http_status
        self.default_code = code
        super().__init__(detail=detail, code=code)
        self.extra = extra

    def get_codes(self):
        return self.default_code


def raise_error(code, detail, http_status=400, **extra):
    raise ApiError(code, detail, http_status, **extra)
