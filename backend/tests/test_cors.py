"""CORS middleware for a SPA served from another origin (e.g. GitHub Pages -> Render)."""

from django.http import HttpResponse
from django.test import RequestFactory, override_settings

from core.middleware import CorsMiddleware

SPA = "https://user.github.io"
rf = RequestFactory()


def make(origins):
    with override_settings(CORS_ALLOWED_ORIGINS=origins):
        return CorsMiddleware(lambda request: HttpResponse("ok"))


def test_disabled_by_default_adds_nothing():
    resp = make([])(rf.get("/api/health", HTTP_ORIGIN=SPA))
    assert "Access-Control-Allow-Origin" not in resp
    assert "Vary" not in resp


def test_allowed_origin_gets_credentialed_cors():
    resp = make([SPA])(rf.get("/api/health", HTTP_ORIGIN=SPA))
    assert resp["Access-Control-Allow-Origin"] == SPA
    assert resp["Access-Control-Allow-Credentials"] == "true"
    assert "Origin" in resp["Vary"]


def test_other_origin_is_not_allowed():
    resp = make([SPA])(rf.get("/api/health", HTTP_ORIGIN="https://evil.example"))
    assert "Access-Control-Allow-Origin" not in resp
    assert "Origin" in resp["Vary"]


def test_preflight_short_circuits_with_allowed_headers():
    called = []
    with override_settings(CORS_ALLOWED_ORIGINS=[SPA]):
        mw = CorsMiddleware(lambda request: called.append(1) or HttpResponse(status=401))
    resp = mw(rf.options("/api/auth/refresh", HTTP_ORIGIN=SPA, HTTP_ACCESS_CONTROL_REQUEST_METHOD="POST"))
    assert resp.status_code == 204 and not called
    assert "X-DenPass-Client" in resp["Access-Control-Allow-Headers"]
    assert resp["Access-Control-Allow-Origin"] == SPA


def test_preflight_from_unknown_origin_is_passed_through():
    resp = make([SPA])(rf.options("/api/auth/refresh", HTTP_ORIGIN="https://evil.example",
                                  HTTP_ACCESS_CONTROL_REQUEST_METHOD="POST"))
    assert resp.status_code == 200  # the inner view answered; no CORS grant
    assert "Access-Control-Allow-Origin" not in resp


def test_non_api_paths_are_never_cors_enabled():
    resp = make([SPA])(rf.get("/metrics", HTTP_ORIGIN=SPA))
    assert "Access-Control-Allow-Origin" not in resp
