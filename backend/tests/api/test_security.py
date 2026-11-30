"""OWASP-style attack tests against the running API (injection, XSS, headers, CSRF, size limits, logging)."""

import json
import logging
import uuid

import pytest
from rest_framework.test import APIClient

from core.logging import JsonFormatter, RedactFilter
from denpass_client.client import ApiError

from .conftest import make_client

SQLI = ["' OR '1'='1", "alice@example.com' --", "\"; DROP TABLE accounts_account; --", "1 UNION SELECT * FROM accounts_account"]


@pytest.mark.parametrize("payload", SQLI)
def test_sql_injection_in_auth_and_lookup(alice, payload):
    c = make_client()
    pre = c.call("POST", "/api/auth/prelogin", {"email": payload}, auth=False)  # parameterized: treated as data
    assert "kdf_params" in pre
    with pytest.raises(ApiError) as e:
        alice.call("GET", f"/api/directory?email={payload}")
    assert e.value.status == 404
    from accounts.models import Account

    assert Account.objects.count() >= 1


def test_xss_payload_is_inert_json(alice):
    xss = "<script>alert(document.cookie)</script>"
    alice.call("PATCH", "/api/account/me", {"name": xss})
    resp = alice.t.c.get("/api/account/me", HTTP_AUTHORIZATION=f"Bearer {alice.access_token}")
    assert resp["Content-Type"].startswith("application/json")
    assert "default-src 'none'" in resp["Content-Security-Policy"]
    assert resp["X-Content-Type-Options"] == "nosniff"


def test_security_headers(alice):
    resp = APIClient(HTTP_HOST="localhost").get("/api/health")
    assert resp["X-Frame-Options"] == "DENY"
    assert resp["Referrer-Policy"] == "no-referrer"
    assert resp["Cache-Control"] == "no-store"
    assert resp["Cross-Origin-Opener-Policy"] == "same-origin"


def test_unauthenticated_access_rejected():
    c = APIClient(HTTP_HOST="localhost")
    for path in ("/api/sync", "/api/account/me", "/api/devices/", "/api/orgs", "/api/admin/overview", "/api/audit/events"):
        assert c.get(path).status_code == 401, path
    assert c.get("/api/sync", HTTP_AUTHORIZATION="Bearer dpa_forged").status_code == 401


def test_host_header_injection_rejected():
    assert APIClient(HTTP_HOST="evil.example").get("/api/health").status_code == 400


def test_mass_assignment_cannot_make_admin(alice):
    alice.call("PATCH", "/api/account/me", {"is_staff": True, "email_verified": False, "settings": {"theme": "dark"}})
    from accounts.models import Account

    a = Account.objects.get(email="alice@example.com")
    assert not a.is_staff and a.email_verified


def test_unknown_settings_rejected(alice):
    with pytest.raises(ApiError):
        alice.call("PATCH", "/api/account/me", {"settings": {"is_staff": True}})


def test_oversized_ciphertext_rejected(alice):
    vid = next(iter(alice.vaults))
    with pytest.raises(ApiError) as e:
        alice.call("PUT", f"/api/vaults/{vid}/items/{uuid.uuid4()}",
                   {"wrapped_item_key": "A" * 10, "ciphertext": "A" * 300_000, "base_revision": 0})
    assert e.value.status == 400


def test_malformed_json_and_types(alice):
    resp = alice.t.c.post("/api/auth/login", data="{not json", content_type="application/json")
    assert resp.status_code == 400
    with pytest.raises(ApiError):
        make_client().call("POST", "/api/auth/login", {"email": ["x"], "auth_key": {"$gt": ""}}, auth=False)


def test_log_redaction():
    rec = logging.makeLogRecord({"msg": "login token=abc123 password: hunter2", "args": (), "levelname": "INFO",
                                 "data": {"args": ["mail", "visit /verify-email?token=SECRETTOKEN123"]},
                                 "auth_key": "should-not-appear"})
    RedactFilter().filter(rec)
    out = JsonFormatter().format(rec)
    for secret in ("abc123", "hunter2", "SECRETTOKEN123", "should-not-appear"):
        assert secret not in out
    json.loads(out)


def test_websocket_rejects_cross_origin():
    """Cross-site WebSocket hijacking: a foreign Origin must be refused before any auth happens."""
    import asyncio

    from asgiref.testing import ApplicationCommunicator

    from config.asgi import application

    async def handshake(origin):
        scope = {"type": "websocket", "path": "/ws/events", "headers": [(b"origin", origin), (b"host", b"localhost")],
                 "query_string": b"", "subprotocols": []}
        comm = ApplicationCommunicator(application, scope)
        await comm.send_input({"type": "websocket.connect"})
        msg = await comm.receive_output(timeout=3)
        await comm.wait(timeout=1) if msg["type"] == "websocket.close" else None
        return msg["type"]

    assert asyncio.run(handshake(b"https://evil.example")) == "websocket.close"
