import pytest

from accounts.models import AuthSession
from audit.models import AuditEvent
from denpass_client.client import ApiError
from devices.models import Device

from .conftest import PW, last_token, make_client


def test_second_device_needs_approval_then_gets_session(alice):
    laptop = make_client("Laptop", ip="10.9.9.9")
    assert laptop.login("alice@example.com", PW) == "device_approval_required"
    assert laptop.poll_device() == "pending"
    with pytest.raises(ApiError):
        laptop.call("GET", "/api/sync")  # no token yet: nothing released before approval
    devices = alice.call("GET", "/api/devices/")
    pending = next(d for d in devices if d["status"] == "pending")
    alice.call("POST", f"/api/devices/{pending['id']}/approve")
    assert laptop.poll_device() == "ok"
    laptop.sync()
    assert laptop.vaults


def test_reject_device(alice):
    c = make_client()
    c.login("alice@example.com", PW)
    alice.call("POST", f"/api/devices/{c.pending['device_id']}/reject")
    with pytest.raises(ApiError) as e:
        c.poll_device()
    assert e.value.code == "device_rejected"


def test_email_approval_fallback(alice):
    c = make_client()
    c.login("alice@example.com", PW)
    make_client().call("POST", "/api/devices/approve-by-email", {"token": last_token("/approve-device")}, auth=False)
    assert c.poll_device() == "ok"


def test_revoked_device_is_locked_out_immediately(alice):
    c = make_client()
    c.login("alice@example.com", PW)
    alice.call("POST", f"/api/devices/{c.pending['device_id']}/approve")
    c.poll_device()
    c.sync()
    alice.call("POST", f"/api/devices/{c.device_id}/revoke")
    with pytest.raises(ApiError) as e:
        c.sync()
    assert e.value.status == 401
    with pytest.raises(ApiError) as e:
        c.login("alice@example.com", PW)  # same device key can't come back
    assert e.value.code == "device_blocked"


def test_cannot_manage_other_users_devices(alice, bob):
    d = Device.objects.filter(account__email="bob@example.com").first()
    for action in ("approve", "reject", "revoke", "rename"):
        with pytest.raises(ApiError) as e:
            alice.call("POST", f"/api/devices/{d.id}/{action}", {"name": "x"})
        assert e.value.status == 404


def test_session_anomaly_detected_on_network_change(alice):
    alice.t.c.defaults["REMOTE_ADDR"] = "192.0.2.77"
    alice.sync()
    s = AuthSession.objects.get(pk=alice.session_id)
    assert "192.0.2.0/24" in s.anomalies
    assert AuditEvent.objects.filter(event_type="session.anomaly").exists()


def test_new_device_from_new_network_scores_risk(alice):
    c = make_client(ip="198.51.100.1")
    c.login("alice@example.com", PW)
    from devices.models import LoginEvent

    ev = LoginEvent.objects.filter(stage="device_approval").latest("ts")
    assert "new_device" in ev.risk_factors and "new_network" in ev.risk_factors and ev.risk_score >= 55


def test_revoke_all_sessions(alice):
    c = make_client()
    c.login("alice@example.com", PW)
    alice.call("POST", f"/api/devices/{c.pending['device_id']}/approve")
    c.poll_device()
    alice.call("POST", "/api/devices/revoke-all", {"keep_current": True})
    with pytest.raises(ApiError):
        c.sync()
    alice.sync()
