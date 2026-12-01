"""Shared demo accounts (DENPASS_DEMO_ACCOUNTS): open sign-in, locked account settings."""

import pytest
from django.test import override_settings

from audit.models import AuditEvent
from denpass_client.client import ApiError
from devices.models import Device

from .conftest import PW, make_client

DEMO = override_settings(DEMO_ACCOUNTS=frozenset({"alice@example.com"}))


@DEMO
def test_demo_account_new_devices_sign_in_without_approval(alice):
    for n in range(3):
        visitor = make_client(f"Visitor {n}", ip=f"10.8.0.{n + 1}")
        assert visitor.login("alice@example.com", PW) == "ok"
        visitor.sync()
        assert visitor.vaults
    assert Device.objects.filter(account__email="alice@example.com", approved_via="demo_account").count() == 3
    assert AuditEvent.objects.filter(event_type="device.approved", metadata__via="demo_account").count() == 3


def test_regular_accounts_still_need_approval(alice):
    assert make_client("Laptop", ip="10.9.9.9").login("alice@example.com", PW) == "device_approval_required"


@DEMO
def test_demo_account_wrong_password_still_fails(alice):
    with pytest.raises(ApiError) as e:
        make_client("Guesser").login("alice@example.com", "not the password")
    assert e.value.status == 401


@DEMO
@pytest.mark.parametrize("path", [
    "/api/account/master-password", "/api/account/rotate-keys", "/api/account/delete",
    "/api/account/mfa/totp/setup", "/api/account/mfa/totp/enable", "/api/account/mfa/totp/disable",
    "/api/account/mfa/webauthn/options", "/api/account/mfa/recovery-codes",
])
def test_demo_account_settings_are_locked(alice, path):
    with pytest.raises(ApiError) as e:
        alice.call("POST", path, {"auth_key": alice.auth_key_b64()})
    assert e.value.status == 403 and e.value.body["error"] == "demo_account"


@DEMO
def test_demo_account_recovery_is_locked(alice):
    with pytest.raises(ApiError) as e:
        make_client().call("POST", "/api/auth/recover/start", {"email": "alice@example.com", "recovery_auth_key": "x" * 43}, auth=False)
    assert e.value.status == 403


@DEMO
def test_demo_account_vault_still_works(alice):
    vid = alice.vault_by_name("Personal")
    alice.save_item(vid, {"type": "login", "name": "Demo site", "username": "demo", "password": "hunter2-but-longer"})
    alice.sync()
    assert any(i.data["name"] == "Demo site" for i in alice.items.values())
