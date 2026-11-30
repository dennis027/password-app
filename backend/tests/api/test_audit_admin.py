import pyotp
import pytest
from django.db import connection, transaction
from django.db.utils import DatabaseError as InternalError

from accounts.models import Account
from audit import services
from audit.models import AuditEvent
from denpass_client.client import ApiError

from .conftest import PW, make_client, signup


def test_chain_verifies_and_checkpoints_sign(alice):
    alice.save_item(next(iter(alice.vaults)), {"x": 1})
    cp = services.create_checkpoint()
    assert services.verify_checkpoint(cp)
    result = services.verify_chain()
    assert result["ok"] and result["checked"] >= 3


def test_audit_rows_cannot_be_updated_or_deleted(alice):
    ev = AuditEvent.objects.first()
    with pytest.raises(InternalError), transaction.atomic():
        AuditEvent.objects.filter(pk=ev.pk).update(event_type="tampered")
    with pytest.raises(InternalError), transaction.atomic():
        AuditEvent.objects.filter(pk=ev.pk).delete()


def test_tampering_is_detected_even_with_db_superuser(alice):
    """Simulate an attacker with full DB rights who disables the trigger and edits history."""
    alice.save_item(next(iter(alice.vaults)), {"x": 1})
    target = AuditEvent.objects.order_by("id")[1]
    with connection.cursor() as cur:
        cur.execute("ALTER TABLE audit_auditevent DISABLE TRIGGER audit_no_update")
        cur.execute("UPDATE audit_auditevent SET metadata = '{\"forged\": true}' WHERE id = %s", [target.id])
        cur.execute("ALTER TABLE audit_auditevent ENABLE TRIGGER audit_no_update")
    result = services.verify_chain()
    assert not result["ok"] and result["first_bad_id"] == target.id


def test_audit_refuses_secret_looking_metadata():
    with pytest.raises(ValueError):
        services.record("x", metadata={"password": "nope"})
    with pytest.raises(ValueError):
        services.record("x", metadata={"nested": {"auth_key": "nope"}})


def test_user_audit_history(alice):
    events = alice.call("GET", "/api/audit/events")
    assert any(e["type"] == "auth.login_success" for e in events)


def _make_admin(c, email):
    Account.objects.filter(email=email).update(is_staff=True)
    setup = c.call("POST", "/api/account/mfa/totp/setup", {"auth_key": c.auth_key_b64()})
    totp = pyotp.TOTP(setup["secret"])
    c.call("POST", "/api/account/mfa/totp/enable", {"code": totp.now()})
    Account.objects.filter(email=email).update(totp_last_step=0)
    return totp


def test_admin_requires_staff_and_mfa_session(alice, bob):
    with pytest.raises(ApiError) as e:
        bob.call("GET", "/api/admin/overview")
    assert e.value.status == 403
    totp = _make_admin(alice, "alice@example.com")
    with pytest.raises(ApiError) as e:
        alice.call("GET", "/api/admin/overview")  # current session predates MFA
    assert e.value.code == "mfa_required"
    assert alice.login("alice@example.com", PW) == "mfa_required"
    assert alice.mfa_totp(totp.now()) == "ok"
    data = alice.call("GET", "/api/admin/overview")
    assert data["users"]["total"] == 2 and data["system"]["database"]["ok"]


def test_admin_endpoints_never_expose_vault_material(alice, bob):
    bob.save_item(next(iter(bob.vaults)), {"type": "login", "password": "bobs-secret"})
    totp = _make_admin(alice, "alice@example.com")
    alice.login("alice@example.com", PW)
    alice.mfa_totp(totp.now())
    blob = ""
    for path in ("/api/admin/overview", "/api/admin/users", "/api/admin/incidents", "/api/admin/orgs", "/api/admin/audit/verify"):
        blob += repr(alice.call("GET", path))
    acct = Account.objects.get(email="bob@example.com")
    assert acct.wrapped_account_key not in blob and acct.wrapped_identity not in blob
    assert "RFAB" not in blob  # base64url prefix of every "DP" envelope
    assert "bobs-secret" not in blob


def test_admin_can_disable_user(alice, bob):
    totp = _make_admin(alice, "alice@example.com")
    alice.login("alice@example.com", PW)
    alice.mfa_totp(totp.now())
    alice.call("POST", f"/api/admin/users/{bob.account.account_id}/disable", {"auth_key": alice.auth_key_b64()})
    with pytest.raises(ApiError):
        bob.sync()
    with pytest.raises(ApiError) as e:
        make_client().login("bob@example.com", "bob's very own password")
    assert e.value.code == "account_disabled"
