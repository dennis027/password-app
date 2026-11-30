import time

import pyotp
import pytest
from django.core import mail

from accounts.models import Account, AuthSession
from audit.models import AuditEvent
from denpass_client.client import ApiError
from denpass_crypto.encoding import b64e

from .conftest import PW, last_token, make_client, signup
from .webauthn_soft import SoftAuthenticator


# ---------------------------------------------------------------- registration / zero knowledge

def test_register_verify_login_and_server_holds_no_secrets(alice):
    acct = Account.objects.get(email="alice@example.com")
    stored = repr({f.name: getattr(acct, f.name) for f in acct._meta.fields}).encode()
    assert PW.encode() not in stored
    assert alice.account.account_key not in stored
    assert b64e(alice.account.account_key).encode() not in stored
    assert alice._secrets.kek not in stored and b64e(alice._secrets.kek).encode() not in stored
    assert alice.vaults and next(iter(alice.vaults.values()))["name"] == "Personal"


def test_unverified_email_cannot_login():
    c = signup("u@example.com", verify=False, login=False)
    with pytest.raises(ApiError) as e:
        c.login("u@example.com", PW)
    assert e.value.code == "email_not_verified"


def test_registration_does_not_reveal_existing_accounts(alice):
    c = make_client()
    c.register("alice@example.com", "some other password")  # same 202 response, no error
    assert "Registration attempt" in mail.outbox[-1].subject


def test_wrong_password_and_unknown_email_give_identical_errors(alice):
    c = make_client()
    with pytest.raises(ApiError) as e1:
        c.login("alice@example.com", "wrong password entirely")
    with pytest.raises(ApiError) as e2:
        make_client().login("nobody@example.com", "wrong password entirely")
    assert (e1.value.status, e1.value.code) == (e2.value.status, e2.value.code) == (401, "invalid_credentials")


def test_prelogin_decoy_params_are_stable_for_unknown_emails():
    c = make_client()
    a = c.call("POST", "/api/auth/prelogin", {"email": "ghost@example.com"}, auth=False)["kdf_params"]
    b = c.call("POST", "/api/auth/prelogin", {"email": "GHOST@example.com"}, auth=False)["kdf_params"]
    assert a == b and a["memory_kib"] >= 19456


def test_weak_kdf_params_rejected_at_registration():
    c = make_client()
    c.kdf_overrides = {}
    from denpass_crypto import keys

    payload, _, _ = keys.create_account(PW, memory_kib=19456, iterations=2)
    body = payload.to_dict()
    body["master"]["kdf_params"]["memory_kib"] = 1024
    body.update(email="weak@example.com", personal_vault={"id": "00000000-0000-4000-8000-000000000000",
                                                          "name_ciphertext": body["wrapped_identity"], "wrapped_key": body["wrapped_identity"]})
    with pytest.raises(ApiError) as e:
        c.call("POST", "/api/auth/register", body, auth=False)
    assert e.value.status == 400


def test_login_challenge_is_single_use(alice):
    c = make_client()
    pre = c.call("POST", "/api/auth/prelogin", {"email": "alice@example.com"}, auth=False)
    from denpass_crypto.device import login_message
    from denpass_crypto.kdf import KdfParams
    from denpass_crypto import keys

    s = keys.derive_login_secrets(PW, KdfParams.from_dict(pre["kdf_params"]))
    body = {"email": "alice@example.com", "auth_key": b64e(s.auth_key), "challenge": pre["challenge"],
            "device": {"public_key": c.device_public_key, "signature": c._sign(login_message(pre["challenge"], "alice@example.com")),
                       "name": "x", "client_type": "web"}}
    c.call("POST", "/api/auth/login", body, auth=False)
    with pytest.raises(ApiError) as e:
        c.call("POST", "/api/auth/login", body, auth=False)
    assert e.value.code == "invalid_challenge"


def test_forged_device_signature_rejected(alice):
    c = make_client()
    other = make_client()
    c.device_key = other.device_key  # sign with a key that doesn't match the claimed public key
    pub = make_client().device_public_key
    c.__class__ = type("Forger", (c.__class__,), {"device_public_key": property(lambda self: pub)})
    with pytest.raises(ApiError) as e:
        c.login("alice@example.com", PW)
    assert e.value.code == "invalid_device_proof"


# ---------------------------------------------------------------- brute force / lockout

def test_account_lockout_after_repeated_failures_spares_trusted_device(alice):
    attacker = make_client(ip="203.0.113.9")
    for _ in range(10):
        with pytest.raises(ApiError):
            attacker.login("alice@example.com", "guess guess guess")
    with pytest.raises(ApiError) as e:
        attacker.login("alice@example.com", "guess guess guess")
    assert e.value.code == "account_locked" and e.value.status == 429
    with pytest.raises(ApiError) as e:
        make_client(ip="203.0.113.10").login("alice@example.com", PW)  # new device, even with the right password
    assert e.value.code == "account_locked"
    assert alice.login("alice@example.com", PW) == "ok"  # already-trusted device still works
    assert AuditEvent.objects.filter(event_type="auth.bruteforce_detected").exists()
    assert any("failed sign-in" in m.subject for m in mail.outbox)


def test_ip_rate_limit_on_login():
    c = make_client(ip="198.51.100.7")
    codes = []
    for _ in range(32):
        try:
            c.call("POST", "/api/auth/login", {"email": "x@example.com"}, auth=False)
        except ApiError as e:
            codes.append(e.status)
    assert 429 in codes


# ---------------------------------------------------------------- sessions / refresh

def test_refresh_rotates_and_detects_reuse(alice):
    old_cookie = alice.t.c.cookies["dp_refresh"].value
    old_access = alice.access_token
    alice.refresh()
    assert alice.access_token != old_access
    with pytest.raises(ApiError):  # old access token is dead
        alice.call("GET", "/api/sync", headers={"Authorization": f"Bearer {old_access}"}, auth=False)
    # Replay the rotated-out refresh token, as a thief would:
    alice.t.c.cookies["dp_refresh"] = old_cookie
    with pytest.raises(ApiError) as e:
        alice.refresh()
    assert e.value.status == 401
    s = AuthSession.objects.get(pk=alice.session_id)
    assert s.revoke_reason == "refresh_reuse"
    assert AuditEvent.objects.filter(event_type="session.refresh_reuse_detected").exists()


def test_refresh_requires_device_proof_and_client_header(alice):
    with pytest.raises(ApiError) as e:
        alice.call("POST", "/api/auth/refresh", {"session_id": alice.session_id, "ts": int(time.time()), "signature": "AAAA"},
                   auth=False, headers={"X-DenPass-Client": "1"})
    assert e.value.code == "invalid_device_proof"
    with pytest.raises(ApiError) as e:
        alice.call("POST", "/api/auth/refresh", {}, auth=False)
    assert e.value.code == "csrf"
    with pytest.raises(ApiError) as e:
        alice.call("POST", "/api/auth/refresh", {}, auth=False, headers={"X-DenPass-Client": "1", "Origin": "https://evil.example"})
    assert e.value.code == "csrf"


def test_logout_revokes(alice):
    token = alice.access_token
    alice.logout()
    with pytest.raises(ApiError) as e:
        alice.call("GET", "/api/sync", headers={"Authorization": f"Bearer {token}"}, auth=False)
    assert e.value.status == 401


# ---------------------------------------------------------------- MFA

def _enable_totp(c):
    setup = c.call("POST", "/api/account/mfa/totp/setup", {"auth_key": c.auth_key_b64()})
    totp = pyotp.TOTP(setup["secret"])
    resp = c.call("POST", "/api/account/mfa/totp/enable", {"code": totp.now()})
    return totp, resp["recovery_codes"]


def test_totp_setup_requires_reauth(alice):
    with pytest.raises(ApiError) as e:
        alice.call("POST", "/api/account/mfa/totp/setup", {"auth_key": b64e(b"\0" * 32)})
    assert e.value.code == "reauth_failed"


def test_totp_login_and_replay_protection(alice):
    totp, codes = _enable_totp(alice)
    assert len(codes) == 10
    # make the enable-time code "used" in a past step so a fresh one is accepted
    acct = Account.objects.get(email="alice@example.com")
    acct.totp_last_step = 0
    acct.save()
    c = make_client()
    assert c.login("alice@example.com", PW) == "mfa_required"
    with pytest.raises(ApiError) as e:
        c.mfa_totp("000000")
    assert e.value.code == "invalid_mfa"
    code = totp.now()
    status = c.mfa_totp(code)
    assert status == "device_approval_required"  # MFA passed; new device still needs approval
    c2 = make_client()
    assert c2.login("alice@example.com", PW) == "mfa_required"
    with pytest.raises(ApiError):
        c2.mfa_totp(code)  # same code again -> replay rejected


def test_mfa_attempts_are_capped(alice):
    _enable_totp(alice)
    c = make_client()
    c.login("alice@example.com", PW)
    for _ in range(5):
        with pytest.raises(ApiError):
            c.mfa_totp("123456")
    with pytest.raises(ApiError) as e:
        c.mfa_totp("123456")
    assert e.value.code == "mfa_expired"


def test_recovery_code_is_single_use(alice):
    _, codes = _enable_totp(alice)
    c = make_client()
    c.login("alice@example.com", PW)
    assert c.mfa_recovery_code(codes[0]) in ("ok", "device_approval_required")
    c2 = make_client()
    c2.login("alice@example.com", PW)
    with pytest.raises(ApiError):
        c2.mfa_recovery_code(codes[0])


def test_webauthn_passkey_register_and_login(alice):
    auth = SoftAuthenticator()
    opts = alice.call("POST", "/api/account/mfa/webauthn/options", {"auth_key": alice.auth_key_b64()})
    resp = alice.call("POST", "/api/account/mfa/webauthn/verify", {"credential": auth.create(opts), "name": "YubiKey"})
    assert resp["status"] == "registered" and len(resp["recovery_codes"]) == 10
    c = make_client()
    assert c.login("alice@example.com", PW) == "mfa_required"
    assert "webauthn" in c.pending["methods"]
    o = c.call("POST", "/api/auth/mfa/webauthn/options", {"mfa_token": c.pending["mfa_token"]}, auth=False)
    r = c.call("POST", "/api/auth/mfa/webauthn/verify", {"mfa_token": c.pending["mfa_token"], "credential": auth.get(o)}, auth=False)
    assert r["status"] == "device_approval_required"


def test_webauthn_phishing_origin_rejected(alice):
    """A passkey assertion produced on a look-alike origin must not verify (phishing resistance)."""
    auth = SoftAuthenticator()
    opts = alice.call("POST", "/api/account/mfa/webauthn/options", {"auth_key": alice.auth_key_b64()})
    alice.call("POST", "/api/account/mfa/webauthn/verify", {"credential": auth.create(opts), "name": "key"})
    c = make_client()
    c.login("alice@example.com", PW)
    o = c.call("POST", "/api/auth/mfa/webauthn/options", {"mfa_token": c.pending["mfa_token"]}, auth=False)
    with pytest.raises(ApiError) as e:
        c.call("POST", "/api/auth/mfa/webauthn/verify",
               {"mfa_token": c.pending["mfa_token"], "credential": auth.get(o, origin="https://denpass-login.evil")}, auth=False)
    assert e.value.code == "invalid_mfa"


# ---------------------------------------------------------------- password change / recovery / rotation

def test_master_password_change(alice, bob):
    from denpass_crypto import keys

    other = make_client()
    alice_second_session = alice  # keep current
    new = keys.change_master_password(alice.account, "a completely new master pw", memory_kib=19456, iterations=2)
    resp = alice.call("POST", "/api/account/master-password", {"current_auth_key": alice.auth_key_b64(), "master": new.to_dict()})
    assert resp["status"] == "ok"
    with pytest.raises(ApiError):
        other.login("alice@example.com", PW)
    c = make_client()
    assert c.login("alice@example.com", "a completely new master pw") == "device_approval_required"
    alice_second_session.sync()  # current session survives and the vault still decrypts


def test_recovery_key_flow(alice):
    alice.save_item(next(iter(alice.vaults)), {"type": "login", "name": "Bank", "password": "s3cret"})
    from denpass_crypto import keys

    c = make_client()
    start = c.call("POST", "/api/auth/recover/start", {"email": "alice@example.com",
                                                        "recovery_auth_key": b64e(keys.recovery_auth_key(alice.recovery_key))}, auth=False)
    result = keys.recover_account(start["account_id"], alice.recovery_key, start["recovery_wrapped_account_key"],
                                  start["wrapped_identity"], "new password after recovery", memory_kib=19456, iterations=2)
    c.call("POST", "/api/auth/recover/complete", {"recovery_token": start["recovery_token"], "master": result.master.to_dict(),
                                                   "recovery": result.recovery.to_dict()}, auth=False)
    assert AuthSession.objects.get(pk=alice.session_id).revoked_at is not None
    assert alice.login("alice@example.com", "new password after recovery") == "ok"
    alice.sync()
    assert any(i.data.get("name") == "Bank" for i in alice.items.values())  # data survived recovery


def test_wrong_recovery_key_rejected(alice, bob):
    from denpass_crypto import keys

    with pytest.raises(ApiError) as e:
        make_client().call("POST", "/api/auth/recover/start",
                           {"email": "alice@example.com", "recovery_auth_key": b64e(keys.recovery_auth_key(bob.recovery_key))}, auth=False)
    assert e.value.code == "invalid_recovery"


def test_account_reset_wipes_vault(alice):
    alice.save_item(next(iter(alice.vaults)), {"type": "note", "name": "n"})
    c = make_client()
    c.call("POST", "/api/auth/reset/request", {"email": "alice@example.com"}, auth=False)
    token = last_token("/reset-account")
    info = c.call("POST", "/api/auth/reset/info", {"token": token}, auth=False)
    assert info["account_id"] == alice.account.account_id and info["mfa_required"] is False
    from denpass_crypto import keys, vault as v
    import uuid

    payload, acct, _ = keys.create_account("brand new start password", account_id=alice.account.account_id, memory_kib=19456, iterations=2)
    vid, vk = str(uuid.uuid4()), v.new_vault_key()
    body = {"token": token, **{k: payload.to_dict()[k] for k in ("master", "recovery", "public_identity", "wrapped_identity")},
            "personal_vault": {"id": vid, "name_ciphertext": v.encrypt_vault_name(vk, vid, "Personal"), "wrapped_key": v.wrap_vault_key(acct, vid, vk)}}
    c.call("POST", "/api/auth/reset/confirm", body, auth=False)
    assert c.login("alice@example.com", "brand new start password") == "ok"
    c.sync()
    assert c.items == {}


def test_account_key_rotation(alice):
    vid = next(iter(alice.vaults))
    alice.save_item(vid, {"type": "login", "name": "Mail", "password": "pw"})
    from denpass_crypto import keys

    wrapped = {vid: alice.vaults[vid]["grant"]["wrapped_key"]}
    rot = keys.rotate_account_key(alice.account, PW, wrapped, memory_kib=19456, iterations=2)
    alice.call("POST", "/api/account/rotate-keys", {
        "current_auth_key": alice.auth_key_b64(), "master": rot.master.to_dict(), "recovery": rot.recovery.to_dict(),
        "wrapped_identity": rot.wrapped_identity, "vault_keys": rot.rewrapped_vault_keys})
    assert alice.login("alice@example.com", PW) == "ok"
    alice.sync()
    assert alice.account.account_key == rot.account.account_key
    assert any(i.data["name"] == "Mail" for i in alice.items.values())


def test_rotation_must_cover_all_vaults(alice):
    alice.create_vault("Second")
    from denpass_crypto import keys

    rot = keys.rotate_account_key(alice.account, PW, {}, memory_kib=19456, iterations=2)
    with pytest.raises(ApiError) as e:
        alice.call("POST", "/api/account/rotate-keys", {
            "current_auth_key": alice.auth_key_b64(), "master": rot.master.to_dict(), "recovery": rot.recovery.to_dict(),
            "wrapped_identity": rot.wrapped_identity, "vault_keys": {}})
    assert e.value.code == "incomplete_rotation"
