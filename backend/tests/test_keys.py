import pytest

from denpass_crypto import keys, vault
from denpass_crypto.errors import DecryptionError, InvalidMasterPassword, InvalidRecoveryKey
from denpass_crypto.kdf import KdfParams

from .conftest import FAST_KDF, PASSWORD


def _unlock(payload, password=PASSWORD, master=None):
    master = master or payload.master
    return keys.unlock_with_password(
        payload.account_id, password, master.kdf_params, master.wrapped_account_key, payload.wrapped_identity
    )


def test_registration_payload_contains_no_secrets(alice):
    payload, account, recovery_key = alice
    blob = repr(payload.to_dict()).encode()
    from denpass_crypto.encoding import b64e

    for secret in (account.account_key, account.identity.to_secret_bytes()[:32], account.identity.to_secret_bytes()[32:]):
        assert secret not in blob and b64e(secret) not in blob.decode()
    assert PASSWORD not in blob.decode()
    assert recovery_key not in blob.decode()


def test_unlock_roundtrip(alice):
    payload, account, _ = alice
    unlocked = _unlock(payload)
    assert unlocked.account_key == account.account_key
    assert unlocked.public == payload.public_identity


def test_wrong_password(alice):
    payload, _, _ = alice
    with pytest.raises(InvalidMasterPassword):
        _unlock(payload, "this is not the right password")


def test_wrapped_key_cannot_be_transplanted_between_accounts(alice, bob):
    """A malicious server swapping Bob's wrapped key into Alice's record must fail."""
    a, _, _ = alice
    b, _, _ = bob
    with pytest.raises(InvalidMasterPassword):
        keys.unlock_with_password(a.account_id, "bob's own long master password",
                                  b.master.kdf_params, b.master.wrapped_account_key, b.wrapped_identity)


def test_server_substituted_public_identity_detected(alice, bob):
    a, _, _ = alice
    b, _, _ = bob
    secrets_ = keys.derive_login_secrets(PASSWORD, a.master.kdf_params)
    with pytest.raises(DecryptionError):
        keys.unlock(a.account_id, secrets_, a.master.wrapped_account_key, a.wrapped_identity, b.public_identity)


def test_change_master_password_keeps_account_key(alice):
    payload, account, _ = alice
    new = keys.change_master_password(account, "a brand new master password", **FAST_KDF)
    assert new.kdf_params.salt != payload.master.kdf_params.salt
    unlocked = _unlock(payload, "a brand new master password", master=new)
    assert unlocked.account_key == account.account_key
    with pytest.raises(InvalidMasterPassword):
        _unlock(payload, PASSWORD, master=new)


def test_recovery_key_format_and_typo_tolerance(alice):
    _, _, rk = alice
    assert rk.startswith("DPRK-")
    secret = keys.parse_recovery_key(rk)
    assert keys.parse_recovery_key(rk.lower().replace("-", " ")) == secret
    assert keys.parse_recovery_key(rk.replace("O", "0").replace("I", "1")) == secret


def test_recovery_key_checksum_catches_typos(alice):
    _, _, rk = alice
    body = list(rk)
    i = len(body) - 3
    body[i] = "A" if body[i] != "A" else "B"
    with pytest.raises(InvalidRecoveryKey):
        keys.parse_recovery_key("".join(body))
    with pytest.raises(InvalidRecoveryKey):
        keys.parse_recovery_key("DPRK-TOO-SHORT")


def test_recovery_flow(alice):
    payload, account, rk = alice
    assert keys.recovery_auth_key(rk) == payload.recovery.auth_key
    result = keys.recover_account(payload.account_id, rk, payload.recovery.wrapped_account_key,
                                  payload.wrapped_identity, "post-recovery master password", **FAST_KDF)
    assert result.account.account_key == account.account_key
    assert result.new_recovery_key != rk
    unlocked = _unlock(payload, "post-recovery master password", master=result.master)
    assert unlocked.account_key == account.account_key
    # the newly issued recovery key works against the new recovery wrap
    again = keys.recover_account(payload.account_id, result.new_recovery_key, result.recovery.wrapped_account_key,
                                 payload.wrapped_identity, "yet another master password", **FAST_KDF)
    assert again.account.account_key == account.account_key


def test_recovery_key_of_other_account_rejected(alice, bob):
    a, _, _ = alice
    _, _, bob_rk = bob
    with pytest.raises(InvalidRecoveryKey):
        keys.recover_account(a.account_id, bob_rk, a.recovery.wrapped_account_key, a.wrapped_identity,
                             "whatever new password", **FAST_KDF)


def test_account_key_rotation(alice):
    payload, account, rk = alice
    vk = vault.new_vault_key()
    wrapped = {"v1": vault.wrap_vault_key(account, "v1", vk)}
    rot = keys.rotate_account_key(account, PASSWORD, wrapped, **FAST_KDF)
    assert rot.account.account_key != account.account_key
    assert vault.unwrap_vault_key(rot.account, "v1", rot.rewrapped_vault_keys["v1"]) == vk
    unlocked = keys.unlock_with_password(payload.account_id, PASSWORD, rot.master.kdf_params,
                                         rot.master.wrapped_account_key, rot.wrapped_identity)
    assert unlocked.account_key == rot.account.account_key
    # Old wraps are useless against the new key; the old recovery key unwraps only the *old* key.
    with pytest.raises(DecryptionError):
        vault.unwrap_vault_key(rot.account, "v1", wrapped["v1"])
