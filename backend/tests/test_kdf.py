import nacl.pwhash
import pytest

from denpass_crypto import kdf
from denpass_crypto.errors import MalformedInput, UnsupportedVersion, WeakParameters


def test_argon2_matches_independent_libsodium_implementation(fast_kdf):
    """argon2-cffi (reference C) and libsodium's crypto_pwhash must agree; the browser uses the latter."""
    params = kdf.KdfParams.generate(**fast_kdf)
    ours = kdf.derive_master_key("a sufficiently long password", params)
    theirs = nacl.pwhash.argon2id.kdf(
        32, b"a sufficiently long password", params.salt,
        opslimit=params.iterations, memlimit=params.memory_kib * 1024,
    )
    assert ours == theirs


def test_hkdf_rfc5869_test_case_1():
    okm = kdf.hkdf(bytes([0x0B] * 22), bytes(range(0x0D)), bytes(range(0xF0, 0xFA)), 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_auth_key_and_kek_are_independent(fast_kdf):
    from denpass_crypto.keys import derive_login_secrets

    s = derive_login_secrets("a sufficiently long password", kdf.KdfParams.generate(**fast_kdf))
    assert s.auth_key != s.kek and len(s.auth_key) == len(s.kek) == 32


def test_salt_changes_output(fast_kdf):
    a = kdf.derive_master_key("a sufficiently long password", kdf.KdfParams.generate(**fast_kdf))
    b = kdf.derive_master_key("a sufficiently long password", kdf.KdfParams.generate(**fast_kdf))
    assert a != b


def test_unicode_normalization(fast_kdf):
    params = kdf.KdfParams.generate(**fast_kdf)
    composed = "passwörd-long-enough"      # ö as one code point
    decomposed = "passwörd-long-enough"   # o + combining diaeresis
    assert kdf.derive_master_key(composed, params) == kdf.derive_master_key(decomposed, params)


def test_short_master_password_rejected(fast_kdf):
    with pytest.raises(WeakParameters):
        kdf.derive_master_key("short", kdf.KdfParams.generate(**fast_kdf))


@pytest.mark.parametrize("overrides", [
    {"memory_kib": 1024},                 # server-induced downgrade
    {"iterations": 1},
    {"memory_kib": 4 * 1024 * 1024},      # client DoS
    {"iterations": 50},
    {"parallelism": 4},
])
def test_parameter_floor_and_ceiling(overrides):
    with pytest.raises(WeakParameters):
        kdf.KdfParams.generate(**overrides)


def test_server_supplied_params_are_validated(fast_kdf):
    good = kdf.KdfParams.generate(**fast_kdf).to_dict()
    assert kdf.KdfParams.from_dict(good).to_dict() == good
    with pytest.raises(WeakParameters):
        kdf.KdfParams.from_dict({**good, "memory_kib": 8})
    with pytest.raises(UnsupportedVersion):
        kdf.KdfParams.from_dict({**good, "algorithm": "pbkdf2"})
    with pytest.raises(MalformedInput):
        kdf.KdfParams.from_dict({"salt": good["salt"]})


def test_default_params_meet_floor():
    p = kdf.KdfParams.generate()
    assert p.memory_kib == 64 * 1024 and p.iterations == 3 and p.parallelism == 1
