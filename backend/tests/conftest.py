import pytest

from denpass_crypto import kdf

# The floor values: still real Argon2id, just the cheapest *allowed* setting so the suite stays fast.
FAST_KDF = {"memory_kib": kdf.MIN_MEMORY_KIB, "iterations": kdf.MIN_ITERATIONS}
PASSWORD = "correct horse battery staple"


@pytest.fixture
def fast_kdf():
    return dict(FAST_KDF)


@pytest.fixture
def alice():
    from denpass_crypto import keys

    payload, account, recovery_key = keys.create_account(PASSWORD, **FAST_KDF)
    return payload, account, recovery_key


@pytest.fixture
def bob():
    from denpass_crypto import keys

    payload, account, recovery_key = keys.create_account("bob's own long master password", **FAST_KDF)
    return payload, account, recovery_key
