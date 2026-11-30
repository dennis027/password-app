import ast
import math
import pathlib
import string
from collections import Counter

import pytest

from denpass_crypto import generator, server
from denpass_crypto.errors import WeakParameters
from denpass_crypto.generator import PasswordPolicy

PKG = pathlib.Path(__file__).resolve().parents[1] / "denpass_crypto"


def test_password_meets_policy():
    for _ in range(200):
        pw = generator.generate_password(PasswordPolicy(length=16, min_digits=3, min_symbols=2)).value
        assert len(pw) == 16
        assert sum(c.isdigit() for c in pw) >= 3
        assert sum(c in generator.SYMBOLS for c in pw) >= 2
        assert any(c.islower() for c in pw) and any(c.isupper() for c in pw)


def test_exclude_ambiguous():
    for _ in range(200):
        pw = generator.generate_password(PasswordPolicy(length=64, exclude_ambiguous=True)).value
        assert not set(pw) & generator.AMBIGUOUS


def test_digits_only_entropy_is_exact():
    p = PasswordPolicy(length=10, lowercase=False, uppercase=False, symbols=False, min_digits=0)
    g = generator.generate_password(p)
    assert g.value.isdigit() and g.entropy_bits == pytest.approx(10 * math.log2(10))


@pytest.mark.parametrize("policy", [
    PasswordPolicy(length=4),
    PasswordPolicy(lowercase=False, uppercase=False, digits=False, symbols=False),
    PasswordPolicy(length=8, min_digits=5, min_symbols=5),
])
def test_invalid_policies(policy):
    with pytest.raises(WeakParameters):
        generator.generate_password(policy)


def test_character_distribution_roughly_uniform():
    """Chi-square sanity check over 100k characters (catches gross bias such as modulo bias)."""
    p = PasswordPolicy(length=100, uppercase=False, digits=False, symbols=False, min_lowercase=0)
    counts = Counter("".join(generator.generate_password(p).value for _ in range(1000)))
    expected = 100_000 / 26
    chi2 = sum((counts[c] - expected) ** 2 / expected for c in string.ascii_lowercase)
    assert chi2 < 70  # df=25; p < 1e-5 threshold, so false failures are vanishingly rare


def test_passphrase():
    g = generator.generate_passphrase(6)
    words = g.value.split("-")
    assert len(words) == 6 and all(w in generator.wordlist() for w in words)
    assert g.entropy_bits == pytest.approx(6 * math.log2(7776))
    with pytest.raises(WeakParameters):
        generator.generate_passphrase(3)


def test_passphrase_with_number_and_caps():
    g = generator.generate_passphrase(5, separator=".", capitalize=True, include_number=True)
    assert sum(ch.isdigit() for ch in g.value) == 1 and g.value[0].isupper()


PEPPER = b"\x11" * 32


def test_auth_verifier():
    key = b"\x22" * 32
    v = server.auth_verifier(PEPPER, key)
    assert server.check_auth(PEPPER, v, key)
    assert not server.check_auth(PEPPER, v, b"\x23" * 32)
    assert not server.check_auth(PEPPER, v, b"short")
    assert not server.check_auth(b"\x12" * 32, v, key)
    with pytest.raises(ValueError):
        server.auth_verifier(b"weak", key)


def test_decoy_params_are_stable_and_valid():
    a = server.decoy_kdf_params(PEPPER, "Nobody@Example.com ")
    b = server.decoy_kdf_params(PEPPER, "nobody@example.com")
    a.validate()
    assert a == b and a != server.decoy_kdf_params(PEPPER, "other@example.com")


def test_package_never_imports_insecure_random():
    for path in PKG.glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(a.name != "random" for a in node.names), path
            if isinstance(node, ast.ImportFrom):
                assert node.module != "random", path


def test_wordlist_integrity():
    import hashlib

    data = (PKG / "data" / "eff_large_wordlist.txt").read_bytes()
    assert hashlib.sha256(data).hexdigest() == "6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522"
