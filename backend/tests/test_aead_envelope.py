import pytest
from hypothesis import given, settings, strategies as st

from denpass_crypto import aead, envelope
from denpass_crypto.encoding import b64d, b64e, encode_context
from denpass_crypto.errors import DecryptionError, MalformedInput, UnsupportedVersion


def test_xchacha20poly1305_known_answer():
    """draft-irtf-cfrg-xchacha-03, Appendix A.3.1."""
    key = bytes(range(0x80, 0xA0))
    nonce = bytes(range(0x40, 0x58))
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
          b"for the future, sunscreen would be it.")
    expected_ct = bytes.fromhex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52e"
    )
    expected_tag = bytes.fromhex("c0875924c1c7987947deafd8780acf49")
    _, ct = aead.encrypt(key, pt, aad, _nonce=nonce)
    assert ct == expected_ct + expected_tag
    assert aead.decrypt(key, nonce, ct, aad) == pt


def test_nonces_are_random_and_unique():
    key = aead.generate_key()
    nonces = {aead.encrypt(key, b"x", b"")[0] for _ in range(1000)}
    assert len(nonces) == 1000


@pytest.mark.parametrize("bad", [b"", b"\x00" * 31, b"\x00" * 33])
def test_rejects_wrong_key_length(bad):
    with pytest.raises(MalformedInput):
        aead.encrypt(bad, b"x", b"")


@given(st.binary(max_size=4096), st.binary(max_size=64))
@settings(max_examples=50)
def test_envelope_roundtrip(pt, ctx):
    key = aead.generate_key()
    context = encode_context("test", ctx)
    assert envelope.open_(key, envelope.seal(key, pt, context), context) == pt


def test_envelope_context_binding():
    key = aead.generate_key()
    env = envelope.seal(key, b"secret", encode_context("item-data", "vault-A", "item-1"))
    with pytest.raises(DecryptionError):
        envelope.open_(key, env, encode_context("item-data", "vault-A", "item-2"))
    with pytest.raises(DecryptionError):
        envelope.open_(key, env, encode_context("item-data", "vault-B", "item-1"))


def test_envelope_wrong_key():
    env = envelope.seal(aead.generate_key(), b"secret", b"ctx")
    with pytest.raises(DecryptionError):
        envelope.open_(aead.generate_key(), env, b"ctx")


def test_every_byte_flip_is_detected():
    key = aead.generate_key()
    raw = bytearray(b64d(envelope.seal(key, b"top secret value", b"ctx")))
    for i in range(len(raw)):
        tampered = bytearray(raw)
        tampered[i] ^= 0x01
        with pytest.raises((DecryptionError, MalformedInput, UnsupportedVersion)):
            envelope.open_(key, b64e(bytes(tampered)), b"ctx")


def test_unknown_version_and_alg_rejected():
    key = aead.generate_key()
    raw = bytearray(b64d(envelope.seal(key, b"x", b"ctx")))
    for idx in (2, 3):
        bad = bytearray(raw)
        bad[idx] = 0x7F
        with pytest.raises(UnsupportedVersion):
            envelope.open_(key, b64e(bytes(bad)), b"ctx")


def test_truncated_and_garbage_rejected():
    key = aead.generate_key()
    for junk in ["", "AAAA", b64e(b"DP\x01\x01" + b"\x00" * 10), "not base64!!"]:
        with pytest.raises((MalformedInput, DecryptionError)):
            envelope.open_(key, junk, b"ctx")


def test_header_reports_current_version():
    env = envelope.seal(aead.generate_key(), b"x", b"ctx")
    h = envelope.header_of(env)
    assert (h.version, h.alg) == (envelope.CURRENT_VERSION, envelope.CURRENT_ALG)


def test_base64_is_strict():
    assert b64d(b64e(b"\x00\xff")) == b"\x00\xff"
    with pytest.raises(MalformedInput):
        b64d("AP8=")  # padding
    with pytest.raises(MalformedInput):
        b64d("AP9")  # non-canonical trailing bits


@given(st.lists(st.text(max_size=8), min_size=1, max_size=4), st.lists(st.text(max_size=8), min_size=1, max_size=4))
def test_context_encoding_is_injective(a, b):
    if a != b:
        assert encode_context(*a) != encode_context(*b)


def test_context_no_concatenation_ambiguity():
    assert encode_context("ab", "c") != encode_context("a", "bc")
