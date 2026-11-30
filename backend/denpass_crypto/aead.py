"""Authenticated encryption: XChaCha20-Poly1305 (IETF) via libsodium.

Why XChaCha20-Poly1305 rather than AES-256-GCM:

* 192-bit nonces can be generated randomly for every message with negligible
  collision probability, so there is no nonce counter state to keep in sync
  across many devices.
* Constant-time in software on every platform; it does not depend on AES-NI.
* The same primitive is available in the browser via libsodium.js, so web,
  extension, and Python clients share one implementation.

Raw keys are never accepted from callers without a length check.
"""

from __future__ import annotations

from nacl import bindings as _sodium
from nacl.exceptions import CryptoError as _NaclCryptoError

from . import rng
from .errors import DecryptionError, MalformedInput

KEY_BYTES = _sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES  # 32
NONCE_BYTES = _sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES  # 24
TAG_BYTES = _sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES  # 16


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
        raise MalformedInput("AEAD key must be exactly 32 bytes")


def generate_key() -> bytes:
    return rng.random_bytes(KEY_BYTES)


def encrypt(key: bytes, plaintext: bytes, aad: bytes, *, _nonce: bytes | None = None) -> tuple[bytes, bytes]:
    """Return (nonce, ciphertext||tag).

    ``_nonce`` exists only so deterministic known-answer tests can be produced.
    Production code must never pass it.
    """
    _check_key(key)
    nonce = _nonce if _nonce is not None else rng.random_bytes(NONCE_BYTES)
    if len(nonce) != NONCE_BYTES:
        raise MalformedInput("nonce must be 24 bytes")
    ct = _sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(bytes(plaintext), bytes(aad), nonce, bytes(key))
    return nonce, ct


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    _check_key(key)
    if len(nonce) != NONCE_BYTES or len(ciphertext) < TAG_BYTES:
        raise DecryptionError("authentication failed")
    try:
        return _sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(bytes(ciphertext), bytes(aad), nonce, bytes(key))
    except _NaclCryptoError as exc:
        raise DecryptionError("authentication failed") from exc
