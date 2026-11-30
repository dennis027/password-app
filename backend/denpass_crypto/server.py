"""Server-side helpers. The server never handles master passwords or vault keys.

What the server stores per account:

* ``auth_verifier = HMAC-SHA256(pepper, auth_key)``. ``auth_key`` is a 256-bit
  HKDF output, so it cannot be brute-forced directly; a slow hash would add CPU
  cost (and a DoS lever) without adding security. The pepper is kept outside
  the database (environment or secret manager), so a database dump alone is not
  an oracle for guessing the master password via the auth path.
* The wrapped account key and KDF parameters. **Residual risk:** whoever obtains
  these can mount an offline guessing attack against the master password, at
  one Argon2id evaluation per guess. Every zero-knowledge password manager
  has this property. It is bounded by master password strength and Argon2id
  cost, both enforced client-side.

Anti-enumeration: ``prelogin`` must answer identically for unknown accounts,
so the server returns deterministic fake KDF parameters derived from the
email address and the pepper.
"""

from __future__ import annotations

import hmac
import hashlib

from .kdf import DEFAULT_ITERATIONS, DEFAULT_MEMORY_KIB, SALT_BYTES, KdfParams

MIN_PEPPER_BYTES = 32


def _check_pepper(pepper: bytes) -> None:
    if len(pepper) < MIN_PEPPER_BYTES:
        raise ValueError("server pepper must be at least 32 bytes of random data")


def auth_verifier(pepper: bytes, auth_key: bytes) -> bytes:
    _check_pepper(pepper)
    if len(auth_key) != 32:
        raise ValueError("auth key must be 32 bytes")
    return hmac.new(pepper, b"denpass/v1/auth-verifier" + auth_key, hashlib.sha256).digest()


def check_auth(pepper: bytes, stored_verifier: bytes, presented_auth_key: bytes) -> bool:
    if len(presented_auth_key) != 32:
        return False
    return hmac.compare_digest(stored_verifier, auth_verifier(pepper, presented_auth_key))


def normalize_email(email: str) -> str:
    return email.strip().lower()


def decoy_kdf_params(pepper: bytes, email: str) -> KdfParams:
    """Stable, plausible KDF params for an email with no account (prevents enumeration)."""
    _check_pepper(pepper)
    salt = hmac.new(pepper, b"denpass/v1/decoy-salt" + normalize_email(email).encode(), hashlib.sha256).digest()[:SALT_BYTES]
    return KdfParams(salt=salt, memory_kib=DEFAULT_MEMORY_KIB, iterations=DEFAULT_ITERATIONS)
