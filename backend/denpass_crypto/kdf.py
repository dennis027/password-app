"""Key derivation: Argon2id for passwords, HKDF-SHA256 for key separation.

Master password flow (client side only)::

    master_password --NFC--> Argon2id(salt, m, t, p) --> master_key (32 B, never leaves RAM)
    master_key --HKDF-Expand("denpass/v1/auth")--> auth_key   (sent to server as a login proof)
    master_key --HKDF-Expand("denpass/v1/kek")---> kek        (wraps the account key, never sent)

The server only ever sees ``auth_key``. Because HKDF outputs with distinct
``info`` labels are computationally independent, learning ``auth_key`` gives
no information about ``kek``. That separation is what makes the scheme
zero-knowledge: authenticating to the server and decrypting the vault use
different keys.

Parameter floor: KDF parameters are stored server-side and handed back to the
client at login. A malicious or compromised server could therefore try to hand
out *weak* parameters so that the next ``auth_key`` it receives is cheap to
brute-force. Clients defend against that by refusing anything below
``MIN_*`` (and above ``MAX_*``, which would be a client-side DoS).
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from . import rng
from .encoding import b64d, b64e
from .errors import MalformedInput, UnsupportedVersion, WeakParameters

KDF_ARGON2ID_V1 = "argon2id-v1"

SALT_BYTES = 16
MASTER_KEY_BYTES = 32

# Defaults: 64 MiB, 3 passes, 1 lane.
# p=1 because libsodium's crypto_pwhash (which the browser client uses) only
# supports a single lane; every client must derive identical keys.
DEFAULT_MEMORY_KIB = 64 * 1024
DEFAULT_ITERATIONS = 3
DEFAULT_PARALLELISM = 1

# Floor = OWASP Password Storage Cheat Sheet minimum (19 MiB, t=2, p=1).
MIN_MEMORY_KIB = 19 * 1024
MIN_ITERATIONS = 2
# Ceiling protects low-end devices from a server-induced DoS.
MAX_MEMORY_KIB = 1024 * 1024
MAX_ITERATIONS = 10
MAX_PARALLELISM = 1

MIN_PASSWORD_CHARS = 12

# HKDF "info" labels. Each label is a distinct key domain and must never be reused.
INFO_AUTH = b"denpass/v1/auth"
INFO_KEK = b"denpass/v1/kek"
INFO_RECOVERY_AUTH = b"denpass/v1/recovery/auth"
INFO_RECOVERY_KEK = b"denpass/v1/recovery/kek"


@dataclass(frozen=True)
class KdfParams:
    salt: bytes
    memory_kib: int = DEFAULT_MEMORY_KIB
    iterations: int = DEFAULT_ITERATIONS
    parallelism: int = DEFAULT_PARALLELISM
    algorithm: str = field(default=KDF_ARGON2ID_V1)

    @classmethod
    def generate(cls, **overrides) -> "KdfParams":
        params = cls(salt=rng.random_bytes(SALT_BYTES), **overrides)
        params.validate()
        return params

    def validate(self) -> None:
        if self.algorithm != KDF_ARGON2ID_V1:
            raise UnsupportedVersion(f"unsupported KDF {self.algorithm!r}")
        if len(self.salt) != SALT_BYTES:
            raise MalformedInput("salt must be 16 bytes")
        if self.memory_kib < MIN_MEMORY_KIB or self.iterations < MIN_ITERATIONS:
            raise WeakParameters("Argon2id parameters below the enforced security floor")
        if self.memory_kib > MAX_MEMORY_KIB or self.iterations > MAX_ITERATIONS:
            raise WeakParameters("Argon2id parameters exceed the client safety ceiling")
        if self.parallelism != MAX_PARALLELISM:
            raise WeakParameters("only parallelism=1 is interoperable across clients")

    def to_dict(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "salt": b64e(self.salt),
            "memory_kib": self.memory_kib,
            "iterations": self.iterations,
            "parallelism": self.parallelism,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "KdfParams":
        try:
            params = cls(
                salt=b64d(data["salt"]),
                memory_kib=int(data["memory_kib"]),
                iterations=int(data["iterations"]),
                parallelism=int(data["parallelism"]),
                algorithm=str(data["algorithm"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise MalformedInput("invalid KDF parameter object") from exc
        params.validate()
        return params


def normalize_password(password: str) -> bytes:
    """NFC-normalize (RFC 8265 OpaqueString) so the same password typed on
    different OSes/keyboards derives the same key."""
    if not isinstance(password, str):
        raise TypeError("password must be str")
    normalized = unicodedata.normalize("NFC", password)
    if len(normalized) < MIN_PASSWORD_CHARS:
        raise WeakParameters(f"master password must be at least {MIN_PASSWORD_CHARS} characters")
    return normalized.encode("utf-8")


def derive_master_key(password: str, params: KdfParams) -> bytes:
    params.validate()
    return hash_secret_raw(
        secret=normalize_password(password),
        salt=params.salt,
        time_cost=params.iterations,
        memory_cost=params.memory_kib,
        parallelism=params.parallelism,
        hash_len=MASTER_KEY_BYTES,
        type=Type.ID,
    )


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-Expand only: for inputs that are already uniformly random keys."""
    if len(prk) < 32:
        raise MalformedInput("PRK must be at least 32 bytes")
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(bytes(prk))


def hkdf(ikm: bytes, salt: bytes | None, info: bytes, length: int = 32) -> bytes:
    """Full HKDF (extract + expand): for non-uniform inputs such as ECDH outputs."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(bytes(ikm))
