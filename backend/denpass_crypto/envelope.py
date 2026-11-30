"""Versioned symmetric ciphertext envelope.

Binary layout (then base64url-encoded for transport)::

    +-------+---------+--------+-----------------+------------------------+
    | magic | version | alg id | nonce (24 B)    | ciphertext || tag (16) |
    | "DP"  | 0x01    | 0x01   |                 |                        |
    +-------+---------+--------+-----------------+------------------------+

The 4-byte header is included in the AEAD associated data together with the
caller-supplied context, so:

* the version/algorithm cannot be rewritten without detection (no downgrade);
* a ciphertext produced for one context (e.g. vault A, item 7) cannot be
  replayed into another slot (vault B, item 9) by a malicious server.

Only algorithms in ``_ALLOWED`` are accepted on decryption. New algorithms are
added by registering a new id; old envelopes keep decrypting, and clients
re-encrypt opportunistically (see docs/CRYPTOGRAPHY.md, "Crypto agility").
"""

from __future__ import annotations

from dataclasses import dataclass

from . import aead
from .encoding import b64d, b64e
from .errors import MalformedInput, UnsupportedVersion

MAGIC = b"DP"
FORMAT_V1 = 0x01
ALG_XCHACHA20_POLY1305 = 0x01

CURRENT_VERSION = FORMAT_V1
CURRENT_ALG = ALG_XCHACHA20_POLY1305

_ALLOWED = {(FORMAT_V1, ALG_XCHACHA20_POLY1305)}
_HEADER_LEN = 4


@dataclass(frozen=True)
class EnvelopeHeader:
    version: int
    alg: int

    def to_bytes(self) -> bytes:
        return MAGIC + bytes([self.version, self.alg])


def _parse(raw: bytes) -> tuple[EnvelopeHeader, bytes, bytes]:
    if len(raw) < _HEADER_LEN + aead.NONCE_BYTES + aead.TAG_BYTES:
        raise MalformedInput("envelope too short")
    if raw[:2] != MAGIC:
        raise MalformedInput("not a DenPass envelope")
    header = EnvelopeHeader(raw[2], raw[3])
    if (header.version, header.alg) not in _ALLOWED:
        raise UnsupportedVersion(f"envelope version={header.version} alg={header.alg} not supported")
    nonce = raw[_HEADER_LEN : _HEADER_LEN + aead.NONCE_BYTES]
    ct = raw[_HEADER_LEN + aead.NONCE_BYTES :]
    return header, nonce, ct


def seal(key: bytes, plaintext: bytes, context: bytes, *, _nonce: bytes | None = None) -> str:
    """Encrypt ``plaintext`` under ``key`` bound to ``context``. Returns base64url text."""
    header = EnvelopeHeader(CURRENT_VERSION, CURRENT_ALG).to_bytes()
    nonce, ct = aead.encrypt(key, plaintext, header + context, _nonce=_nonce)
    return b64e(header + nonce + ct)


def open_(key: bytes, envelope: str, context: bytes) -> bytes:
    """Decrypt an envelope produced by :func:`seal`. Raises DecryptionError on any mismatch."""
    raw = b64d(envelope)
    header, nonce, ct = _parse(raw)
    return aead.decrypt(key, nonce, ct, header.to_bytes() + context)


def header_of(envelope: str) -> EnvelopeHeader:
    """Inspect version/alg without decrypting (used to decide whether to re-encrypt)."""
    header, _, _ = _parse(b64d(envelope))
    return header
