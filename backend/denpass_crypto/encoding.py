"""Strict, unambiguous encodings shared by every module.

* base64url without padding for transport (JSON-safe, URL-safe).
* Length-prefixed context encoding for AEAD associated data, so that
  ("ab", "c") and ("a", "bc") can never produce the same bytes.
"""

from __future__ import annotations

import base64
import binascii
import struct

from .errors import MalformedInput

CONTEXT_DOMAIN = b"denpass.ctx.v1"


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise MalformedInput("expected base64url string")
    if "=" in text:
        raise MalformedInput("padding is not permitted")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise MalformedInput("invalid base64url") from exc
    # Reject non-canonical encodings (e.g. trailing bits set) so each value has
    # exactly one textual representation.
    if b64e(raw) != text:
        raise MalformedInput("non-canonical base64url")
    return raw


def encode_context(*parts: str | bytes) -> bytes:
    """Canonical, injective encoding of a tuple of context fields.

    Used as AEAD associated data to bind a ciphertext to *where* it belongs
    (purpose, account id, vault id, item id ...). A ciphertext moved to a
    different slot by a malicious server will fail authentication.
    """
    if not parts:
        raise ValueError("context must contain at least a purpose label")
    out = bytearray(CONTEXT_DOMAIN)
    out += struct.pack(">I", len(parts))
    for part in parts:
        raw = part.encode("utf-8") if isinstance(part, str) else bytes(part)
        out += struct.pack(">I", len(raw))
        out += raw
    return bytes(out)
