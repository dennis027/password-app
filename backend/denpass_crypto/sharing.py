"""Zero-knowledge share links ("send a secret to someone without an account").

URL shape::

    https://app.example/s/<share_id>#<link_secret>

The fragment after ``#`` is never sent to the server by browsers, so the
server stores only ciphertext. Optionally the sender also sets a password,
communicated out of band; then the decryption key needs *both* secrets::

    k_pw   = Argon2id(password, salt)                       (only if password-protected)
    k      = HKDF(link_secret || k_pw, info="denpass/v1/share/key")
    access = HKDF(link_secret || k_pw, info="denpass/v1/share/access")

The server stores ``SHA-256(access)``. A viewer must present ``access`` before
the server releases the ciphertext, so the server can enforce expiry,
one-time views, and a guess limit on the password without being able to
decrypt anything. A database dump alone does not allow offline password
guessing, because each guess also needs the 256-bit ``link_secret``, which the
server never sees.

Honesty note: expiry and one-time access are *policy enforced by the server*,
not cryptographic guarantees. A recipient who has already viewed a secret can
copy it.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from . import envelope, rng
from .encoding import b64d, b64e, encode_context
from .errors import MalformedInput
from .kdf import KdfParams, derive_master_key, hkdf

LINK_SECRET_BYTES = 32
_INFO_KEY = b"denpass/v1/share/key"
_INFO_ACCESS = b"denpass/v1/share/access"


def _ctx(share_id: str) -> bytes:
    return encode_context("link-share", share_id)


@dataclass(frozen=True)
class LinkShare:
    share_id: str
    ciphertext: str
    access_verifier: bytes  # SHA-256(access token): stored server-side
    kdf_params: KdfParams | None  # present only when password-protected

    def to_server_dict(self) -> dict:
        return {
            "share_id": self.share_id,
            "ciphertext": self.ciphertext,
            "access_verifier": b64e(self.access_verifier),
            "kdf_params": self.kdf_params.to_dict() if self.kdf_params else None,
        }


def _derive(link_secret: bytes, password: str | None, params: KdfParams | None) -> tuple[bytes, bytes]:
    if len(link_secret) != LINK_SECRET_BYTES:
        raise MalformedInput("link secret must be 32 bytes")
    ikm = link_secret
    if password is not None:
        if params is None:
            raise MalformedInput("password-protected share requires KDF parameters")
        ikm = link_secret + derive_master_key(password, params)
    return hkdf(ikm, None, _INFO_KEY), hkdf(ikm, None, _INFO_ACCESS)


def create_link_share(share_id: str, secret: bytes, password: str | None = None) -> tuple[LinkShare, str]:
    """Return (server record, URL fragment). The fragment must only go into the link."""
    link_secret = rng.random_bytes(LINK_SECRET_BYTES)
    params = KdfParams.generate() if password is not None else None
    key, access = _derive(link_secret, password, params)
    ct = envelope.seal(key, secret, _ctx(share_id))
    return LinkShare(share_id, ct, hashlib.sha256(access).digest(), params), b64e(link_secret)


def access_token(fragment: str, password: str | None = None, params: KdfParams | None = None) -> bytes:
    """Recipient step 1: compute the token to present to the server."""
    return _derive(b64d(fragment), password, params)[1]


def open_link_share(share_id: str, ciphertext: str, fragment: str, password: str | None = None, params: KdfParams | None = None) -> bytes:
    """Recipient step 2: decrypt the ciphertext the server released."""
    key, _ = _derive(b64d(fragment), password, params)
    return envelope.open_(key, ciphertext, _ctx(share_id))


def server_check_access(stored_verifier: bytes, presented_token: bytes) -> bool:
    """Server side: constant-time check of a presented access token."""
    return hmac.compare_digest(stored_verifier, hashlib.sha256(presented_token).digest())
