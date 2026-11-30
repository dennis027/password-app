"""Public-key primitives: X25519 (encryption to a recipient) and Ed25519 (signatures).

Every account (and later every device and organization) owns two key pairs:

* an X25519 key pair, so other users can encrypt vault keys *to* it, and
* an Ed25519 key pair, so recipients can verify *who* sent a key.

Signcrypted envelope ("DS" format), base64url-encoded::

    "DS" | ver 0x01 | alg 0x01 | eph_pk (32) | nonce (24) | ct||tag | sig (64)

    shared = X25519(eph_sk, recipient_pk)              (all-zero output rejected)
    key    = HKDF-SHA256(shared, salt = eph_pk || recipient_pk, info = "denpass/v1/seal")
    aad    = header || eph_pk || recipient_pk || sender_vk || context
    sig    = Ed25519_sign(sender_sk, aad || nonce || ct)

Why sign as well as encrypt: an anonymous sealed box only proves that *someone*
encrypted to you. A malicious server could swap in its own vault key and get
the recipient to store secrets under a key the server knows. With a sender
signature, the recipient accepts a shared key only from a sender whose public
key it already trusts (see ``fingerprint``).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from nacl import bindings as _sodium
from nacl.exceptions import BadSignatureError
from nacl.public import PrivateKey
from nacl.signing import SigningKey, VerifyKey

from . import aead
from .encoding import b64d, b64e
from .errors import DecryptionError, MalformedInput, SignatureError, UnsupportedVersion
from .kdf import hkdf

PUBLIC_KEY_BYTES = 32
SIG_BYTES = 64
SEAL_MAGIC = b"DS"
SEAL_V1 = 0x01
SEAL_ALG_X25519_XCHACHA_ED25519 = 0x01
_SEAL_HEADER = SEAL_MAGIC + bytes([SEAL_V1, SEAL_ALG_X25519_XCHACHA_ED25519])
_INFO_SEAL = b"denpass/v1/seal"
_FP_DOMAIN = b"denpass/v1/fingerprint"


@dataclass(frozen=True)
class PublicIdentity:
    """The public half of an identity. Safe to store on and serve from the server."""

    encryption_key: bytes  # X25519
    verify_key: bytes  # Ed25519

    def to_dict(self) -> dict:
        return {"encryption_key": b64e(self.encryption_key), "verify_key": b64e(self.verify_key)}

    @classmethod
    def from_dict(cls, data: dict) -> "PublicIdentity":
        enc, ver = b64d(data["encryption_key"]), b64d(data["verify_key"])
        if len(enc) != PUBLIC_KEY_BYTES or len(ver) != PUBLIC_KEY_BYTES:
            raise MalformedInput("public keys must be 32 bytes")
        return cls(enc, ver)

    def fingerprint(self) -> str:
        """Human-comparable fingerprint (160 bits, 10 groups of 4 hex digits).

        Users compare this out of band (or via QR) when trusting a new device or
        sharing with a new contact. It defeats server-side key substitution."""
        digest = hashlib.sha256(_FP_DOMAIN + self.encryption_key + self.verify_key).hexdigest()[:40]
        return " ".join(digest[i : i + 4] for i in range(0, 40, 4))


@dataclass(frozen=True)
class Identity:
    """Private key material. Lives only in client memory, or wrapped under the account key."""

    encryption_sk: PrivateKey
    signing_sk: SigningKey

    @classmethod
    def generate(cls) -> "Identity":
        return cls(PrivateKey.generate(), SigningKey.generate())

    @property
    def public(self) -> PublicIdentity:
        return PublicIdentity(bytes(self.encryption_sk.public_key), bytes(self.signing_sk.verify_key))

    def to_secret_bytes(self) -> bytes:
        return bytes(self.encryption_sk) + bytes(self.signing_sk)

    @classmethod
    def from_secret_bytes(cls, raw: bytes) -> "Identity":
        if len(raw) != 64:
            raise MalformedInput("identity secret must be 64 bytes")
        return cls(PrivateKey(raw[:32]), SigningKey(raw[32:]))

    def sign(self, message: bytes) -> bytes:
        return self.signing_sk.sign(message).signature


def verify(verify_key: bytes, message: bytes, signature: bytes) -> None:
    try:
        VerifyKey(verify_key).verify(message, signature)
    except (BadSignatureError, ValueError, TypeError) as exc:
        raise SignatureError("signature verification failed") from exc


def _ecdh(sk: bytes, pk: bytes) -> bytes:
    if len(pk) != PUBLIC_KEY_BYTES:
        raise MalformedInput("X25519 public key must be 32 bytes")
    try:
        shared = _sodium.crypto_scalarmult(sk, pk)
    except Exception as exc:  # libsodium refuses low-order points
        raise DecryptionError("invalid public key") from exc
    if hmac.compare_digest(shared, bytes(32)):
        raise DecryptionError("invalid public key")
    return shared


def seal_for(
    plaintext: bytes, recipient: PublicIdentity, sender: Identity, context: bytes, *, _ephemeral: PrivateKey | None = None
) -> str:
    eph = _ephemeral or PrivateKey.generate()
    eph_pk = bytes(eph.public_key)
    shared = _ecdh(bytes(eph), recipient.encryption_key)
    key = hkdf(shared, salt=eph_pk + recipient.encryption_key, info=_INFO_SEAL)
    sender_vk = bytes(sender.signing_sk.verify_key)
    aad = _SEAL_HEADER + eph_pk + recipient.encryption_key + sender_vk + context
    nonce, ct = aead.encrypt(key, plaintext, aad)
    sig = sender.sign(aad + nonce + ct)
    return b64e(_SEAL_HEADER + eph_pk + nonce + ct + sig)


def open_from(envelope: str, recipient: Identity, expected_sender: PublicIdentity, context: bytes) -> bytes:
    raw = b64d(envelope)
    min_len = 4 + PUBLIC_KEY_BYTES + aead.NONCE_BYTES + aead.TAG_BYTES + SIG_BYTES
    if len(raw) < min_len:
        raise MalformedInput("sealed envelope too short")
    if raw[:2] != SEAL_MAGIC:
        raise MalformedInput("not a DenPass sealed envelope")
    if raw[:4] != _SEAL_HEADER:
        raise UnsupportedVersion("sealed envelope version not supported")
    eph_pk = raw[4:36]
    nonce = raw[36 : 36 + aead.NONCE_BYTES]
    ct = raw[36 + aead.NONCE_BYTES : -SIG_BYTES]
    sig = raw[-SIG_BYTES:]
    recipient_pk = bytes(recipient.encryption_sk.public_key)
    aad = _SEAL_HEADER + eph_pk + recipient_pk + expected_sender.verify_key + context
    # Verify the signature first: an unauthenticated sender is rejected before decryption.
    verify(expected_sender.verify_key, aad + nonce + ct, sig)
    shared = _ecdh(bytes(recipient.encryption_sk), eph_pk)
    key = hkdf(shared, salt=eph_pk + recipient_pk, info=_INFO_SEAL)
    return aead.decrypt(key, nonce, ct, aad)
