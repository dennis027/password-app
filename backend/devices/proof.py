"""Device proof-of-possession.

Each client generates a non-extractable ECDSA P-256 key (WebCrypto in browsers). The
server stores the public key and requires a fresh signature on every login and every
token refresh. A stolen refresh cookie is useless without the device key."""

from __future__ import annotations

import hashlib
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from core.redis_client import r
from denpass_crypto.encoding import b64d
from denpass_crypto.errors import CryptoError

MAX_CLOCK_SKEW = 120


def load_public_key(spki_b64: str) -> tuple[bytes, ec.EllipticCurvePublicKey]:
    try:
        der = b64d(spki_b64)
        key = serialization.load_der_public_key(der)
    except (CryptoError, ValueError) as exc:
        raise ValueError("invalid device public key") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("device key must be ECDSA P-256")
    return der, key


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def verify(der: bytes, message: str, signature_b64: str) -> bool:
    """Verify a WebCrypto (IEEE P1363 r||s) or DER ECDSA-SHA256 signature."""
    try:
        sig = b64d(signature_b64)
        key = serialization.load_der_public_key(der)
        if len(sig) == 64:
            sig = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        key.verify(sig, message.encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, CryptoError, ValueError):
        return False


from denpass_crypto.device import login_message, refresh_message  # noqa: E402,F401  (single source of truth)


def verify_fresh(der: bytes, session_id: str, ts: int, signature_b64: str) -> bool:
    if abs(int(time.time()) - int(ts)) > MAX_CLOCK_SKEW:
        return False
    if not verify(der, refresh_message(session_id, ts), signature_b64):
        return False
    # one-time use: replaying an observed signature within the window is refused
    return bool(r().set(f"devsig:{hashlib.sha256(signature_b64.encode()).hexdigest()}", "1", nx=True, ex=2 * MAX_CLOCK_SKEW + 10))
