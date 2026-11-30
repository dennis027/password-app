"""Generate deterministic cross-implementation test vectors for DenPass crypto v1.

The TypeScript client (Phase 10) must reproduce every value byte-for-byte.
Regenerating is only legitimate when the wire format version changes.

    docker compose run --rm crypto-tests python scripts/gen_vectors.py > tests/vectors/crypto-v1.json
"""

import json
import sys

sys.path.insert(0, ".")

from denpass_crypto import envelope, kdf, keys  # noqa: E402
from denpass_crypto.encoding import b64e, encode_context  # noqa: E402


def build() -> dict:
    params = kdf.KdfParams(salt=bytes(range(16)), memory_kib=kdf.MIN_MEMORY_KIB, iterations=kdf.MIN_ITERATIONS)
    password = "Tr0ub4dor & correct horse"
    secrets_ = keys.derive_login_secrets(password, params)
    master_key = kdf.derive_master_key(password, params)
    ctx = encode_context("item-data", "vault-00000000", "item-00000001")
    key = bytes(range(0x20, 0x40))
    nonce = bytes(range(0x50, 0x68))
    recovery_secret = bytes(range(0xA0, 0xC0))
    return {
        "format": "denpass-crypto-vectors",
        "version": 1,
        "kdf": {
            "password": password,
            "params": params.to_dict(),
            "master_key_hex": master_key.hex(),
            "auth_key_hex": secrets_.auth_key.hex(),
            "kek_hex": secrets_.kek.hex(),
        },
        "context": {"parts": ["item-data", "vault-00000000", "item-00000001"], "encoded_hex": ctx.hex()},
        "envelope": {
            "key_hex": key.hex(),
            "nonce_hex": nonce.hex(),
            "context_hex": ctx.hex(),
            "plaintext_utf8": '{"password":"hunter2"}',
            "envelope_b64url": envelope.seal(key, b'{"password":"hunter2"}', ctx, _nonce=nonce),
        },
        "recovery_key": {"secret_hex": recovery_secret.hex(), "formatted": keys.format_recovery_key(recovery_secret)},
        "base64url_sample": {"bytes_hex": "00ff10", "text": b64e(bytes.fromhex("00ff10"))},
    }


if __name__ == "__main__":
    json.dump(build(), sys.stdout, indent=2)
    sys.stdout.write("\n")
