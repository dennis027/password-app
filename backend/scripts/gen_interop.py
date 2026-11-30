"""Generate frozen *interop* vectors: real (randomized) artifacts produced by the Python
reference implementation that every other client must be able to open.

Run once per format version; the file is committed and both test suites consume it.
    docker compose run --rm --no-deps backend python scripts/gen_interop.py > tests/vectors/interop-v1.json
"""

import json
import sys
import uuid

sys.path.insert(0, ".")

from denpass_crypto import keys, sharing, vault  # noqa: E402
from denpass_crypto.asymmetric import Identity  # noqa: E402
from denpass_crypto.encoding import b64e, encode_context  # noqa: E402

FAST = {"memory_kib": 19456, "iterations": 2}


def build():
    pw = "interop master password ✓"
    payload, acct, rk = keys.create_account(pw, **FAST)
    vid, iid = str(uuid.uuid4()), str(uuid.uuid4())
    vk = vault.new_vault_key()
    data = {"type": "login", "name": "Interop ✓", "username": "u", "password": "p@ss", "urls": ["https://x.example"], "n": 7}
    item = vault.encrypt_item(vk, vid, iid, data)
    sender, recipient = Identity.generate(), Identity.generate()
    ctx_parts = ["vault-key-share", vid, "recipient-account"]
    from denpass_crypto.asymmetric import seal_for

    sealed = seal_for(vk, recipient.public, sender, encode_context(*ctx_parts))
    share_id = str(uuid.uuid4())
    link, frag = sharing.create_link_share(share_id, b"link secret \xe2\x9c\x93", "link password")
    return {
        "format": "denpass-interop", "version": 1,
        "account": {"password": pw, "account_id": payload.account_id, "kdf_params": payload.master.kdf_params.to_dict(),
                    "wrapped_account_key": payload.master.wrapped_account_key, "wrapped_identity": payload.wrapped_identity,
                    "account_key_hex": acct.account_key.hex(), "public_identity": payload.public_identity.to_dict(),
                    "fingerprint": payload.public_identity.fingerprint(),
                    "recovery_key": rk, "recovery_wrapped_account_key": payload.recovery.wrapped_account_key},
        "vault": {"vault_id": vid, "vault_key_hex": vk.hex(), "wrapped_for_account": vault.wrap_vault_key(acct, vid, vk),
                  "name_ciphertext": vault.encrypt_vault_name(vk, vid, "Interop vault"), "name": "Interop vault"},
        "item": {"item_id": iid, "wrapped_item_key": item.wrapped_item_key, "ciphertext": item.ciphertext, "data": data},
        "seal": {"sender_secret_hex": sender.to_secret_bytes().hex(), "recipient_secret_hex": recipient.to_secret_bytes().hex(),
                 "sender_public": sender.public.to_dict(), "context_parts": ctx_parts, "sealed": sealed, "plaintext_hex": vk.hex()},
        "link": {"share_id": share_id, "fragment": frag, "password": "link password",
                 "kdf_params": link.kdf_params.to_dict(), "ciphertext": link.ciphertext,
                 "access_verifier": b64e(link.access_verifier), "plaintext_utf8": "link secret ✓"},
    }


if __name__ == "__main__":
    json.dump(build(), sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
