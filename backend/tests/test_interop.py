"""The frozen interop artifacts must keep opening with the current Python implementation."""

import json
import pathlib

from denpass_crypto import keys, sharing, vault
from denpass_crypto.asymmetric import Identity, PublicIdentity, open_from
from denpass_crypto.encoding import b64d, encode_context
from denpass_crypto.kdf import KdfParams

V = json.loads((pathlib.Path(__file__).parent / "vectors" / "interop-v1.json").read_text())


def test_account_unlock_and_recovery():
    a = V["account"]
    acct = keys.unlock_with_password(a["account_id"], a["password"], KdfParams.from_dict(a["kdf_params"]),
                                     a["wrapped_account_key"], a["wrapped_identity"])
    assert acct.account_key.hex() == a["account_key_hex"]
    assert acct.public.fingerprint() == a["fingerprint"]
    rec = keys.recover_account(a["account_id"], a["recovery_key"], a["recovery_wrapped_account_key"], a["wrapped_identity"],
                               "x" * 12, memory_kib=19456, iterations=2)
    assert rec.account.account_key.hex() == a["account_key_hex"]


def test_vault_item_seal_link():
    vk = bytes.fromhex(V["vault"]["vault_key_hex"])
    vid = V["vault"]["vault_id"]
    assert vault.decrypt_vault_name(vk, vid, V["vault"]["name_ciphertext"]) == V["vault"]["name"]
    it = V["item"]
    assert vault.decrypt_item(vk, vid, vault.EncryptedItem(it["item_id"], it["wrapped_item_key"], it["ciphertext"])) == it["data"]
    s = V["seal"]
    out = open_from(s["sealed"], Identity.from_secret_bytes(bytes.fromhex(s["recipient_secret_hex"])),
                    PublicIdentity.from_dict(s["sender_public"]), encode_context(*s["context_parts"]))
    assert out.hex() == s["plaintext_hex"]
    l = V["link"]
    params = KdfParams.from_dict(l["kdf_params"])
    token = sharing.access_token(l["fragment"], l["password"], params)
    assert sharing.server_check_access(b64d(l["access_verifier"]), token)
    assert sharing.open_link_share(l["share_id"], l["ciphertext"], l["fragment"], l["password"], params).decode() == l["plaintext_utf8"]
