"""Vault and item encryption (envelope encryption).

* Each vault has a random 256-bit **vault key**. A personal vault's key is
  wrapped under the owner's account key; a shared or organization vault's key is
  signcrypted to each member's X25519 key (``share_vault_key``).
* Each item has its own random **item key**, wrapped under the vault key. Moving
  an item, or sharing just that item, means re-wrapping 32 bytes instead of
  re-encrypting the payload.
* *Everything* about an item is in the encrypted payload: type, name, URL,
  username, password, notes, custom fields, tags. The server sees opaque ids,
  timestamps, and ciphertext sizes.
* Plaintext is padded (ISO/IEC 7816-4, 128-byte blocks) before encryption so the
  ciphertext length does not reveal, for example, a password's exact length.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from nacl import bindings as _sodium

from . import envelope, rng
from .asymmetric import Identity, PublicIdentity, open_from, seal_for
from .encoding import encode_context
from .errors import DecryptionError, MalformedInput
from .keys import UnlockedAccount

VAULT_KEY_BYTES = 32
ITEM_KEY_BYTES = 32
PAD_BLOCK = 128


def ctx_vault_key(account_id: str, vault_id: str) -> bytes:
    return encode_context("vault-key", account_id, vault_id)


def ctx_vault_key_share(vault_id: str, recipient_account_id: str) -> bytes:
    return encode_context("vault-key-share", vault_id, recipient_account_id)


def ctx_item_key(vault_id: str, item_id: str) -> bytes:
    return encode_context("item-key", vault_id, item_id)


def ctx_item_data(vault_id: str, item_id: str) -> bytes:
    return encode_context("item-data", vault_id, item_id)


def new_vault_key() -> bytes:
    return rng.random_bytes(VAULT_KEY_BYTES)


def wrap_vault_key(account: UnlockedAccount, vault_id: str, vault_key: bytes) -> str:
    return envelope.seal(account.account_key, vault_key, ctx_vault_key(account.account_id, vault_id))


def unwrap_vault_key(account: UnlockedAccount, vault_id: str, wrapped: str) -> bytes:
    return envelope.open_(account.account_key, wrapped, ctx_vault_key(account.account_id, vault_id))


def share_vault_key(vault_key: bytes, vault_id: str, sender: Identity, recipient_account_id: str, recipient: PublicIdentity) -> str:
    """Signcrypt a vault key to another account. The caller must have verified
    ``recipient`` (fingerprint / org-signed directory) before calling this."""
    return seal_for(vault_key, recipient, sender, ctx_vault_key_share(vault_id, recipient_account_id))


def accept_vault_key(sealed: str, vault_id: str, recipient: UnlockedAccount, sender: PublicIdentity) -> bytes:
    key = open_from(sealed, recipient.identity, sender, ctx_vault_key_share(vault_id, recipient.account_id))
    if len(key) != VAULT_KEY_BYTES:
        raise DecryptionError("invalid vault key")
    return key


@dataclass(frozen=True)
class EncryptedItem:
    item_id: str
    wrapped_item_key: str
    ciphertext: str

    def to_dict(self) -> dict:
        return {"item_id": self.item_id, "wrapped_item_key": self.wrapped_item_key, "ciphertext": self.ciphertext}


def _encode_payload(data: dict) -> bytes:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _sodium.sodium_pad(raw, PAD_BLOCK)


def _decode_payload(padded: bytes) -> dict:
    try:
        raw = _sodium.sodium_unpad(padded, PAD_BLOCK)
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise MalformedInput("item payload is malformed") from exc
    if not isinstance(data, dict):
        raise MalformedInput("item payload must be an object")
    return data


def encrypt_item(vault_key: bytes, vault_id: str, item_id: str, data: dict, *, item_key: bytes | None = None) -> EncryptedItem:
    """Encrypt an item. Pass the existing ``item_key`` when editing so its wrap is reused."""
    item_key = item_key or rng.random_bytes(ITEM_KEY_BYTES)
    wrapped = envelope.seal(vault_key, item_key, ctx_item_key(vault_id, item_id))
    ct = envelope.seal(item_key, _encode_payload(data), ctx_item_data(vault_id, item_id))
    return EncryptedItem(item_id, wrapped, ct)


def unwrap_item_key(vault_key: bytes, vault_id: str, item: EncryptedItem) -> bytes:
    return envelope.open_(vault_key, item.wrapped_item_key, ctx_item_key(vault_id, item.item_id))


def decrypt_item(vault_key: bytes, vault_id: str, item: EncryptedItem) -> dict:
    item_key = unwrap_item_key(vault_key, vault_id, item)
    return _decode_payload(envelope.open_(item_key, item.ciphertext, ctx_item_data(vault_id, item.item_id)))


def move_item(item: EncryptedItem, src_vault_key: bytes, src_vault_id: str, dst_vault_key: bytes, dst_vault_id: str) -> EncryptedItem:
    """Re-encrypt an item for another vault. The data context includes the vault id,
    so the payload is re-sealed too, not just the item key."""
    data = decrypt_item(src_vault_key, src_vault_id, item)
    return encrypt_item(dst_vault_key, dst_vault_id, item.item_id, data)


# --------------------------------------------------------------------------- additional contexts (v1)

def ctx_vault_name(vault_id: str) -> bytes:
    return encode_context("vault-name", vault_id)


def ctx_item_share(item_id: str, recipient_account_id: str) -> bytes:
    return encode_context("item-key-share", item_id, recipient_account_id)


def ctx_attachment_key(item_id: str, attachment_id: str) -> bytes:
    return encode_context("attachment-key", item_id, attachment_id)


def ctx_attachment_data(item_id: str, attachment_id: str) -> bytes:
    return encode_context("attachment-data", item_id, attachment_id)


def ctx_attachment_meta(item_id: str, attachment_id: str) -> bytes:
    return encode_context("attachment-meta", item_id, attachment_id)


def ctx_emergency(grantor_id: str, grantee_id: str) -> bytes:
    return encode_context("emergency-access", grantor_id, grantee_id)


def encrypt_vault_name(vault_key: bytes, vault_id: str, name: str) -> str:
    return envelope.seal(vault_key, name.encode("utf-8"), ctx_vault_name(vault_id))


def decrypt_vault_name(vault_key: bytes, vault_id: str, ct: str) -> str:
    return envelope.open_(vault_key, ct, ctx_vault_name(vault_id)).decode("utf-8")


def share_item_key(item_key: bytes, item_id: str, sender: Identity, recipient_account_id: str, recipient: PublicIdentity) -> str:
    return seal_for(item_key, recipient, sender, ctx_item_share(item_id, recipient_account_id))


def accept_item_key(sealed: str, item_id: str, recipient: UnlockedAccount, sender: PublicIdentity) -> bytes:
    key = open_from(sealed, recipient.identity, sender, ctx_item_share(item_id, recipient.account_id))
    if len(key) != ITEM_KEY_BYTES:
        raise DecryptionError("invalid item key")
    return key


def decrypt_item_with_key(item_key: bytes, vault_id: str, item: EncryptedItem) -> dict:
    return _decode_payload(envelope.open_(item_key, item.ciphertext, ctx_item_data(vault_id, item.item_id)))


def encrypt_attachment(item_key: bytes, item_id: str, attachment_id: str, data: bytes, metadata: dict) -> tuple[str, str, bytes]:
    """Returns (wrapped file key, encrypted metadata, envelope bytes of the file)."""
    file_key = rng.random_bytes(32)
    wrapped = envelope.seal(item_key, file_key, ctx_attachment_key(item_id, attachment_id))
    meta = envelope.seal(file_key, json.dumps(metadata).encode(), ctx_attachment_meta(item_id, attachment_id))
    from .encoding import b64d

    blob = b64d(envelope.seal(file_key, data, ctx_attachment_data(item_id, attachment_id)))
    return wrapped, meta, blob


def decrypt_attachment(item_key: bytes, item_id: str, attachment_id: str, wrapped: str, meta_ct: str, blob: bytes) -> tuple[dict, bytes]:
    from .encoding import b64e

    file_key = envelope.open_(item_key, wrapped, ctx_attachment_key(item_id, attachment_id))
    meta = json.loads(envelope.open_(file_key, meta_ct, ctx_attachment_meta(item_id, attachment_id)))
    return meta, envelope.open_(file_key, b64e(blob), ctx_attachment_data(item_id, attachment_id))


def seal_emergency_key(account: UnlockedAccount, grantee_id: str, grantee: PublicIdentity) -> str:
    return seal_for(account.account_key, grantee, account.identity, ctx_emergency(account.account_id, grantee_id))


def open_emergency_key(sealed: str, grantor_id: str, grantee: UnlockedAccount, grantor: PublicIdentity) -> bytes:
    return open_from(sealed, grantee.identity, grantor, ctx_emergency(grantor_id, grantee.account_id))
