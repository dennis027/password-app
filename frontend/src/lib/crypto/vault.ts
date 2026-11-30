/** Vault / item / attachment encryption (mirrors denpass_crypto.vault). */
import { sodium } from "./sodium";
import * as env from "./envelope";
import { b64e, encodeContext, fromUtf8, utf8 } from "./encoding";
import { DecryptionError, MalformedInput } from "./errors";
import { Identity, PublicIdentity, openFrom, sealFor } from "./asymmetric";
import type { UnlockedAccount } from "./keys";

export const PAD_BLOCK = 128;
export const ctx = {
  vaultKey: (accountId: string, vaultId: string) => encodeContext("vault-key", accountId, vaultId),
  vaultKeyShare: (vaultId: string, recipientId: string) => encodeContext("vault-key-share", vaultId, recipientId),
  vaultName: (vaultId: string) => encodeContext("vault-name", vaultId),
  itemKey: (vaultId: string, itemId: string) => encodeContext("item-key", vaultId, itemId),
  itemData: (vaultId: string, itemId: string) => encodeContext("item-data", vaultId, itemId),
  itemShare: (itemId: string, recipientId: string) => encodeContext("item-key-share", itemId, recipientId),
  attKey: (itemId: string, attId: string) => encodeContext("attachment-key", itemId, attId),
  attData: (itemId: string, attId: string) => encodeContext("attachment-data", itemId, attId),
  attMeta: (itemId: string, attId: string) => encodeContext("attachment-meta", itemId, attId),
  emergency: (grantorId: string, granteeId: string) => encodeContext("emergency-access", grantorId, granteeId),
  export: (exportId: string) => encodeContext("export", exportId),
  linkLabel: (accountId: string, linkId: string) => encodeContext("link-label", accountId, linkId),
};

export const newKey = () => sodium().randombytes_buf(32);
export const wrapVaultKey = (a: UnlockedAccount, vid: string, vk: Uint8Array) => env.seal(a.accountKey, vk, ctx.vaultKey(a.accountId, vid));
export const unwrapVaultKey = (a: UnlockedAccount, vid: string, w: string) => env.open(a.accountKey, w, ctx.vaultKey(a.accountId, vid));
export const shareVaultKey = (vk: Uint8Array, vid: string, sender: Identity, recipientId: string, recipient: PublicIdentity) =>
  sealFor(vk, recipient, sender, ctx.vaultKeyShare(vid, recipientId));
export function acceptVaultKey(sealed: string, vid: string, me: UnlockedAccount, sender: PublicIdentity): Uint8Array {
  const k = openFrom(sealed, me.identity, sender, ctx.vaultKeyShare(vid, me.accountId));
  if (k.length !== 32) throw new DecryptionError("invalid vault key");
  return k;
}
export const encryptVaultName = (vk: Uint8Array, vid: string, name: string) => env.seal(vk, utf8(name), ctx.vaultName(vid));
export const decryptVaultName = (vk: Uint8Array, vid: string, ct: string) => fromUtf8(env.open(vk, ct, ctx.vaultName(vid)));

export interface EncryptedItem { id: string; wrapped_item_key: string; ciphertext: string }

function encodePayload(data: unknown): Uint8Array { return sodium().pad(utf8(JSON.stringify(data)), PAD_BLOCK); }
function decodePayload(padded: Uint8Array): Record<string, unknown> {
  let raw: Uint8Array;
  try { raw = sodium().unpad(padded, PAD_BLOCK); } catch { throw new MalformedInput("bad padding"); }
  const v = JSON.parse(fromUtf8(raw));
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new MalformedInput("item payload must be an object");
  return v;
}

export function encryptItem(vk: Uint8Array, vid: string, id: string, data: unknown, itemKey?: Uint8Array): EncryptedItem & { itemKey: Uint8Array } {
  const ik = itemKey ?? newKey();
  return { id, itemKey: ik, wrapped_item_key: env.seal(vk, ik, ctx.itemKey(vid, id)), ciphertext: env.seal(ik, encodePayload(data), ctx.itemData(vid, id)) };
}
export const unwrapItemKey = (vk: Uint8Array, vid: string, it: EncryptedItem) => env.open(vk, it.wrapped_item_key, ctx.itemKey(vid, it.id));
export const decryptItemWithKey = (ik: Uint8Array, vid: string, it: EncryptedItem) => decodePayload(env.open(ik, it.ciphertext, ctx.itemData(vid, it.id)));
export const decryptItem = (vk: Uint8Array, vid: string, it: EncryptedItem) => decryptItemWithKey(unwrapItemKey(vk, vid, it), vid, it);

export const shareItemKey = (ik: Uint8Array, itemId: string, sender: Identity, recipientId: string, recipient: PublicIdentity) =>
  sealFor(ik, recipient, sender, ctx.itemShare(itemId, recipientId));
export const acceptItemKey = (sealed: string, itemId: string, me: UnlockedAccount, sender: PublicIdentity) =>
  openFrom(sealed, me.identity, sender, ctx.itemShare(itemId, me.accountId));

export function encryptAttachment(ik: Uint8Array, itemId: string, attId: string, data: Uint8Array, meta: { name: string; type: string; size: number }) {
  const fk = newKey();
  return {
    wrapped_key: env.seal(ik, fk, ctx.attKey(itemId, attId)),
    metadata_ciphertext: env.seal(fk, utf8(JSON.stringify(meta)), ctx.attMeta(itemId, attId)),
    data: b64e(env.sealBytes(fk, data, ctx.attData(itemId, attId))),
  };
}
export function decryptAttachmentMeta(ik: Uint8Array, itemId: string, attId: string, wrapped: string, metaCt: string) {
  const fk = env.open(ik, wrapped, ctx.attKey(itemId, attId));
  return { fileKey: fk, meta: JSON.parse(fromUtf8(env.open(fk, metaCt, ctx.attMeta(itemId, attId)))) as { name: string; type: string; size: number } };
}
export const decryptAttachmentData = (fk: Uint8Array, itemId: string, attId: string, blob: Uint8Array) => env.openBytes(fk, blob, ctx.attData(itemId, attId));

export const sealEmergencyKey = (a: UnlockedAccount, granteeId: string, grantee: PublicIdentity) => sealFor(a.accountKey, grantee, a.identity, ctx.emergency(a.accountId, granteeId));
export const openEmergencyKey = (sealed: string, grantorId: string, me: UnlockedAccount, grantor: PublicIdentity) => openFrom(sealed, me.identity, grantor, ctx.emergency(grantorId, me.accountId));
