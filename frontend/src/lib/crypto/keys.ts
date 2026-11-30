/** Account key hierarchy (mirrors denpass_crypto.keys). */
import { sha256 } from "@noble/hashes/sha2.js";
import { sodium } from "./sodium";
import * as env from "./envelope";
import { b64e, constantTimeEqual, encodeContext, utf8 } from "./encoding";
import { DecryptionError, InvalidMasterPassword, InvalidRecoveryKey } from "./errors";
import { Identity, PublicIdentity, type PublicIdentityJSON } from "./asymmetric";
import { INFO, KdfParams, deriveMasterKey, hkdfExpand } from "./kdf";

export const ctxAccountKey = (accountId: string, slot: "master" | "recovery") => encodeContext("account-key", accountId, slot);
export const ctxIdentity = (accountId: string) => encodeContext("identity", accountId);

export interface LoginSecrets { authKey: Uint8Array; kek: Uint8Array }
export interface UnlockedAccount { accountId: string; accountKey: Uint8Array; identity: Identity }

export function deriveLoginSecrets(password: string, params: KdfParams): LoginSecrets {
  const mk = deriveMasterKey(password, params);
  try { return { authKey: hkdfExpand(mk, INFO.auth), kek: hkdfExpand(mk, INFO.kek) }; } finally { sodium().memzero(mk); }
}

export interface MasterMaterial { kdf_params: ReturnType<KdfParams["toJSON"]>; auth_key: string; wrapped_account_key: string }
export interface RecoveryMaterial { wrapped_account_key: string; auth_key: string }

export function masterMaterial(accountId: string, accountKey: Uint8Array, password: string, kdf?: { memoryKib?: number; iterations?: number }): MasterMaterial {
  const params = KdfParams.generate(kdf);
  const s = deriveLoginSecrets(password, params);
  return { kdf_params: params.toJSON(), auth_key: b64e(s.authKey), wrapped_account_key: env.seal(s.kek, accountKey, ctxAccountKey(accountId, "master")) };
}

// ---------------------------------------------------------------- recovery key (base32 + 2-byte checksum)
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32encode(d: Uint8Array): string {
  let out = "", buf = 0, bits = 0;
  for (const x of d) { buf = (buf << 8) | x; bits += 8; while (bits >= 5) { bits -= 5; out += B32[(buf >> bits) & 31]; } }
  if (bits) out += B32[(buf << (5 - bits)) & 31];
  return out;
}
function b32decode(t: string): Uint8Array {
  const out: number[] = [];
  let buf = 0, bits = 0;
  for (const ch of t) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new InvalidRecoveryKey("recovery key is not valid");
    buf = (buf << 5) | v; bits += 5;
    if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); }
  }
  return new Uint8Array(out);
}
const checksum = (secret: Uint8Array) => sha256(new Uint8Array([...utf8("denpass/v1/recovery-checksum"), ...secret])).slice(0, 2);

export function formatRecoveryKey(secret: Uint8Array): string {
  const body = b32encode(new Uint8Array([...secret, ...checksum(secret)]));
  return "DPRK-" + body.match(/.{1,5}/g)!.join("-");
}
export function parseRecoveryKey(text: string): Uint8Array {
  let c = text.toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (c.startsWith("DPRK")) c = c.slice(4);
  c = c.replace(/0/g, "O").replace(/1/g, "I");
  const raw = b32decode(c);
  if (raw.length !== 34) throw new InvalidRecoveryKey("recovery key has the wrong length");
  const secret = raw.slice(0, 32);
  if (!constantTimeEqual(raw.slice(32), checksum(secret))) throw new InvalidRecoveryKey("recovery key checksum mismatch (typo?)");
  return secret;
}
export const recoveryAuthKey = (rk: string) => hkdfExpand(parseRecoveryKey(rk), INFO.recoveryAuth);

function recoveryMaterial(accountId: string, accountKey: Uint8Array): { material: RecoveryMaterial; recoveryKey: string } {
  const secret = sodium().randombytes_buf(32);
  const wrapped = env.seal(hkdfExpand(secret, INFO.recoveryKek), accountKey, ctxAccountKey(accountId, "recovery"));
  return { material: { wrapped_account_key: wrapped, auth_key: b64e(hkdfExpand(secret, INFO.recoveryAuth)) }, recoveryKey: formatRecoveryKey(secret) };
}

// ---------------------------------------------------------------- lifecycle
export interface Registration {
  account_id: string; master: MasterMaterial; recovery: RecoveryMaterial; public_identity: PublicIdentityJSON; wrapped_identity: string;
}

export function createAccount(password: string, kdf?: { memoryKib?: number; iterations?: number }, existingAccountId?: string) {
  const accountId = existingAccountId ?? crypto.randomUUID();
  const accountKey = sodium().randombytes_buf(32);
  const identity = Identity.generate();
  const master = masterMaterial(accountId, accountKey, password, kdf);
  const { material, recoveryKey } = recoveryMaterial(accountId, accountKey);
  const payload: Registration = {
    account_id: accountId, master, recovery: material, public_identity: identity.public.toJSON(),
    wrapped_identity: env.seal(accountKey, identity.toSecretBytes(), ctxIdentity(accountId)),
  };
  return { payload, account: { accountId, accountKey, identity } as UnlockedAccount, recoveryKey };
}

export function unlock(accountId: string, s: LoginSecrets, wrappedAccountKey: string, wrappedIdentity: string, expectedPublic?: PublicIdentity): UnlockedAccount {
  let accountKey: Uint8Array;
  try { accountKey = env.open(s.kek, wrappedAccountKey, ctxAccountKey(accountId, "master")); } catch { throw new InvalidMasterPassword("master password is incorrect"); }
  const identity = Identity.fromSecretBytes(env.open(accountKey, wrappedIdentity, ctxIdentity(accountId)));
  if (expectedPublic && !identity.public.equals(expectedPublic)) throw new DecryptionError("public identity mismatch");
  return { accountId, accountKey, identity };
}

export const changeMasterPassword = (a: UnlockedAccount, pw: string, kdf?: { memoryKib?: number; iterations?: number }) => masterMaterial(a.accountId, a.accountKey, pw, kdf);

export function recoverAccount(accountId: string, recoveryKey: string, recoveryWrapped: string, wrappedIdentity: string, newPassword: string) {
  const secret = parseRecoveryKey(recoveryKey);
  let accountKey: Uint8Array;
  try { accountKey = env.open(hkdfExpand(secret, INFO.recoveryKek), recoveryWrapped, ctxAccountKey(accountId, "recovery")); } catch { throw new InvalidRecoveryKey("recovery key does not match this account"); }
  const identity = Identity.fromSecretBytes(env.open(accountKey, wrappedIdentity, ctxIdentity(accountId)));
  const master = masterMaterial(accountId, accountKey, newPassword);
  const { material, recoveryKey: newKey } = recoveryMaterial(accountId, accountKey);
  return { account: { accountId, accountKey, identity } as UnlockedAccount, master, recovery: material, newRecoveryKey: newKey };
}

/** New account key; re-wrap identity + own vault keys; new recovery key. */
export function rotateAccountKey(a: UnlockedAccount, password: string, vaultKeys: Record<string, Uint8Array>, wrapVault: (acct: UnlockedAccount, vid: string, vk: Uint8Array) => string) {
  const accountKey = sodium().randombytes_buf(32);
  const next: UnlockedAccount = { accountId: a.accountId, accountKey, identity: a.identity };
  const master = masterMaterial(a.accountId, accountKey, password);
  const { material, recoveryKey } = recoveryMaterial(a.accountId, accountKey);
  const rewrapped = Object.fromEntries(Object.entries(vaultKeys).map(([vid, vk]) => [vid, wrapVault(next, vid, vk)]));
  return { account: next, master, recovery: material, recoveryKey, wrappedIdentity: env.seal(accountKey, a.identity.toSecretBytes(), ctxIdentity(a.accountId)), vaultKeys: rewrapped };
}
