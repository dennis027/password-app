/** Cross-implementation tests: the TypeScript client must reproduce the Python reference
 * byte-for-byte (crypto-v1.json) and open artifacts it produced (interop-v1.json). */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { initSodium } from "./sodium";
import { b64d, b64e, encodeContext, fromUtf8, hex, unhex, utf8 } from "./encoding";
import * as env from "./envelope";
import { KdfParams, deriveMasterKey, hkdf } from "./kdf";
import * as keys from "./keys";
import * as vault from "./vault";
import * as sharing from "./sharing";
import { Identity, PublicIdentity, openFrom, sealFor } from "./asymmetric";
import { DecryptionError, SignatureError, WeakParameters } from "./errors";
import { generatePassphrase, generatePassword, DEFAULT_POLICY, wordlist } from "./generator";
import { totpCode } from "./totp";

const DIR = process.env.VECTORS_DIR ?? join(__dirname, "../../../../backend/tests/vectors");
const V = JSON.parse(readFileSync(join(DIR, "crypto-v1.json"), "utf8"));
const I = JSON.parse(readFileSync(join(DIR, "interop-v1.json"), "utf8"));

beforeAll(initSodium);

describe("frozen known-answer vectors (crypto-v1)", () => {
  it("Argon2id + HKDF key separation", () => {
    const p = KdfParams.fromJSON(V.kdf.params);
    expect(hex(deriveMasterKey(V.kdf.password, p))).toBe(V.kdf.master_key_hex);
    const s = keys.deriveLoginSecrets(V.kdf.password, p);
    expect(hex(s.authKey)).toBe(V.kdf.auth_key_hex);
    expect(hex(s.kek)).toBe(V.kdf.kek_hex);
  });
  it("context encoding", () => expect(hex(encodeContext(...V.context.parts))).toBe(V.context.encoded_hex));
  it("envelope with fixed nonce is byte-identical", () => {
    const e = V.envelope;
    expect(env.seal(unhex(e.key_hex), utf8(e.plaintext_utf8), unhex(e.context_hex), unhex(e.nonce_hex))).toBe(e.envelope_b64url);
  });
  it("recovery key formatting", () => expect(keys.formatRecoveryKey(unhex(V.recovery_key.secret_hex))).toBe(V.recovery_key.formatted));
  it("base64url", () => expect(b64e(unhex(V.base64url_sample.bytes_hex))).toBe(V.base64url_sample.text));
  it("HKDF RFC 5869 TC1", () => {
    const okm = hkdf(new Uint8Array(22).fill(0x0b), unhex("000102030405060708090a0b0c"), unhex("f0f1f2f3f4f5f6f7f8f9"), 42);
    expect(hex(okm)).toBe("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
  });
});

describe("opens artifacts produced by the Python client (interop-v1)", () => {
  it("unlocks the account and matches the fingerprint", () => {
    const a = I.account;
    const acct = keys.unlock(a.account_id, keys.deriveLoginSecrets(a.password, KdfParams.fromJSON(a.kdf_params)), a.wrapped_account_key, a.wrapped_identity, PublicIdentity.fromJSON(a.public_identity));
    expect(hex(acct.accountKey)).toBe(a.account_key_hex);
    expect(acct.identity.public.fingerprint()).toBe(a.fingerprint);
    expect(hex(vault.unwrapVaultKey(acct, I.vault.vault_id, I.vault.wrapped_for_account))).toBe(I.vault.vault_key_hex);
  });
  it("recovers with the recovery key", () => {
    const a = I.account;
    expect(hex(keys.recoverAccount(a.account_id, a.recovery_key, a.recovery_wrapped_account_key, a.wrapped_identity, "x".repeat(12)).account.accountKey)).toBe(a.account_key_hex);
  });
  it("decrypts vault name and item", () => {
    const vk = unhex(I.vault.vault_key_hex);
    expect(vault.decryptVaultName(vk, I.vault.vault_id, I.vault.name_ciphertext)).toBe(I.vault.name);
    expect(vault.decryptItem(vk, I.vault.vault_id, { id: I.item.item_id, wrapped_item_key: I.item.wrapped_item_key, ciphertext: I.item.ciphertext })).toEqual(I.item.data);
  });
  it("opens a signcrypted share and rejects the wrong sender", () => {
    const s = I.seal;
    const recipient = Identity.fromSecretBytes(unhex(s.recipient_secret_hex));
    const ctx = encodeContext(...s.context_parts);
    expect(hex(openFrom(s.sealed, recipient, PublicIdentity.fromJSON(s.sender_public), ctx))).toBe(s.plaintext_hex);
    expect(() => openFrom(s.sealed, recipient, Identity.generate().public, ctx)).toThrow(SignatureError);
  });
  it("opens a password-protected link share", () => {
    const l = I.link;
    const p = KdfParams.fromJSON(l.kdf_params);
    expect(b64e(new Uint8Array(require("node:crypto").createHash("sha256").update(sharing.accessToken(l.fragment, l.password, p)).digest()))).toBe(l.access_verifier);
    expect(fromUtf8(sharing.openLinkShare(l.share_id, l.ciphertext, l.fragment, l.password, p))).toBe(l.plaintext_utf8);
  });
});

describe("TypeScript-side properties", () => {
  it("context binding and tamper detection", () => {
    const k = vault.newKey();
    const e = env.seal(k, utf8("secret"), encodeContext("item-data", "v", "1"));
    expect(() => env.open(k, e, encodeContext("item-data", "v", "2"))).toThrow(DecryptionError);
    const raw = b64d(e); raw[raw.length - 1] ^= 1;
    expect(() => env.open(k, b64e(raw), encodeContext("item-data", "v", "1"))).toThrow(DecryptionError);
  });
  it("rejects server-supplied weak KDF params", () => {
    expect(() => KdfParams.fromJSON({ ...V.kdf.params, memory_kib: 1024 })).toThrow(WeakParameters);
  });
  it("full account lifecycle in TS", () => {
    const { payload, account, recoveryKey } = keys.createAccount("a long master password", { memoryKib: 19456, iterations: 2 });
    const s = keys.deriveLoginSecrets("a long master password", KdfParams.fromJSON(payload.master.kdf_params));
    expect(keys.unlock(payload.account_id, s, payload.master.wrapped_account_key, payload.wrapped_identity).accountKey).toEqual(account.accountKey);
    expect(keys.parseRecoveryKey(recoveryKey.toLowerCase())).toHaveLength(32);
  });
  it("seal/open roundtrip in TS", () => {
    const a = Identity.generate(), b = Identity.generate();
    const sealed = sealFor(utf8("k"), b.public, a, encodeContext("x"));
    expect(fromUtf8(openFrom(sealed, b, a.public, encodeContext("x")))).toBe("k");
  });
  it("generators", () => {
    const g = generatePassword({ ...DEFAULT_POLICY, length: 32, minDigits: 4 });
    expect(g.value).toHaveLength(32);
    expect(g.value.replace(/\D/g, "").length).toBeGreaterThanOrEqual(4);
    expect(wordlist()).toHaveLength(7776);
    expect(generatePassphrase(6).entropy).toBeCloseTo(6 * Math.log2(7776));
  });
  it("TOTP RFC 6238 SHA-1 vector", () => {
    // RFC 6238 Appendix B, T=59s, secret "12345678901234567890" (base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ), 8 digits -> 94287082
    expect(totpCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59_000, 30, 8).code).toBe("94287082");
  });
});

describe("import/export", async () => {
  const ie = await import("../importExport");
  it("encrypted export roundtrip and wrong password", () => {
    const items = [{ type: "login", name: "A", password: "x" }];
    const f = ie.encryptExport(items, "an export password!");
    expect(ie.decryptExport(f, "an export password!")).toEqual(items);
    expect(() => ie.decryptExport(f, "the wrong password!")).toThrow();
  });
  it("CSV with quotes, commas and newlines", () => {
    const rows = ie.importCsv('name,url,username,password,notes\n"Bank, Inc",https://b.example,al,"p""w",\"line1\nline2\"\n');
    expect(rows[0]).toMatchObject({ name: "Bank, Inc", password: 'p"w', notes: "line1\nline2", urls: ["https://b.example"] });
  });
});
