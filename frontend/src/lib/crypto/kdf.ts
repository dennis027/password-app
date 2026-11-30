import { expand, hkdf as nobleHkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { sodium } from "./sodium";
import { b64d, b64e, utf8 } from "./encoding";
import { MalformedInput, UnsupportedVersion, WeakParameters } from "./errors";

export const MIN_MEMORY_KIB = 19 * 1024, MIN_ITERATIONS = 2;
export const MAX_MEMORY_KIB = 1024 * 1024, MAX_ITERATIONS = 10;
export const DEFAULT_MEMORY_KIB = 64 * 1024, DEFAULT_ITERATIONS = 3;
export const MIN_PASSWORD_CHARS = 12;

export const INFO = {
  auth: utf8("denpass/v1/auth"),
  kek: utf8("denpass/v1/kek"),
  recoveryAuth: utf8("denpass/v1/recovery/auth"),
  recoveryKek: utf8("denpass/v1/recovery/kek"),
};

export interface KdfParamsJSON { algorithm: string; salt: string; memory_kib: number; iterations: number; parallelism: number }

export class KdfParams {
  constructor(public salt: Uint8Array, public memoryKib = DEFAULT_MEMORY_KIB, public iterations = DEFAULT_ITERATIONS, public parallelism = 1, public algorithm = "argon2id-v1") {}

  static generate(o: { memoryKib?: number; iterations?: number } = {}): KdfParams {
    const p = new KdfParams(sodium().randombytes_buf(16), o.memoryKib ?? DEFAULT_MEMORY_KIB, o.iterations ?? DEFAULT_ITERATIONS);
    p.validate();
    return p;
  }

  /** Client-side floor/ceiling: a malicious server cannot downgrade Argon2id. */
  validate(): void {
    if (this.algorithm !== "argon2id-v1") throw new UnsupportedVersion("unsupported KDF");
    if (this.salt.length !== 16) throw new MalformedInput("salt must be 16 bytes");
    if (this.memoryKib < MIN_MEMORY_KIB || this.iterations < MIN_ITERATIONS) throw new WeakParameters("KDF parameters below the security floor");
    if (this.memoryKib > MAX_MEMORY_KIB || this.iterations > MAX_ITERATIONS) throw new WeakParameters("KDF parameters exceed the safety ceiling");
    if (this.parallelism !== 1) throw new WeakParameters("parallelism must be 1");
  }

  toJSON(): KdfParamsJSON {
    return { algorithm: this.algorithm, salt: b64e(this.salt), memory_kib: this.memoryKib, iterations: this.iterations, parallelism: this.parallelism };
  }

  static fromJSON(d: KdfParamsJSON): KdfParams {
    const p = new KdfParams(b64d(d.salt), Number(d.memory_kib), Number(d.iterations), Number(d.parallelism), String(d.algorithm));
    p.validate();
    return p;
  }
}

export function normalizePassword(pw: string): Uint8Array {
  const n = pw.normalize("NFC");
  if ([...n].length < MIN_PASSWORD_CHARS) throw new WeakParameters(`master password must be at least ${MIN_PASSWORD_CHARS} characters`);
  return utf8(n);
}

export function deriveMasterKey(password: string, p: KdfParams): Uint8Array {
  p.validate();
  const s = sodium();
  return s.crypto_pwhash(32, normalizePassword(password), p.salt, p.iterations, p.memoryKib * 1024, s.crypto_pwhash_ALG_ARGON2ID13);
}

export const hkdfExpand = (prk: Uint8Array, info: Uint8Array, length = 32) => expand(sha256, prk, info, length);
export const hkdf = (ikm: Uint8Array, salt: Uint8Array | undefined, info: Uint8Array, length = 32) => nobleHkdf(sha256, ikm, salt, info, length);
