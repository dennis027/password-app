/** "DP" v1 envelope: XChaCha20-Poly1305 with authenticated header + context. See docs/CRYPTOGRAPHY.md §4. */
import { sodium } from "./sodium";
import { b64d, b64e, concat } from "./encoding";
import { DecryptionError, MalformedInput, UnsupportedVersion } from "./errors";

const HEADER = new Uint8Array([0x44, 0x50, 0x01, 0x01]);
export const NONCE_BYTES = 24;
const TAG = 16;

export function seal(key: Uint8Array, plaintext: Uint8Array, context: Uint8Array, nonce?: Uint8Array): string {
  if (key.length !== 32) throw new MalformedInput("key must be 32 bytes");
  const s = sodium();
  const n = nonce ?? s.randombytes_buf(NONCE_BYTES);
  const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, concat(HEADER, context), null, n, key);
  return b64e(concat(HEADER, n, ct));
}

export function sealBytes(key: Uint8Array, plaintext: Uint8Array, context: Uint8Array): Uint8Array {
  return b64d(seal(key, plaintext, context));
}

export function openBytes(key: Uint8Array, raw: Uint8Array, context: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new MalformedInput("key must be 32 bytes");
  if (raw.length < 4 + NONCE_BYTES + TAG) throw new MalformedInput("envelope too short");
  if (raw[0] !== 0x44 || raw[1] !== 0x50) throw new MalformedInput("not a DenPass envelope");
  if (raw[2] !== 0x01 || raw[3] !== 0x01) throw new UnsupportedVersion("unsupported envelope version");
  try {
    return sodium().crypto_aead_xchacha20poly1305_ietf_decrypt(
      null, raw.subarray(4 + NONCE_BYTES), concat(HEADER, context), raw.subarray(4, 4 + NONCE_BYTES), key,
    );
  } catch {
    throw new DecryptionError("authentication failed");
  }
}

export function open(key: Uint8Array, envelope: string, context: Uint8Array): Uint8Array {
  return openBytes(key, b64d(envelope), context);
}
