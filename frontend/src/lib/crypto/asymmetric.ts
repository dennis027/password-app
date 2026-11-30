/** X25519 + Ed25519 identities and the signcrypted "DS" envelope (mirrors denpass_crypto.asymmetric). */
import { sha256 } from "@noble/hashes/sha2.js";
import { sodium } from "./sodium";
import { b64d, b64e, concat, constantTimeEqual, hex, utf8 } from "./encoding";
import { DecryptionError, MalformedInput, SignatureError, UnsupportedVersion } from "./errors";
import { hkdf } from "./kdf";

const SEAL_HEADER = new Uint8Array([0x44, 0x53, 0x01, 0x01]);
const INFO_SEAL = utf8("denpass/v1/seal");
const FP_DOMAIN = utf8("denpass/v1/fingerprint");

export interface PublicIdentityJSON { encryption_key: string; verify_key: string }

export class PublicIdentity {
  constructor(public encryptionKey: Uint8Array, public verifyKey: Uint8Array) {
    if (encryptionKey.length !== 32 || verifyKey.length !== 32) throw new MalformedInput("public keys must be 32 bytes");
  }
  static fromJSON(d: PublicIdentityJSON) { return new PublicIdentity(b64d(d.encryption_key), b64d(d.verify_key)); }
  toJSON(): PublicIdentityJSON { return { encryption_key: b64e(this.encryptionKey), verify_key: b64e(this.verifyKey) }; }
  fingerprint(): string {
    const h = hex(sha256(concat(FP_DOMAIN, this.encryptionKey, this.verifyKey))).slice(0, 40);
    return h.match(/.{4}/g)!.join(" ");
  }
  equals(o: PublicIdentity) { return constantTimeEqual(this.encryptionKey, o.encryptionKey) && constantTimeEqual(this.verifyKey, o.verifyKey); }
}

export class Identity {
  constructor(public encSk: Uint8Array, public encPk: Uint8Array, public signSeed: Uint8Array, public signSk: Uint8Array, public signPk: Uint8Array) {}

  static generate(): Identity {
    const s = sodium();
    return Identity.fromSecretBytes(concat(s.randombytes_buf(32), s.randombytes_buf(32)));
  }
  static fromSecretBytes(raw: Uint8Array): Identity {
    if (raw.length !== 64) throw new MalformedInput("identity secret must be 64 bytes");
    const s = sodium();
    const encSk = raw.slice(0, 32), seed = raw.slice(32);
    const kp = s.crypto_sign_seed_keypair(seed);
    return new Identity(encSk, s.crypto_scalarmult_base(encSk), seed, kp.privateKey, kp.publicKey);
  }
  toSecretBytes(): Uint8Array { return concat(this.encSk, this.signSeed); }
  get public(): PublicIdentity { return new PublicIdentity(this.encPk, this.signPk); }
  sign(msg: Uint8Array): Uint8Array { return sodium().crypto_sign_detached(msg, this.signSk); }
  wipe() { const s = sodium(); [this.encSk, this.signSeed, this.signSk].forEach((b) => s.memzero(b)); }
}

function ecdh(sk: Uint8Array, pk: Uint8Array): Uint8Array {
  if (pk.length !== 32) throw new MalformedInput("X25519 public key must be 32 bytes");
  let shared: Uint8Array;
  try { shared = sodium().crypto_scalarmult(sk, pk); } catch { throw new DecryptionError("invalid public key"); }
  if (constantTimeEqual(shared, new Uint8Array(32))) throw new DecryptionError("invalid public key");
  return shared;
}

export function sealFor(plaintext: Uint8Array, recipient: PublicIdentity, sender: Identity, context: Uint8Array): string {
  const s = sodium();
  const eph = s.crypto_box_keypair();
  const ephPk = eph.publicKey;
  const key = hkdf(ecdh(eph.privateKey, recipient.encryptionKey), concat(ephPk, recipient.encryptionKey), INFO_SEAL);
  const aad = concat(SEAL_HEADER, ephPk, recipient.encryptionKey, sender.signPk, context);
  const nonce = s.randombytes_buf(24);
  const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, null, nonce, key);
  const sig = sender.sign(concat(aad, nonce, ct));
  s.memzero(eph.privateKey);
  return b64e(concat(SEAL_HEADER, ephPk, nonce, ct, sig));
}

export function openFrom(envelope: string, recipient: Identity, expectedSender: PublicIdentity, context: Uint8Array): Uint8Array {
  const raw = b64d(envelope);
  if (raw.length < 4 + 32 + 24 + 16 + 64) throw new MalformedInput("sealed envelope too short");
  if (raw[0] !== 0x44 || raw[1] !== 0x53) throw new MalformedInput("not a sealed envelope");
  if (raw[2] !== 1 || raw[3] !== 1) throw new UnsupportedVersion("unsupported sealed envelope");
  const ephPk = raw.subarray(4, 36), nonce = raw.subarray(36, 60), ct = raw.subarray(60, raw.length - 64), sig = raw.subarray(raw.length - 64);
  const aad = concat(SEAL_HEADER, ephPk, recipient.encPk, expectedSender.verifyKey, context);
  const s = sodium();
  if (!s.crypto_sign_verify_detached(sig, concat(aad, nonce, ct), expectedSender.verifyKey)) throw new SignatureError("signature verification failed");
  const key = hkdf(ecdh(recipient.encSk, ephPk), concat(ephPk, recipient.encPk), INFO_SEAL);
  try { return s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, aad, nonce, key); } catch { throw new DecryptionError("authentication failed"); }
}
