/** Zero-knowledge link shares (mirrors denpass_crypto.sharing). */
import { sha256 } from "@noble/hashes/sha2.js";
import { sodium } from "./sodium";
import * as env from "./envelope";
import { b64d, b64e, concat, encodeContext, utf8 } from "./encoding";
import { KdfParams, deriveMasterKey, hkdf } from "./kdf";
import { MalformedInput } from "./errors";

const ctx = (id: string) => encodeContext("link-share", id);

function derive(secret: Uint8Array, password: string | null, params: KdfParams | null) {
  if (secret.length !== 32) throw new MalformedInput("link secret must be 32 bytes");
  let ikm = secret;
  if (password !== null) {
    if (!params) throw new MalformedInput("password-protected share needs KDF params");
    ikm = concat(secret, deriveMasterKey(password, params));
  }
  return { key: hkdf(ikm, undefined, utf8("denpass/v1/share/key")), access: hkdf(ikm, undefined, utf8("denpass/v1/share/access")) };
}

export function createLinkShare(shareId: string, secret: Uint8Array, password: string | null) {
  const linkSecret = sodium().randombytes_buf(32);
  const params = password !== null ? KdfParams.generate() : null;
  const { key, access } = derive(linkSecret, password, params);
  return {
    server: { id: shareId, ciphertext: env.seal(key, secret, ctx(shareId)), access_verifier: b64e(sha256(access)), kdf_params: params ? params.toJSON() : null },
    fragment: b64e(linkSecret),
  };
}
export const accessToken = (fragment: string, password: string | null, params: KdfParams | null) => derive(b64d(fragment), password, params).access;
export const openLinkShare = (shareId: string, ct: string, fragment: string, password: string | null, params: KdfParams | null) =>
  env.open(derive(b64d(fragment), password, params).key, ct, ctx(shareId));
