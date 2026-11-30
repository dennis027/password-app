/** RFC 6238 TOTP for credentials that store an authenticator seed (computed locally). */
import { hmac } from "@noble/hashes/hmac.js";
import { sha1 } from "@noble/hashes/legacy.js";

function base32(s: string): Uint8Array {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = s.toUpperCase().replace(/[\s=-]/g, "");
  const out: number[] = [];
  let buf = 0, bits = 0;
  for (const ch of clean) {
    const v = A.indexOf(ch);
    if (v < 0) throw new Error("invalid TOTP secret");
    buf = (buf << 5) | v; bits += 5;
    if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); }
  }
  return new Uint8Array(out);
}

export function parseTotp(input: string): string {
  if (input.startsWith("otpauth://")) return new URL(input).searchParams.get("secret") ?? "";
  return input;
}

export function totpCode(secret: string, now = Date.now(), step = 30, digits = 6): { code: string; remaining: number } {
  const counter = Math.floor(now / 1000 / step);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, BigInt(counter));
  const h = hmac(sha1, base32(parseTotp(secret)), msg);
  const o = h[h.length - 1] & 15;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return { code: String(bin % 10 ** digits).padStart(digits, "0"), remaining: step - (Math.floor(now / 1000) % step) };
}
