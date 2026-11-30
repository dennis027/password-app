import { MalformedInput } from "./errors";

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });
export const utf8 = (s: string): Uint8Array => enc.encode(s);
export const fromUtf8 = (b: Uint8Array): string => dec.decode(b);

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const REV = new Map([...B64].map((c, i) => [c, i]));

export function b64e(data: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < data.length; i += 3) {
    const n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63];
  }
  const rem = data.length - i;
  if (rem === 1) {
    const n = data[i] << 16;
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
  } else if (rem === 2) {
    const n = (data[i] << 16) | (data[i + 1] << 8);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63];
  }
  return out;
}

/** Strict, canonical base64url (no padding, no stray bits) to match the Python core. */
export function b64d(text: string): Uint8Array {
  if (typeof text !== "string" || text.includes("=") || text.length % 4 === 1) throw new MalformedInput("invalid base64url");
  const out = new Uint8Array(Math.floor((text.length * 3) / 4));
  let o = 0, buf = 0, bits = 0;
  for (const ch of text) {
    const v = REV.get(ch);
    if (v === undefined) throw new MalformedInput("invalid base64url");
    buf = (buf << 6) | v; bits += 6;
    if (bits >= 8) { bits -= 8; out[o++] = (buf >> bits) & 0xff; }
  }
  if (bits > 0 && (buf & ((1 << bits) - 1)) !== 0) throw new MalformedInput("non-canonical base64url");
  return out.subarray(0, o);
}

export const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export function unhex(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

const u32 = (n: number) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);

/** Injective context encoding (identical to denpass_crypto.encoding.encode_context). */
export function encodeContext(...parts: (string | Uint8Array)[]): Uint8Array {
  if (!parts.length) throw new Error("context needs a purpose");
  const chunks: Uint8Array[] = [utf8("denpass.ctx.v1"), u32(parts.length)];
  for (const p of parts) {
    const raw = typeof p === "string" ? utf8(p) : p;
    chunks.push(u32(raw.length), raw);
  }
  return concat(...chunks);
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
