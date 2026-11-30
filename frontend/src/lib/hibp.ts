/** Breach check via the HIBP Pwned Passwords range API using k-anonymity:
 * only the first 5 hex chars of SHA-1(password) leave the device, with response padding on. */
import { sha1 } from "@noble/hashes/legacy.js";
import { hex, utf8 } from "./crypto/encoding";

const cache = new Map<string, Promise<Map<string, number>>>();

export function hashPrefix(password: string) {
  const h = hex(sha1(utf8(password))).toUpperCase();
  return { prefix: h.slice(0, 5), suffix: h.slice(5) };
}

export async function pwnedCount(password: string, fetcher: typeof fetch = fetch): Promise<number> {
  const { prefix, suffix } = hashPrefix(password);
  if (!cache.has(prefix)) {
    cache.set(prefix, fetcher(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { "Add-Padding": "true" }, referrerPolicy: "no-referrer", credentials: "omit", signal: AbortSignal.timeout(8000) })
      .then((r) => { if (!r.ok) throw new Error("HIBP unavailable"); return r.text(); })
      .then((t) => new Map(t.split("\n").map((l) => l.trim().split(":")).filter((p) => p.length === 2).map(([s, n]) => [s, Number(n)]))));
  }
  try {
    return (await cache.get(prefix)!).get(suffix) ?? 0;
  } catch (e) {
    cache.delete(prefix);
    throw e;
  }
}
