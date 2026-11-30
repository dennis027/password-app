/** CSPRNG password / passphrase generation (crypto.getRandomValues + rejection sampling). */
import wordlistRaw from "./eff_large_wordlist.txt?raw";

export const SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{}~";
const AMBIGUOUS = new Set("Il1O0o`'\"|");

export function randomBelow(n: number): number {
  if (n <= 0 || n > 2 ** 32) throw new Error("bad range");
  const limit = Math.floor(2 ** 32 / n) * n; // reject the biased tail
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}
function shuffle<T>(a: T[]) { for (let i = a.length - 1; i > 0; i--) { const j = randomBelow(i + 1); [a[i], a[j]] = [a[j], a[i]]; } }

export interface PasswordPolicy { length: number; lowercase: boolean; uppercase: boolean; digits: boolean; symbols: boolean; minDigits: number; minSymbols: number; excludeAmbiguous: boolean }
export const DEFAULT_POLICY: PasswordPolicy = { length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, minDigits: 1, minSymbols: 1, excludeAmbiguous: false };

export function generatePassword(p: PasswordPolicy): { value: string; entropy: number } {
  const pools: [string, number][] = [];
  const f = (s: string) => (p.excludeAmbiguous ? [...s].filter((c) => !AMBIGUOUS.has(c)).join("") : s);
  if (p.lowercase) pools.push([f("abcdefghijklmnopqrstuvwxyz"), 1]);
  if (p.uppercase) pools.push([f("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), 1]);
  if (p.digits) pools.push([f("0123456789"), Math.max(1, p.minDigits)]);
  if (p.symbols) pools.push([f(SYMBOLS), Math.max(1, p.minSymbols)]);
  if (!pools.length) throw new Error("enable at least one character set");
  const required = pools.reduce((n, [, m]) => n + m, 0);
  if (p.length < 8 || p.length > 256 || required > p.length) throw new Error("invalid length for this policy");
  const union = [...new Set(pools.map(([s]) => s).join(""))].join("");
  const chars: string[] = [];
  for (const [pool, min] of pools) for (let i = 0; i < min; i++) chars.push(pool[randomBelow(pool.length)]);
  while (chars.length < p.length) chars.push(union[randomBelow(union.length)]);
  shuffle(chars);
  const entropy = pools.reduce((b, [s, m]) => b + m * Math.log2(s.length), 0) + (p.length - required) * Math.log2(union.length);
  return { value: chars.join(""), entropy };
}

let words: string[] | null = null;
export function wordlist(): string[] {
  words ??= wordlistRaw.split("\n").map((w) => w.trim()).filter(Boolean);
  if (words.length !== 7776) throw new Error("wordlist corrupted");
  return words;
}

export function generatePassphrase(n = 6, sep = "-", capitalize = false, number = false): { value: string; entropy: number } {
  if (n < 4 || n > 20) throw new Error("4–20 words");
  const wl = wordlist();
  const chosen = Array.from({ length: n }, () => wl[randomBelow(wl.length)]).map((w) => (capitalize ? w[0].toUpperCase() + w.slice(1) : w));
  let entropy = n * Math.log2(wl.length);
  if (number) { const i = randomBelow(n); chosen[i] += String(randomBelow(10)); entropy += Math.log2(10) + Math.log2(n); }
  return { value: chosen.join(sep), entropy };
}
