/** Per-browser device identity: a NON-EXTRACTABLE ECDSA P-256 key kept in IndexedDB.
 * JavaScript can use it to sign but can never read the private key bytes. */
import { b64e, utf8 } from "./crypto/encoding";
import { idbGet, idbSet, idbDel } from "./idb";

const KEY = "device-key";

async function getOrCreate(): Promise<CryptoKeyPair> {
  const existing = await idbGet<CryptoKeyPair>(KEY);
  if (existing) return existing;
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  await idbSet(KEY, kp);
  return kp;
}

export async function devicePublicKey(): Promise<string> {
  const kp = await getOrCreate();
  return b64e(new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey)));
}

export async function deviceSign(message: string): Promise<string> {
  const kp = await getOrCreate();
  return b64e(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, utf8(message).slice().buffer)));
}

/** After a device is revoked its key is blocked server-side; a fresh key re-registers as a new device. */
export const resetDeviceKey = () => idbDel(KEY);

export const loginMessage = (challenge: string, email: string) => `denpass/v1/device-login|${challenge}|${email.trim().toLowerCase()}`;
export const refreshMessage = (sessionId: string, ts: number) => `denpass/v1/device-refresh|${sessionId}|${ts}`;

export function describeDevice() {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? (/Brave/.test(ua) ? "Brave" : "Chrome") : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Mac OS X/.test(ua) ? "macOS" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Linux/.test(ua) ? "Linux" : "Unknown";
  return { name: `${browser} on ${os}`, os, browser };
}
