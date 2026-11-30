import { deviceSign, refreshMessage } from "./device";

/** API origin. Empty = same origin (dev proxy / nginx). Set VITE_API_URL when the SPA is hosted elsewhere (GitHub Pages). */
export const API_BASE = (import.meta.env.VITE_API_URL ?? "").replace(/\/+$/, "");
// Cross-origin: the refresh cookie only travels (and is only stored) with credentials: "include".
const CREDENTIALS: RequestCredentials = API_BASE ? "include" : "same-origin";

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public body: Record<string, unknown> = {}) { super(message); }
}

let accessToken: string | null = null;
let refreshing: Promise<boolean> | null = null;
const SESSION_KEY = "dp.session";

export const setAccess = (token: string | null, sessionId?: string | null) => {
  accessToken = token;
  try {
    if (sessionId) localStorage.setItem(SESSION_KEY, sessionId);
    if (sessionId === null) localStorage.removeItem(SESSION_KEY);
  } catch { /* storage unavailable: session won't survive reload */ }
};
export const getAccess = () => accessToken;
export const storedSessionId = () => { try { return localStorage.getItem(SESSION_KEY); } catch { return null; } };

/** Rotate tokens: httpOnly refresh cookie + fresh device-key signature. */
export function refresh(): Promise<boolean> {
  refreshing ??= (async () => {
    const sid = storedSessionId();
    if (!sid) return false;
    const ts = Math.floor(Date.now() / 1000);
    const r = await fetch(`${API_BASE}/api/auth/refresh`, {
      method: "POST", credentials: CREDENTIALS,
      headers: { "Content-Type": "application/json", "X-DenPass-Client": "1" },
      body: JSON.stringify({ session_id: sid, ts, signature: await deviceSign(refreshMessage(sid, ts)) }),
    });
    if (!r.ok) { setAccess(null, r.status === 401 ? null : undefined); return false; }
    const j = await r.json();
    setAccess(j.access_token, j.session_id);
    return true;
  })().finally(() => { refreshing = null; });
  return refreshing;
}

export async function api<T = any>(method: string, path: string, body?: unknown, opts: { auth?: boolean; raw?: boolean; retry?: boolean } = {}): Promise<T> {
  const { auth = true, raw = false, retry = true } = opts;
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (auth && accessToken) headers.Authorization = `Bearer ${accessToken}`;
  const r = await fetch(API_BASE + path, { method, headers, credentials: CREDENTIALS, body: body === undefined ? undefined : JSON.stringify(body) });
  if (r.status === 401 && auth && retry && (await refresh())) return api(method, path, body, { ...opts, retry: false });
  if (r.status === 204) return undefined as T;
  if (!r.ok) {
    let j: any = {};
    try { j = await r.json(); } catch { /* non-JSON error */ }
    throw new ApiError(r.status, j.error ?? "error", j.detail ?? `Request failed (${r.status})`, j);
  }
  if (raw) return new Uint8Array(await r.arrayBuffer()) as T;
  return (r.headers.get("Content-Type") ?? "").includes("json") ? r.json() : (r.text() as T);
}

export const errorMessage = (e: unknown) =>
  e instanceof ApiError ? e.message : e instanceof TypeError ? "Network error — check your connection." : e instanceof Error ? e.message : String(e);
