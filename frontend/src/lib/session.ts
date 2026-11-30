/**
 * Client session & vault state.
 *
 * Phases: boot → signed-out | locked | unlocked.
 *  - "locked": we may hold a valid server session (refresh cookie + device key) but NO keys.
 *    The master password is needed to derive the KEK locally and unwrap the account key.
 *  - "unlocked": decrypted keys and items live only in memory. lock() drops them and
 *    zeroes the key buffers we own.
 * Offline: the last sync (ciphertext only) and the wrapped-key profile are cached in
 * IndexedDB, so the vault can be unlocked read-only without the network.
 */
import { useRef, useSyncExternalStore } from "react";
import { api, API_BASE, ApiError, getAccess, refresh, setAccess, storedSessionId } from "./api";
import { getPasskey } from "./webauthn";
import { describeDevice, devicePublicKey, deviceSign, loginMessage, resetDeviceKey } from "./device";
import { idbDel, idbGet, idbSet } from "./idb";
import { initSodium, sodium } from "./crypto/sodium";
import { b64d, b64e } from "./crypto/encoding";
import { KdfParams, type KdfParamsJSON } from "./crypto/kdf";
import * as keys from "./crypto/keys";
import * as V from "./crypto/vault";
import { PublicIdentity, type PublicIdentityJSON } from "./crypto/asymmetric";
import type { ItemData } from "./items";

export interface Profile {
  account_id: string; email: string; name: string; kdf_params: KdfParamsJSON; wrapped_account_key: string; wrapped_identity: string;
  public_identity: PublicIdentityJSON; fingerprint: string; settings: Record<string, any>; is_staff: boolean; mfa_enabled: boolean;
  policies?: Policies; session_id?: string; device_id?: string;
}
export interface Policies { require_mfa: boolean; disable_export: boolean; min_generated_length: number; max_vault_timeout_minutes: number | null; sources: string[] }
export interface PublicUser { account_id: string; email: string; name: string; public_identity: PublicIdentityJSON; fingerprint: string }
export interface VaultView { id: string; kind: "personal" | "org"; name: string; orgId: string | null; orgName: string | null; role: string; revision: number; rotationRecommended: boolean; blocked: string | null; key: Uint8Array | null; grantKind: string; sealedBy: PublicUser | null }
export interface Attachment { id: string; wrapped_key: string; metadata_ciphertext: string; size: number; created_at: string }
export interface ItemView { id: string; vaultId: string; revision: number; data: ItemData; itemKey: Uint8Array; deleted: boolean; updatedAt: string; attachments: Attachment[] }
export interface SharedItem { shareId: string; sender: PublicUser; item: ItemView; expiresAt: string | null }

export interface State {
  phase: "boot" | "signed-out" | "locked" | "unlocked";
  profile: Profile | null; account: keys.UnlockedAccount | null; vaults: VaultView[]; items: ItemView[]; shared: SharedItem[];
  policies: Policies | null; offline: boolean; syncing: boolean; lastSync: number | null; decryptErrors: number;
}

let state: State = { phase: "boot", profile: null, account: null, vaults: [], items: [], shared: [], policies: null, offline: false, syncing: false, lastSync: null, decryptErrors: 0 };
const listeners = new Set<() => void>();
const set = (patch: Partial<State>) => { state = { ...state, ...patch }; listeners.forEach((l) => l()); };
export const getState = () => state;
const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };
/** Selector hook. The selected value is cached per state version so derived arrays/objects
 * (e.g. s.items.filter(...)) are referentially stable between renders. */
export function useSession<T>(sel: (s: State) => T): T {
  const cache = useRef<{ s: State | null; v: T }>({ s: null, v: undefined as T });
  return useSyncExternalStore(subscribe, () => {
    if (cache.current.s !== state) cache.current = { s: state, v: sel(state) };
    return cache.current.v;
  });
}

// ------------------------------------------------------------------ boot

export async function boot() {
  await initSodium();
  const cached = await idbGet<Profile>("profile");
  if (!storedSessionId()) return set({ phase: "signed-out" });
  try {
    if (await refresh()) {
      const me = await api<Profile>("GET", "/api/account/me");
      await idbSet("profile", strip(me));
      return set({ phase: "locked", profile: me, policies: me.policies ?? null });
    }
    set({ phase: "signed-out" });
  } catch (e) {
    if (cached && !(e instanceof ApiError)) return set({ phase: "locked", profile: cached, offline: true }); // network down
    set({ phase: "signed-out" });
  }
}
const strip = (p: Profile): Profile => ({ ...p, session_id: undefined });

// ------------------------------------------------------------------ login state machine

let pending: { email: string; secrets: keys.LoginSecrets; params: KdfParams } | null = null;
export type LoginStep = { status: "ok" } | { status: "mfa_required"; mfa_token: string; methods: string[] } | { status: "device_approval_required"; pending_token: string; device_id: string; device_fingerprint: string };

export async function startLogin(email: string, password: string): Promise<LoginStep> {
  email = email.trim().toLowerCase();
  const pre = await api<{ kdf_params: KdfParamsJSON; challenge: string }>("POST", "/api/auth/prelogin", { email }, { auth: false });
  const params = KdfParams.fromJSON(pre.kdf_params); // throws on server-induced downgrade
  await new Promise((r) => setTimeout(r, 30)); // let the spinner paint before Argon2id
  const secrets = keys.deriveLoginSecrets(password, params);
  pending = { email, secrets, params };
  const d = describeDevice();
  const resp = await api<any>("POST", "/api/auth/login", {
    email, auth_key: b64e(secrets.authKey), challenge: pre.challenge,
    device: { public_key: await devicePublicKey(), signature: await deviceSign(loginMessage(pre.challenge, email)), name: d.name, client_type: "web", os: d.os, browser: d.browser },
  }, { auth: false }).catch(async (e) => {
    if (e instanceof ApiError && e.code === "device_blocked") await resetDeviceKey();
    throw e;
  });
  return handleLogin(resp);
}

async function handleLogin(resp: any): Promise<LoginStep> {
  if (resp.status === "ok") await finishLogin(resp);
  return resp;
}

export const mfaTotp = (mfa_token: string, code: string) => api("POST", "/api/auth/mfa/totp", { mfa_token, code }, { auth: false }).then(handleLogin);
export const mfaRecovery = (mfa_token: string, code: string) => api("POST", "/api/auth/mfa/recovery-code", { mfa_token, code }, { auth: false }).then(handleLogin);
export async function mfaPasskey(mfa_token: string) {
  const opts = await api("POST", "/api/auth/mfa/webauthn/options", { mfa_token }, { auth: false });
  return api("POST", "/api/auth/mfa/webauthn/verify", { mfa_token, credential: await getPasskey(opts) }, { auth: false }).then(handleLogin);
}
export async function pollDevice(pending_token: string): Promise<"pending" | "ok"> {
  const r = await api<any>("POST", "/api/auth/device-status", { pending_token }, { auth: false });
  if (r.status === "pending") return "pending";
  await handleLogin(r);
  return "ok";
}

async function finishLogin(resp: any) {
  if (!pending) throw new Error("no pending login");
  setAccess(resp.access_token, resp.session_id);
  const p: Profile = resp.account;
  const account = keys.unlock(p.account_id, pending.secrets, p.wrapped_account_key, p.wrapped_identity, PublicIdentity.fromJSON(p.public_identity));
  wipeSecrets();
  const me = await api<Profile>("GET", "/api/account/me");
  await idbSet("profile", strip(me));
  set({ phase: "unlocked", profile: me, account, policies: me.policies ?? null, offline: false });
  await sync();
  connectEvents();
}
function wipeSecrets() { if (pending) { sodium().memzero(pending.secrets.kek); sodium().memzero(pending.secrets.authKey); pending = null; } }

/** Unlock a locked session locally. The server is not contacted for the password check. */
export async function unlock(password: string) {
  const p = state.profile!;
  await new Promise((r) => setTimeout(r, 30));
  const s = keys.deriveLoginSecrets(password, KdfParams.fromJSON(p.kdf_params));
  const account = keys.unlock(p.account_id, s, p.wrapped_account_key, p.wrapped_identity, PublicIdentity.fromJSON(p.public_identity));
  sodium().memzero(s.kek);
  set({ phase: "unlocked", account });
  try { await sync(); connectEvents(); } catch (e) {
    const cache = await idbGet<any>("sync-cache");
    if (cache && !(e instanceof ApiError)) { decryptSnapshot(cache, []); set({ offline: true }); } else throw e;
  }
}

/** Derive the auth key from the master password for step-up confirmation of sensitive actions. */
export function reauthKey(password: string): string {
  const s = keys.deriveLoginSecrets(password, KdfParams.fromJSON(state.profile!.kdf_params));
  sodium().memzero(s.kek);
  return b64e(s.authKey);
}

export function lock() {
  const s = sodium();
  if (state.account) { s.memzero(state.account.accountKey); state.account.identity.wipe(); }
  state.vaults.forEach((v) => v.key && s.memzero(v.key));
  state.items.forEach((i) => s.memzero(i.itemKey));
  disconnectEvents();
  set({ phase: state.profile ? "locked" : "signed-out", account: null, vaults: [], items: [], shared: [] });
}

export async function logout() {
  try { await api("POST", "/api/auth/logout"); } catch { /* already gone */ }
  lock();
  setAccess(null, null);
  await idbDel("profile"); await idbDel("sync-cache");
  set({ phase: "signed-out", profile: null, policies: null });
}

// ------------------------------------------------------------------ sync & decryption

export async function sync() {
  if (!state.account) return;
  set({ syncing: true });
  try {
    const [snap, received] = await Promise.all([api<any>("GET", "/api/sync"), api<any[]>("GET", "/api/shares/received")]);
    await idbSet("sync-cache", snap);
    decryptSnapshot(snap, received);
    set({ policies: snap.policies, offline: false, lastSync: Date.now() });
  } finally { set({ syncing: false }); }
}

function decryptSnapshot(snap: any, received: any[]) {
  const a = state.account!;
  let errors = 0;
  const vaults: VaultView[] = snap.vaults.map((v: any) => {
    let key: Uint8Array | null = null, name = "Locked vault";
    try {
      if (!v.blocked) {
        key = v.grant.kind === "own" ? V.unwrapVaultKey(a, v.id, v.grant.wrapped_key)
          : V.acceptVaultKey(v.grant.wrapped_key, v.id, a, PublicIdentity.fromJSON(v.grant.sealed_by.public_identity));
      }
      name = key ? V.decryptVaultName(key, v.id, v.name_ciphertext) : v.org_name ?? "Restricted vault";
    } catch { errors++; key = null; name = "⚠ Undecryptable vault"; }
    return { id: v.id, kind: v.kind, name, orgId: v.org_id, orgName: v.org_name, role: v.grant.role, revision: v.revision, rotationRecommended: v.rotation_recommended,
      blocked: v.blocked, key, grantKind: v.grant.kind, sealedBy: v.grant.sealed_by };
  });
  const keyOf = new Map(vaults.map((v) => [v.id, v.key]));
  const items: ItemView[] = [];
  for (const i of snap.items) {
    const vk = keyOf.get(i.vault_id);
    if (!vk) continue;
    try {
      const ik = V.unwrapItemKey(vk, i.vault_id, i);
      items.push({ id: i.id, vaultId: i.vault_id, revision: i.revision, data: V.decryptItemWithKey(ik, i.vault_id, i) as ItemData, itemKey: ik, deleted: !!i.deleted_at, updatedAt: i.updated_at, attachments: i.attachments });
    } catch { errors++; }
  }
  const shared: SharedItem[] = [];
  for (const s of received) {
    try {
      const ik = V.acceptItemKey(s.sealed_item_key, s.item_id, a, PublicIdentity.fromJSON(s.sender.public_identity));
      const i = s.item;
      shared.push({ shareId: s.id, sender: s.sender, expiresAt: s.expires_at, item: { id: i.id, vaultId: i.vault_id, revision: i.revision, data: V.decryptItemWithKey(ik, i.vault_id, i) as ItemData, itemKey: ik, deleted: false, updatedAt: i.updated_at, attachments: i.attachments } });
    } catch { errors++; }
  }
  set({ vaults, items, shared, decryptErrors: errors });
}

// ------------------------------------------------------------------ mutations

const vaultKey = (vid: string) => { const v = state.vaults.find((x) => x.id === vid); if (!v?.key) throw new Error("Vault is locked or unavailable"); return v.key; };

export async function saveItem(vaultId: string, data: ItemData, existing?: ItemView): Promise<ItemView> {
  const now = new Date().toISOString();
  const prev = existing?.data;
  const next: ItemData = { ...data, createdAt: prev?.createdAt ?? now, updatedAt: now };
  if (prev && prev.password && prev.password !== data.password) {
    next.passwordHistory = [{ password: prev.password, changedAt: now }, ...(prev.passwordHistory ?? [])].slice(0, 20);
    next.passwordChangedAt = now;
  } else if (!prev && data.password) next.passwordChangedAt = now;
  if (existing && existing.vaultId !== vaultId) return moveItem(existing, vaultId, next);
  const id = existing?.id ?? crypto.randomUUID();
  const enc = V.encryptItem(vaultKey(vaultId), vaultId, id, next, existing?.itemKey);
  const r = await api<any>("PUT", `/api/vaults/${vaultId}/items/${id}`, { wrapped_item_key: enc.wrapped_item_key, ciphertext: enc.ciphertext, base_revision: existing?.revision ?? 0 });
  const view: ItemView = { id, vaultId, revision: r.revision, data: next, itemKey: enc.itemKey, deleted: false, updatedAt: r.updated_at, attachments: existing?.attachments ?? [] };
  set({ items: [...state.items.filter((i) => i.id !== id), view] });
  return view;
}

async function moveItem(item: ItemView, dest: string, data: ItemData): Promise<ItemView> {
  const enc = V.encryptItem(vaultKey(dest), dest, item.id, data); // fresh item key: old shares are invalidated server-side
  const r = await api<any>("POST", `/api/vaults/${item.vaultId}/items/${item.id}/move`, { dest_vault_id: dest, wrapped_item_key: enc.wrapped_item_key, ciphertext: enc.ciphertext, base_revision: item.revision });
  const view = { ...item, vaultId: dest, data, itemKey: enc.itemKey, revision: r.revision };
  set({ items: [...state.items.filter((i) => i.id !== item.id), view] });
  return view;
}

export async function trashItem(item: ItemView, permanent = false) {
  await api("DELETE", `/api/vaults/${item.vaultId}/items/${item.id}${permanent ? "?permanent=1" : ""}`);
  set({ items: permanent ? state.items.filter((i) => i.id !== item.id) : state.items.map((i) => (i.id === item.id ? { ...i, deleted: true, revision: i.revision + 1 } : i)) });
}
export async function restoreItem(item: ItemView) {
  const r = await api<any>("POST", `/api/vaults/${item.vaultId}/items/${item.id}/restore`);
  set({ items: state.items.map((i) => (i.id === item.id ? { ...i, deleted: false, revision: r.revision } : i)) });
}

export async function createVault(name: string) {
  const id = crypto.randomUUID(), vk = V.newKey();
  await api("POST", "/api/vaults", { id, name_ciphertext: V.encryptVaultName(vk, id, name), wrapped_key: V.wrapVaultKey(state.account!, id, vk) });
  await sync();
  return id;
}
export async function renameVault(id: string, name: string) {
  await api("PATCH", `/api/vaults/${id}`, { name_ciphertext: V.encryptVaultName(vaultKey(id), id, name) });
  await sync();
}

export const lookupUser = (email: string) => api<PublicUser>("GET", `/api/directory?email=${encodeURIComponent(email)}`);

export async function shareVault(vaultId: string, user: PublicUser, role: string) {
  const sealed = V.shareVaultKey(vaultKey(vaultId), vaultId, state.account!.identity, user.account_id, PublicIdentity.fromJSON(user.public_identity));
  await api("POST", `/api/vaults/${vaultId}/grants`, { account_id: user.account_id, wrapped_key: sealed, role });
}
export async function shareItem(item: ItemView, user: PublicUser, expiresInHours?: number) {
  const sealed = V.shareItemKey(item.itemKey, item.id, state.account!.identity, user.account_id, PublicIdentity.fromJSON(user.public_identity));
  await api("POST", "/api/shares", { item_id: item.id, recipient_id: user.account_id, sealed_item_key: sealed, expires_in_hours: expiresInHours });
}

/** Re-key a vault after a member was removed: fresh vault key, fresh item keys, re-sealed to remaining grantees. */
export async function rotateVault(vaultId: string) {
  const grants = await api<any[]>("GET", `/api/vaults/${vaultId}/grants`);
  const v = state.vaults.find((x) => x.id === vaultId)!;
  const snap = await api<any>("GET", "/api/sync");
  const all = snap.items.filter((i: any) => i.vault_id === vaultId);
  const oldKey = vaultKey(vaultId), nk = V.newKey(), a = state.account!;
  const items = all.map((i: any) => { const enc = V.encryptItem(nk, vaultId, i.id, V.decryptItem(oldKey, vaultId, i)); return { id: i.id, wrapped_item_key: enc.wrapped_item_key, ciphertext: enc.ciphertext }; });
  const newGrants = grants.map((g) => g.account_id === a.accountId && v.kind === "personal"
    ? { account_id: g.account_id, kind: "own", wrapped_key: V.wrapVaultKey(a, vaultId, nk) }
    : { account_id: g.account_id, kind: "sealed", wrapped_key: V.shareVaultKey(nk, vaultId, a.identity, g.account_id, PublicIdentity.fromJSON(g.public_identity)) });
  await api("POST", `/api/vaults/${vaultId}/rotate`, { name_ciphertext: V.encryptVaultName(nk, vaultId, v.name), items, grants: newGrants });
  await sync();
}

export async function uploadAttachment(item: ItemView, file: File) {
  const id = crypto.randomUUID();
  const enc = V.encryptAttachment(item.itemKey, item.id, id, new Uint8Array(await file.arrayBuffer()), { name: file.name, type: file.type, size: file.size });
  await api("POST", `/api/vaults/${item.vaultId}/items/${item.id}/attachments`, { id, ...enc });
  await sync();
}
export async function downloadAttachment(item: ItemView, att: Attachment) {
  const { fileKey, meta } = V.decryptAttachmentMeta(item.itemKey, item.id, att.id, att.wrapped_key, att.metadata_ciphertext);
  const blob = await api<Uint8Array>("GET", `/api/vaults/${item.vaultId}/items/${item.id}/attachments/${att.id}`, undefined, { raw: true });
  const data = V.decryptAttachmentData(fileKey, item.id, att.id, blob);
  const url = URL.createObjectURL(new Blob([data.slice().buffer], { type: meta.type || "application/octet-stream" }));
  const a = document.createElement("a"); a.href = url; a.download = meta.name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const attachmentMeta = (item: ItemView, att: Attachment) => { try { return V.decryptAttachmentMeta(item.itemKey, item.id, att.id, att.wrapped_key, att.metadata_ciphertext).meta; } catch { return { name: "⚠ unreadable", type: "", size: att.size }; } };

export const b64 = { e: b64e, d: b64d };

// ------------------------------------------------------------------ realtime events

let ws: WebSocket | null = null;
let wsRetry = 0;
type Handler = (e: any) => void;
const eventHandlers = new Set<Handler>();
export const onEvent = (h: Handler) => { eventHandlers.add(h); return () => { eventHandlers.delete(h); }; };

function connectEvents() {
  disconnectEvents();
  const base = new URL(API_BASE || location.origin);
  const sock = new WebSocket(`${base.protocol === "https:" ? "wss" : "ws"}://${base.host}/ws/events`);
  ws = sock;
  sock.onopen = () => { sock.send(JSON.stringify({ type: "auth", token: getAccess() })); wsRetry = 0; };
  sock.onmessage = (m) => {
    const e = JSON.parse(m.data);
    if (e.type === "vault.changed") void sync().catch(() => undefined);
    if (e.type === "session.revoked") { void logout(); }
    eventHandlers.forEach((h) => h(e));
  };
  sock.onclose = (ev) => {
    if (ws !== sock || state.phase !== "unlocked") return;
    if (ev.code === 4401) void refresh().then((ok) => ok && connectEvents());
    else setTimeout(() => state.phase === "unlocked" && connectEvents(), Math.min(30000, 1000 * 2 ** wsRetry++));
  };
}
function disconnectEvents() { const s = ws; ws = null; s?.close(); }
