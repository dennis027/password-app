/** Import / export. Encrypted export = Argon2id(password) -> XChaCha20-Poly1305, bound to an export id. */
import * as env from "./crypto/envelope";
import { fromUtf8, utf8 } from "./crypto/encoding";
import { KdfParams, deriveMasterKey } from "./crypto/kdf";
import { ctx } from "./crypto/vault";
import type { ItemData } from "./items";

export interface EncryptedExport { format: "denpass-encrypted-export"; version: 1; export_id: string; kdf_params: ReturnType<KdfParams["toJSON"]>; ciphertext: string; created_at: string }

export function encryptExport(items: ItemData[], password: string): EncryptedExport {
  const params = KdfParams.generate();
  const id = crypto.randomUUID();
  const key = deriveMasterKey(password, params);
  return { format: "denpass-encrypted-export", version: 1, export_id: id, kdf_params: params.toJSON(), created_at: new Date().toISOString(),
    ciphertext: env.seal(key, utf8(JSON.stringify({ items })), ctx.export(id)) };
}

export function decryptExport(file: EncryptedExport, password: string): ItemData[] {
  const key = deriveMasterKey(password, KdfParams.fromJSON(file.kdf_params));
  return JSON.parse(fromUtf8(env.open(key, file.ciphertext, ctx.export(file.export_id)))).items;
}

function csvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') q = false; else cell += c; }
    else if (c === '"') q = true;
    else if (c === ",") { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(cell); rows.push(row); row = []; cell = ""; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim()));
}

/** Generic CSV (name,url,username,password,notes[,totp]) — Chrome, Firefox, 1Password, Bitwarden CSV all map onto this. */
export function importCsv(text: string): ItemData[] {
  const [head, ...rows] = csvRows(text);
  const h = head.map((x) => x.trim().toLowerCase());
  const col = (...names: string[]) => h.findIndex((x) => names.includes(x));
  const ci = { name: col("name", "title"), url: col("url", "login_uri", "website"), user: col("username", "login_username", "login"), pw: col("password", "login_password"), notes: col("notes", "note", "extra"), totp: col("totp", "login_totp", "otpauth") };
  if (ci.pw < 0 && ci.notes < 0) throw new Error("CSV needs at least a password or notes column");
  return rows.map((r) => {
    const g = (i: number) => (i >= 0 ? (r[i] ?? "").trim() : "");
    return { type: g(ci.pw) ? "login" : "note", name: g(ci.name) || g(ci.url) || "Imported item", username: g(ci.user), password: g(ci.pw), urls: g(ci.url) ? [g(ci.url)] : [], notes: g(ci.notes), totp: g(ci.totp) || undefined, tags: ["imported"] };
  });
}

/** Bitwarden *unencrypted* JSON export. */
export function importBitwarden(json: any): ItemData[] {
  const map: Record<number, string> = { 1: "login", 2: "note", 3: "card", 4: "identity" };
  return (json.items ?? []).map((i: any): ItemData => {
    const base: ItemData = { type: map[i.type] ?? "note", name: i.name ?? "Imported", notes: i.notes ?? "", favorite: !!i.favorite, tags: ["imported"],
      fields: (i.fields ?? []).map((f: any) => ({ label: f.name ?? "", value: f.value ?? "", hidden: f.type === 1 })) };
    if (i.login) Object.assign(base, { username: i.login.username ?? "", password: i.login.password ?? "", totp: i.login.totp ?? undefined, urls: (i.login.uris ?? []).map((u: any) => u.uri).filter(Boolean) });
    if (i.card) Object.assign(base, { cardholder: i.card.cardholderName, number: i.card.number, brand: i.card.brand, exp_month: i.card.expMonth, exp_year: i.card.expYear, cvv: i.card.code });
    if (i.identity) Object.assign(base, { first_name: i.identity.firstName, last_name: i.identity.lastName, email: i.identity.email, phone: i.identity.phone, passport: i.identity.passportNumber, license: i.identity.licenseNumber });
    return base;
  });
}

export function download(name: string, content: string, type = "application/json") {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a"); a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
