import { Globe, CreditCard, Landmark, IdCard, StickyNote, Wifi, Terminal, KeyRound, BadgeCheck, Mail, FileText, type LucideIcon } from "lucide-react";

export type FieldKind = "text" | "secret" | "url" | "multiline" | "totp" | "email" | "month" | "code";
export interface FieldDef { key: string; label: string; kind: FieldKind; placeholder?: string }
export interface TypeDef { type: string; label: string; icon: LucideIcon; fields: FieldDef[]; primary?: string; subtitle?: string }

const notes: FieldDef = { key: "notes", label: "Notes", kind: "multiline" };

export const ITEM_TYPES: TypeDef[] = [
  { type: "login", label: "Login", icon: Globe, primary: "password", subtitle: "username", fields: [
    { key: "username", label: "Username / email", kind: "text" }, { key: "password", label: "Password", kind: "secret" },
    { key: "urls", label: "Website", kind: "url", placeholder: "https://" }, { key: "totp", label: "Authenticator key (TOTP)", kind: "totp" }, notes] },
  { type: "card", label: "Payment card", icon: CreditCard, primary: "number", subtitle: "brand", fields: [
    { key: "cardholder", label: "Cardholder", kind: "text" }, { key: "number", label: "Card number", kind: "secret" },
    { key: "brand", label: "Brand", kind: "text" }, { key: "exp_month", label: "Expiry month", kind: "text", placeholder: "MM" },
    { key: "exp_year", label: "Expiry year", kind: "text", placeholder: "YYYY" }, { key: "cvv", label: "Security code", kind: "secret" }, notes] },
  { type: "bank", label: "Bank account", icon: Landmark, primary: "account_number", subtitle: "bank_name", fields: [
    { key: "bank_name", label: "Bank", kind: "text" }, { key: "account_name", label: "Account name", kind: "text" },
    { key: "account_number", label: "Account number", kind: "secret" }, { key: "iban", label: "IBAN", kind: "secret" },
    { key: "swift", label: "SWIFT / BIC", kind: "text" }, { key: "routing", label: "Routing / sort code", kind: "text" }, { key: "pin", label: "PIN", kind: "secret" }, notes] },
  { type: "email", label: "Email account", icon: Mail, primary: "password", subtitle: "email", fields: [
    { key: "email", label: "Email", kind: "email" }, { key: "password", label: "Password", kind: "secret" },
    { key: "imap", label: "IMAP server", kind: "text" }, { key: "smtp", label: "SMTP server", kind: "text" }, notes] },
  { type: "identity", label: "Identity", icon: IdCard, subtitle: "last_name", fields: [
    { key: "first_name", label: "First name", kind: "text" }, { key: "last_name", label: "Last name", kind: "text" },
    { key: "email", label: "Email", kind: "email" }, { key: "phone", label: "Phone", kind: "text" }, { key: "address", label: "Address", kind: "multiline" },
    { key: "passport", label: "Passport no.", kind: "secret" }, { key: "license", label: "Driver's licence", kind: "secret" },
    { key: "national_id", label: "National ID", kind: "secret" }, { key: "country", label: "Country", kind: "text" }, notes] },
  { type: "note", label: "Secure note", icon: StickyNote, fields: [notes] },
  { type: "wifi", label: "Wi-Fi", icon: Wifi, primary: "password", subtitle: "ssid", fields: [
    { key: "ssid", label: "Network name (SSID)", kind: "text" }, { key: "password", label: "Password", kind: "secret" }, { key: "security", label: "Security", kind: "text", placeholder: "WPA3" }, notes] },
  { type: "ssh", label: "SSH key", icon: Terminal, primary: "private_key", subtitle: "host", fields: [
    { key: "host", label: "Host", kind: "text" }, { key: "username", label: "Username", kind: "text" },
    { key: "private_key", label: "Private key", kind: "secret" }, { key: "public_key", label: "Public key", kind: "multiline" }, { key: "passphrase", label: "Key passphrase", kind: "secret" }, notes] },
  { type: "api_key", label: "API key / token", icon: KeyRound, primary: "secret", subtitle: "service", fields: [
    { key: "service", label: "Service", kind: "text" }, { key: "key_id", label: "Key ID", kind: "text" }, { key: "secret", label: "Secret", kind: "secret" },
    { key: "expires", label: "Expires", kind: "text", placeholder: "YYYY-MM-DD" }, notes] },
  { type: "license", label: "Software licence", icon: BadgeCheck, primary: "license_key", subtitle: "product", fields: [
    { key: "product", label: "Product", kind: "text" }, { key: "license_key", label: "Licence key", kind: "secret" },
    { key: "registered_to", label: "Registered to", kind: "text" }, { key: "purchase_date", label: "Purchased", kind: "text" }, notes] },
  { type: "document", label: "Document / file", icon: FileText, fields: [{ key: "description", label: "Description", kind: "multiline" }, notes] },
];
export const typeDef = (t: string) => ITEM_TYPES.find((d) => d.type === t) ?? ITEM_TYPES[5];

export interface ItemData {
  type: string; name: string; favorite?: boolean; folder?: string; tags?: string[]; urls?: string[];
  password?: string; passwordHistory?: { password: string; changedAt: string }[]; passwordChangedAt?: string;
  fields?: { label: string; value: string; hidden: boolean }[]; createdAt?: string; updatedAt?: string;
  [k: string]: unknown;
}

export function hostOf(url?: string): string {
  try { return url ? new URL(url.includes("://") ? url : `https://${url}`).hostname.replace(/^www\./, "") : ""; } catch { return ""; }
}
