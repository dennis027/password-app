import { useState } from "react";
import { Download, Upload } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { getState, saveItem, useSession } from "../lib/session";
import { decryptExport, download, encryptExport, importBitwarden, importCsv } from "../lib/importExport";
import type { ItemData } from "../lib/items";
import { Alert, Button, Card, Field, Input, PageHeader, SecretInput, Select, Toggle, useToast } from "../components/ui";

export default function Settings() {
  const profile = useSession((s) => s.profile)!;
  const policies = useSession((s) => s.policies);
  const vaults = useSession((s) => s.vaults.filter((v) => v.key && v.role !== "read"));
  const toast = useToast();
  const [st, setSt] = useState<Record<string, any>>({ vault_timeout_minutes: 15, lock_on_hidden: false, clipboard_clear_seconds: 30, breach_check: true, ...profile.settings });
  const save = (k: string, v: unknown) => {
    const next = { ...st, [k]: v }; setSt(next);
    api("PATCH", "/api/account/me", { settings: { [k]: v } }).then((me: any) => { getState().profile!.settings = me.settings; toast("Saved", "good"); }).catch((e) => toast(errorMessage(e), "critical"));
  };
  return (
    <>
      <PageHeader title="Settings" />
      <div className="grid lg:grid-cols-2 gap-5">
        <Card title="Vault locking & clipboard">
          <div className="space-y-3">
            <Field label="Lock after inactivity" hint={policies?.max_vault_timeout_minutes ? `Your organization caps this at ${policies.max_vault_timeout_minutes} minutes.` : "Keys are wiped from memory when the vault locks."}>{(id) =>
              <Select id={id} value={st.vault_timeout_minutes} onChange={(e) => save("vault_timeout_minutes", +e.target.value)}>{[1, 5, 15, 30, 60, 240].map((m) => <option key={m} value={m}>{m} minutes</option>)}</Select>}</Field>
            <Toggle label="Lock when the tab is hidden" description="Locks as soon as you switch away from DenPass." checked={!!st.lock_on_hidden} onChange={(v) => save("lock_on_hidden", v)} />
            <Field label="Clear copied secrets after" hint="Browsers only allow clearing while DenPass has focus, so this is best-effort.">{(id) =>
              <Select id={id} value={st.clipboard_clear_seconds} onChange={(e) => save("clipboard_clear_seconds", +e.target.value)}>{[10, 20, 30, 60, 120].map((s) => <option key={s} value={s}>{s} seconds</option>)}</Select>}</Field>
            <Toggle label="Check passwords against known breaches" description="Uses k-anonymity (only a 5-char hash prefix leaves this device)." checked={!!st.breach_check} onChange={(v) => save("breach_check", v)} />
          </div>
        </Card>
        <ExportCard disabled={!!policies?.disable_export} />
        <ImportCard vaults={vaults} />
      </div>
    </>
  );
}

function ExportCard({ disabled }: { disabled: boolean }) {
  const items = useSession((s) => s.items.filter((i) => !i.deleted && s.vaults.find((v) => v.id === i.vaultId)?.kind === "personal"));
  const [pw, setPw] = useState(""), [fmt, setFmt] = useState("encrypted"), [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const go = async () => {
    setBusy(true); setErr(null);
    try {
      await api("POST", "/api/vault-export-event", { format: fmt, count: items.length });
      const data = items.map((i) => i.data);
      const stamp = new Date().toISOString().slice(0, 10);
      if (fmt === "encrypted") { if (pw.length < 12) throw new Error("Use an export password of at least 12 characters."); download(`denpass-export-${stamp}.json`, JSON.stringify(encryptExport(data, pw), null, 2)); }
      else download(`denpass-export-${stamp}-PLAINTEXT.json`, JSON.stringify({ items: data }, null, 2));
    } catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };
  return (
    <Card title="Export" subtitle="Personal vault items. Organization data stays with the organization.">
      {disabled ? <Alert tone="warn">Your organization's policy disables export.</Alert> : (
        <div className="space-y-3">
          {err && <Alert tone="critical">{err}</Alert>}
          <Field label="Format">{(id) => <Select id={id} value={fmt} onChange={(e) => setFmt(e.target.value)}><option value="encrypted">Encrypted JSON (recommended)</option><option value="plain">Plaintext JSON</option></Select>}</Field>
          {fmt === "encrypted" ? <Field label="Export password" hint="Argon2id + XChaCha20-Poly1305. Independent of your master password.">{(id) => <SecretInput id={id} value={pw} onChange={setPw} autoComplete="new-password" />}</Field>
            : <Alert tone="critical">A plaintext export contains every secret unencrypted. Delete it as soon as you're done.</Alert>}
          <Button onClick={go} loading={busy}><Download className="size-4" />Export {items.length} items</Button>
        </div>
      )}
    </Card>
  );
}

function ImportCard({ vaults }: { vaults: { id: string; name: string }[] }) {
  const [vaultId, setVaultId] = useState(vaults[0]?.id), [pw, setPw] = useState(""), [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false), [msg, setMsg] = useState<string | null>(null), [err, setErr] = useState<string | null>(null);
  const go = async () => {
    if (!file || !vaultId) return;
    setBusy(true); setErr(null); setMsg(null);
    try {
      const text = await file.text();
      let items: ItemData[];
      if (file.name.endsWith(".csv")) items = importCsv(text);
      else { const j = JSON.parse(text); items = j.format === "denpass-encrypted-export" ? decryptExport(j, pw) : j.encrypted ? (() => { throw new Error("Encrypted Bitwarden exports aren't supported; export unencrypted JSON."); })() : j.items && j.items[0]?.type && typeof j.items[0].type === "string" ? j.items : importBitwarden(j); }
      let n = 0;
      for (const it of items) { await saveItem(vaultId, { ...it, name: it.name || "Imported" }); n++; }
      setMsg(`Imported ${n} items (encrypted on this device before upload).`);
    } catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };
  return (
    <Card title="Import" subtitle="DenPass export, Bitwarden JSON (unencrypted), or CSV (Chrome, Firefox, 1Password, LastPass, Bitwarden).">
      <div className="space-y-3">
        {err && <Alert tone="critical">{err}</Alert>}{msg && <Alert tone="good">{msg}</Alert>}
        <Field label="File">{(id) => <Input id={id} type="file" accept=".json,.csv" onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="pt-1.5" />}</Field>
        <Field label="Into vault">{(id) => <Select id={id} value={vaultId} onChange={(e) => setVaultId(e.target.value)}>{vaults.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}</Select>}</Field>
        <Field label="Export password (DenPass encrypted files only)">{(id) => <SecretInput id={id} value={pw} onChange={setPw} />}</Field>
        <Button onClick={go} loading={busy} disabled={!file}><Upload className="size-4" />Import</Button>
      </div>
    </Card>
  );
}
