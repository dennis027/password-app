import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { Folder, FolderPlus, History, Paperclip, Plus, RotateCcw, Search, Share2, Star, Trash2, Users, WandSparkles, Pencil, ExternalLink, Download, AlertTriangle, Inbox, Upload } from "lucide-react";
import { ITEM_TYPES, hostOf, typeDef, type ItemData } from "../lib/items";
import { attachmentMeta, createVault, downloadAttachment, lookupUser, renameVault, restoreItem, rotateVault, saveItem, shareItem, shareVault, trashItem, uploadAttachment, useSession, type ItemView, type PublicUser } from "../lib/session";
import { errorMessage } from "../lib/api";
import { totpCode } from "../lib/crypto/totp";
import { generatePassword, DEFAULT_POLICY } from "../lib/crypto/generator";
import { Alert, Badge, Button, CopyButton, Empty, Field, Fingerprint, Input, Modal, SecretInput, Select, StrengthMeter, TextArea, cx, fmtBytes, fmtDate, timeAgo, useToast } from "../components/ui";

type Filter = { kind: "all" | "favorites" | "trash" | "shared" | "vault" | "type" | "folder"; value?: string };

export default function Vault() {
  const items = useSession((s) => s.items), vaults = useSession((s) => s.vaults), shared = useSession((s) => s.shared), offline = useSession((s) => s.offline);
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState<Filter>({ kind: "all" });
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<string | null>(params.get("item"));
  const [editing, setEditing] = useState<ItemView | "new" | null>(null);
  const [newVault, setNewVault] = useState(false);
  const [shareVaultId, setShareVaultId] = useState<string | null>(null);
  const folders = useMemo(() => [...new Set(items.filter((i) => !i.deleted).map((i) => i.data.folder).filter(Boolean) as string[])].sort(), [items]);

  const list = useMemo(() => {
    let base: (ItemView & { sharedFrom?: string })[] = filter.kind === "shared" ? shared.map((s) => ({ ...s.item, sharedFrom: s.sender.email })) : items;
    base = base.filter((i) => (filter.kind === "trash" ? i.deleted : !i.deleted));
    if (filter.kind === "favorites") base = base.filter((i) => i.data.favorite);
    if (filter.kind === "vault") base = base.filter((i) => i.vaultId === filter.value);
    if (filter.kind === "type") base = base.filter((i) => i.data.type === filter.value);
    if (filter.kind === "folder") base = base.filter((i) => i.data.folder === filter.value);
    const needle = q.trim().toLowerCase();
    if (needle) base = base.filter((i) => [i.data.name, i.data.username, i.data.email, i.data.notes, ...(i.data.urls ?? []), ...(i.data.tags ?? []), i.data.folder, i.data.service, i.data.ssid, i.data.host]
      .some((v) => typeof v === "string" && v.toLowerCase().includes(needle)));
    return base.sort((a, b) => Number(!!b.data.favorite) - Number(!!a.data.favorite) || (a.data.name ?? "").localeCompare(b.data.name ?? ""));
  }, [items, shared, filter, q]);

  const current = list.find((i) => i.id === selected) ?? null;
  useEffect(() => { if (selected) setParams({ item: selected }, { replace: true }); }, [selected, setParams]);

  const nav = (f: Filter, label: string, Icon: any, count?: number) => (
    <button key={label} onClick={() => { setFilter(f); setSelected(null); }}
      className={cx("w-full flex items-center gap-2.5 px-2.5 h-8 rounded-md text-[13px]", filter.kind === f.kind && filter.value === f.value ? "bg-accent-soft text-accent font-medium" : "text-muted hover:bg-surface-2 hover:text-ink")}>
      <Icon className="size-4 shrink-0" /><span className="truncate">{label}</span>{count !== undefined && <span className="ml-auto text-[11px] text-faint tabular">{count}</span>}
    </button>
  );

  return (
    <div className="grid lg:grid-cols-[200px_minmax(0,1fr)] xl:grid-cols-[200px_340px_minmax(0,1fr)] gap-5 lg:-m-2">
      <aside className="space-y-5 lg:sticky lg:top-2 self-start">
        <div className="space-y-0.5">
          {nav({ kind: "all" }, "All items", Inbox, items.filter((i) => !i.deleted).length)}
          {nav({ kind: "favorites" }, "Favorites", Star)}
          {nav({ kind: "shared" }, "Shared with me", Users, shared.length)}
          {nav({ kind: "trash" }, "Trash", Trash2)}
        </div>
        <div>
          <div className="flex items-center justify-between px-2.5 mb-1"><p className="text-[11px] uppercase tracking-wider text-faint font-medium">Vaults</p>
            <button onClick={() => setNewVault(true)} className="text-faint hover:text-ink" aria-label="New vault" disabled={offline}><FolderPlus className="size-3.5" /></button></div>
          {vaults.map((v) => (
            <div key={v.id} className="group relative">
              {nav({ kind: "vault", value: v.id }, v.name, v.kind === "org" ? Users : Folder, items.filter((i) => i.vaultId === v.id && !i.deleted).length)}
              {v.rotationRecommended && v.role === "manage" && <span title="Rotation recommended" className="absolute right-8 top-2"><AlertTriangle className="size-3.5 text-warn" /></span>}
            </div>
          ))}
        </div>
        <div>
          <p className="text-[11px] uppercase tracking-wider text-faint font-medium px-2.5 mb-1">Types</p>
          {ITEM_TYPES.map((t) => { const n = items.filter((i) => !i.deleted && i.data.type === t.type).length; return n ? nav({ kind: "type", value: t.type }, t.label, t.icon, n) : null; })}
        </div>
        {folders.length > 0 && <div><p className="text-[11px] uppercase tracking-wider text-faint font-medium px-2.5 mb-1">Folders</p>{folders.map((f) => nav({ kind: "folder", value: f }, f, Folder))}</div>}
      </aside>

      <section className={cx("min-w-0", current && "hidden xl:block")}>
        <div className="flex gap-2 mb-3">
          <div className="relative flex-1"><Search className="size-4 absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
            <Input aria-label="Search vault" placeholder="Search (decrypted locally)" value={q} onChange={(e) => setQ(e.target.value)} className="pl-9" /></div>
          <Button variant="primary" onClick={() => setEditing("new")} disabled={offline} aria-label="New item"><Plus className="size-4" /></Button>
        </div>
        {filter.kind === "vault" && (() => { const v = vaults.find((x) => x.id === filter.value); return v && (
          <div className="mb-3 space-y-2">
            {v.blocked && <Alert tone="warn">Your organization requires two-step verification to open this collection. Enable it in Security.</Alert>}
            {v.rotationRecommended && v.role === "manage" && <Alert tone="warn" title="Key rotation recommended">Someone who had access was removed. Rotate the vault key so they can't decrypt future changes.<div className="mt-2"><RotateButton vaultId={v.id} /></div></Alert>}
            {v.role === "manage" && !v.blocked && <div className="flex gap-2"><Button size="sm" onClick={() => setShareVaultId(v.id)}><Share2 className="size-3.5" />Share vault</Button>
              {v.kind === "personal" && <Button size="sm" variant="ghost" onClick={() => { const n = prompt("Rename vault", v.name); if (n) void renameVault(v.id, n); }}><Pencil className="size-3.5" />Rename</Button>}</div>}
          </div>); })()}
        <div className="bg-surface border border-line rounded-xl divide-y divide-[var(--border)] overflow-hidden">
          {list.length === 0 && <Empty title={q ? "No matches" : filter.kind === "trash" ? "Trash is empty" : "Nothing here yet"}>{!q && filter.kind === "all" && "Add your first login, card, or secure note."}</Empty>}
          {list.map((i) => { const T = typeDef(i.data.type); return (
            <button key={i.id} onClick={() => setSelected(i.id)} className={cx("w-full flex items-center gap-3 px-4 py-3 text-left transition-colors", selected === i.id ? "bg-accent-soft" : "hover:bg-surface-2")}>
              <div className="size-9 rounded-lg bg-surface-2 border border-line grid place-items-center shrink-0"><T.icon className="size-4 text-muted" /></div>
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium truncate flex items-center gap-1.5">{i.data.name || "Untitled"}{i.data.favorite && <Star className="size-3 fill-current text-warn" />}</p>
                <p className="text-[12px] text-muted truncate">{(i as any).sharedFrom ? `from ${(i as any).sharedFrom}` : String(i.data[T.subtitle ?? "username"] ?? hostOf(i.data.urls?.[0]) ?? "") || T.label}</p>
              </div>
            </button>); })}
        </div>
      </section>

      <section className={cx("min-w-0", !current && "hidden xl:block")}>
        {current ? <ItemDetail key={current.id} item={current} readOnly={filter.kind === "shared" || offline} onBack={() => setSelected(null)} onEdit={() => setEditing(current)} />
          : <div className="hidden xl:block bg-surface border border-line rounded-xl"><Empty title="Select an item">Everything you see here was decrypted on this device.</Empty></div>}
      </section>

      {editing && <ItemEditor item={editing === "new" ? null : editing} defaultVault={filter.kind === "vault" ? filter.value : undefined} onClose={(saved) => { setEditing(null); if (saved) setSelected(saved); }} />}
      <NewVaultModal open={newVault} onClose={() => setNewVault(false)} />
      {shareVaultId && <ShareModal title="Share vault" onClose={() => setShareVaultId(null)} roles onShare={(u, role) => shareVault(shareVaultId, u, role)} />}
    </div>
  );
}

function RotateButton({ vaultId }: { vaultId: string }) {
  const [busy, setBusy] = useState(false); const toast = useToast();
  return <Button size="sm" variant="primary" loading={busy} onClick={() => { setBusy(true); void rotateVault(vaultId).then(() => toast("Vault key rotated", "good")).catch((e) => toast(errorMessage(e), "critical")).finally(() => setBusy(false)); }}>Rotate key now</Button>;
}

function TotpView({ secret }: { secret: string }) {
  const [, tick] = useState(0);
  useEffect(() => { const t = setInterval(() => tick((x) => x + 1), 1000); return () => clearInterval(t); }, []);
  let r: { code: string; remaining: number };
  try { r = totpCode(secret); } catch { return <span className="text-critical text-sm">Invalid authenticator key</span>; }
  return (
    <div className="flex items-center gap-3">
      <span className="font-mono text-xl tracking-[0.2em] tabular">{r.code.slice(0, 3)} {r.code.slice(3)}</span>
      <svg viewBox="0 0 20 20" className="size-5" aria-label={`${r.remaining} seconds left`}><circle cx="10" cy="10" r="8" fill="none" stroke="var(--surface-3)" strokeWidth="3" /><circle cx="10" cy="10" r="8" fill="none" stroke={r.remaining <= 5 ? "var(--critical)" : "var(--accent)"} strokeWidth="3" strokeDasharray={`${(r.remaining / 30) * 50.3} 50.3`} transform="rotate(-90 10 10)" /></svg>
      <CopyButton value={r.code} label="Copy code" />
    </div>
  );
}

function SecretValue({ value, mono = true }: { value: string; mono?: boolean }) {
  const [show, setShow] = useState(false);
  return <span className={cx("break-all", mono && "font-mono")}>{show ? value : "•".repeat(Math.min(16, value.length))}<button onClick={() => setShow(!show)} className="ml-2 text-[12px] text-accent font-sans">{show ? "Hide" : "Reveal"}</button></span>;
}

function ItemDetail({ item, readOnly, onBack, onEdit }: { item: ItemView; readOnly: boolean; onBack: () => void; onEdit: () => void }) {
  const T = typeDef(item.data.type);
  const vault = useSession((s) => s.vaults.find((v) => v.id === item.vaultId));
  const toast = useToast();
  const [share, setShare] = useState(false), [history, setHistory] = useState(false);
  const canWrite = !readOnly && vault && vault.role !== "read";
  const d = item.data;
  const rows = T.fields.filter((f) => d[f.key] !== undefined && d[f.key] !== "" && !(Array.isArray(d[f.key]) && !(d[f.key] as unknown[]).length));

  return (
    <div className="bg-surface border border-line rounded-xl animate-in" style={{ boxShadow: "var(--shadow)" }}>
      <div className="flex items-start gap-3 p-5 border-b border-line">
        <button onClick={onBack} className="xl:hidden text-sm text-accent mr-1">←</button>
        <div className="size-11 rounded-xl bg-accent-soft grid place-items-center shrink-0"><T.icon className="size-5 text-accent" /></div>
        <div className="min-w-0 flex-1">
          <h2 className="text-lg font-semibold truncate">{d.name || "Untitled"}</h2>
          <p className="text-[13px] text-muted">{T.label} · {vault?.name ?? "Shared with you"}{d.folder ? ` / ${d.folder}` : ""}</p>
          {!!d.tags?.length && <div className="flex gap-1 mt-2 flex-wrap">{d.tags.map((t) => <Badge key={t}>{t}</Badge>)}</div>}
        </div>
        {canWrite && !item.deleted && (
          <div className="flex gap-1">
            <button className="p-2 rounded-lg hover:bg-surface-2 text-muted" title={d.favorite ? "Unfavorite" : "Favorite"} onClick={() => void saveItem(item.vaultId, { ...d, favorite: !d.favorite }, item)}><Star className={cx("size-4", d.favorite && "fill-current text-warn")} /></button>
            <button className="p-2 rounded-lg hover:bg-surface-2 text-muted" title="Share" onClick={() => setShare(true)}><Share2 className="size-4" /></button>
            <Button size="sm" onClick={onEdit}><Pencil className="size-3.5" />Edit</Button>
          </div>
        )}
      </div>
      <dl className="divide-y divide-[var(--border)]">
        {rows.map((f) => {
          const v = d[f.key];
          return (
            <div key={f.key} className="grid sm:grid-cols-[160px_1fr_auto] gap-1 sm:gap-3 items-start px-5 py-3">
              <dt className="text-[13px] text-muted">{f.label}</dt>
              <dd className="text-sm min-w-0">
                {f.kind === "totp" ? <TotpView secret={String(v)} />
                  : f.kind === "url" ? (v as string[]).map((u) => <a key={u} href={u.includes("://") ? u : `https://${u}`} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 text-accent truncate">{u}<ExternalLink className="size-3" /></a>)
                  : f.kind === "secret" ? <SecretValue value={String(v)} />
                  : f.kind === "multiline" ? <p className="whitespace-pre-wrap break-words">{String(v)}</p> : <span className="break-all">{String(v)}</span>}
                {f.key === "password" && <div className="mt-2"><StrengthMeter password={String(v)} inputs={[d.name]} /></div>}
              </dd>
              {f.kind !== "totp" && f.kind !== "url" && <CopyButton value={String(v)} label={`Copy ${f.label}`} />}
            </div>
          );
        })}
        {(d.fields ?? []).map((cf, i) => (
          <div key={i} className="grid sm:grid-cols-[160px_1fr_auto] gap-1 sm:gap-3 px-5 py-3"><dt className="text-[13px] text-muted">{cf.label}</dt><dd className="text-sm">{cf.hidden ? <SecretValue value={cf.value} /> : cf.value}</dd><CopyButton value={cf.value} /></div>
        ))}
      </dl>
      <Attachments item={item} canWrite={!!canWrite} />
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3 border-t border-line text-[12px] text-faint">
        <span>Updated {timeAgo(item.updatedAt)}</span>{d.createdAt && <span>Created {fmtDate(d.createdAt)}</span>}
        {!!d.passwordHistory?.length && <button className="text-accent inline-flex items-center gap-1" onClick={() => setHistory(true)}><History className="size-3" />Password history ({d.passwordHistory.length})</button>}
        {canWrite && <span className="ml-auto flex gap-2">
          {item.deleted ? <>
            <Button size="sm" onClick={() => void restoreItem(item).then(() => toast("Restored", "good"))}><RotateCcw className="size-3.5" />Restore</Button>
            <Button size="sm" variant="danger" onClick={() => confirm("Delete permanently? This cannot be undone.") && void trashItem(item, true).then(onBack)}>Delete forever</Button>
          </> : <Button size="sm" variant="ghost" onClick={() => void trashItem(item).then(() => { toast("Moved to trash"); onBack(); })}><Trash2 className="size-3.5" />Trash</Button>}
        </span>}
      </div>
      <Modal open={history} onClose={() => setHistory(false)} title="Password history">
        <ul className="divide-y divide-[var(--border)]">{(d.passwordHistory ?? []).map((h, i) => <li key={i} className="flex items-center gap-3 py-2"><span className="flex-1 text-sm"><SecretValue value={h.password} /></span><span className="text-[12px] text-faint">{fmtDate(h.changedAt)}</span><CopyButton value={h.password} /></li>)}</ul>
      </Modal>
      {share && <ShareModal title={`Share "${d.name}"`} onClose={() => setShare(false)} expiry onShare={(u, _r, h) => shareItem(item, u, h)} />}
    </div>
  );
}

function Attachments({ item, canWrite }: { item: ItemView; canWrite: boolean }) {
  const [busy, setBusy] = useState(false); const toast = useToast();
  if (!item.attachments.length && !canWrite) return null;
  return (
    <div className="px-5 py-3 border-t border-line">
      <div className="flex items-center justify-between mb-2"><p className="text-[13px] text-muted flex items-center gap-1.5"><Paperclip className="size-3.5" />Attachments</p>
        {canWrite && <label className="text-[12px] text-accent cursor-pointer inline-flex items-center gap-1">{busy ? "Encrypting…" : <><Upload className="size-3" />Add file</>}
          <input type="file" className="sr-only" onChange={(e) => { const f = e.target.files?.[0]; if (!f) return; if (f.size > 10 * 1024 * 1024) return toast("Max 10 MB", "critical"); setBusy(true); void uploadAttachment(item, f).then(() => toast("Encrypted & uploaded", "good")).catch((er) => toast(errorMessage(er), "critical")).finally(() => setBusy(false)); }} /></label>}
      </div>
      {item.attachments.map((a) => { const m = attachmentMeta(item, a); return (
        <div key={a.id} className="flex items-center gap-2 text-sm py-1"><span className="truncate flex-1">{m.name}</span><span className="text-[12px] text-faint">{fmtBytes(m.size)}</span>
          <button className="p-1 text-muted hover:text-ink" aria-label="Download" onClick={() => void downloadAttachment(item, a)}><Download className="size-4" /></button></div>); })}
    </div>
  );
}

// ------------------------------------------------------------------ editor

function ItemEditor({ item, defaultVault, onClose }: { item: ItemView | null; defaultVault?: string; onClose: (savedId?: string) => void }) {
  const vaults = useSession((s) => s.vaults.filter((v) => v.key && v.role !== "read"));
  const minLen = useSession((s) => s.policies?.min_generated_length ?? 0);
  const [data, setData] = useState<ItemData>(item?.data ?? { type: "login", name: "", urls: [] });
  const [vaultId, setVaultId] = useState(item?.vaultId ?? defaultVault ?? vaults[0]?.id);
  const [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const T = typeDef(data.type);
  const set = (k: string, v: unknown) => setData((d) => ({ ...d, [k]: v }));

  const submit = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try { const v = await saveItem(vaultId!, { ...data, name: data.name.trim() || T.label, tags: (data.tags ?? []).filter(Boolean) }, item ?? undefined); onClose(v.id); }
    catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };

  return (
    <Modal open onClose={() => onClose()} title={item ? "Edit item" : "New item"} wide>
      <form onSubmit={submit} className="space-y-4">
        {err && <Alert tone="critical">{err}</Alert>}
        {!item && <div className="flex flex-wrap gap-1.5">{ITEM_TYPES.map((t) => (
          <button type="button" key={t.type} onClick={() => set("type", t.type)} className={cx("inline-flex items-center gap-1.5 px-2.5 h-8 rounded-lg border text-[13px]", data.type === t.type ? "border-accent bg-accent-soft text-accent" : "border-line text-muted hover:text-ink")}><t.icon className="size-3.5" />{t.label}</button>))}</div>}
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label="Name">{(id) => <Input id={id} value={data.name} onChange={(e) => set("name", e.target.value)} autoFocus required />}</Field>
          <Field label="Vault">{(id) => <Select id={id} value={vaultId} onChange={(e) => setVaultId(e.target.value)}>{vaults.map((v) => <option key={v.id} value={v.id}>{v.name}{v.orgName ? ` (${v.orgName})` : ""}</option>)}</Select>}</Field>
        </div>
        {T.fields.map((f) => (
          <Field key={f.key} label={f.label}>{(id) =>
            f.kind === "multiline" ? <TextArea id={id} value={String(data[f.key] ?? "")} onChange={(e) => set(f.key, e.target.value)} />
            : f.kind === "url" ? <Input id={id} value={(data.urls ?? [])[0] ?? ""} placeholder={f.placeholder} onChange={(e) => set("urls", e.target.value ? [e.target.value, ...(data.urls ?? []).slice(1)] : [])} />
            : f.kind === "secret" && f.key === "password" ? (
              <div className="space-y-2"><div className="flex gap-2"><div className="flex-1"><SecretInput id={id} value={String(data.password ?? "")} onChange={(v) => set("password", v)} autoComplete="new-password" /></div>
                <Button type="button" title="Generate" onClick={() => set("password", generatePassword({ ...DEFAULT_POLICY, length: Math.max(20, minLen) }).value)}><WandSparkles className="size-4" /></Button></div>
                <StrengthMeter password={String(data.password ?? "")} inputs={[data.name]} /></div>)
            : f.kind === "secret" ? (f.key === "private_key" ? <TextArea id={id} className="font-mono text-[12px]" value={String(data[f.key] ?? "")} onChange={(e) => set(f.key, e.target.value)} /> : <SecretInput id={id} value={String(data[f.key] ?? "")} onChange={(v) => set(f.key, v)} autoComplete="off" />)
            : <Input id={id} type={f.kind === "email" ? "email" : "text"} placeholder={f.placeholder} value={String(data[f.key] ?? "")} onChange={(e) => set(f.key, e.target.value)} autoComplete="off" className={f.kind === "totp" ? "font-mono" : ""} />}
          </Field>
        ))}
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label="Folder">{(id) => <Input id={id} value={data.folder ?? ""} onChange={(e) => set("folder", e.target.value)} />}</Field>
          <Field label="Tags" hint="Comma-separated">{(id) => <Input id={id} value={(data.tags ?? []).join(", ")} onChange={(e) => set("tags", e.target.value.split(",").map((t) => t.trim()))} />}</Field>
        </div>
        <div className="space-y-2">
          <p className="text-[13px] font-medium text-muted">Custom fields</p>
          {(data.fields ?? []).map((cf, i) => (
            <div key={i} className="flex gap-2">
              <Input aria-label="Label" placeholder="Label" value={cf.label} onChange={(e) => set("fields", data.fields!.map((x, j) => (j === i ? { ...x, label: e.target.value } : x)))} className="w-1/3" />
              <Input aria-label="Value" placeholder="Value" type={cf.hidden ? "password" : "text"} value={cf.value} onChange={(e) => set("fields", data.fields!.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)))} />
              <Button type="button" variant="ghost" onClick={() => set("fields", data.fields!.map((x, j) => (j === i ? { ...x, hidden: !x.hidden } : x)))}>{cf.hidden ? "Hidden" : "Text"}</Button>
              <Button type="button" variant="ghost" onClick={() => set("fields", data.fields!.filter((_, j) => j !== i))} aria-label="Remove"><Trash2 className="size-4" /></Button>
            </div>
          ))}
          <Button type="button" size="sm" variant="ghost" onClick={() => set("fields", [...(data.fields ?? []), { label: "", value: "", hidden: false }])}><Plus className="size-3.5" />Add field</Button>
        </div>
        <div className="flex justify-end gap-2 pt-2"><Button type="button" variant="ghost" onClick={() => onClose()}>Cancel</Button><Button type="submit" variant="primary" loading={busy}>Save (encrypt)</Button></div>
      </form>
    </Modal>
  );
}

function NewVaultModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [name, setName] = useState(""); const [busy, setBusy] = useState(false); const toast = useToast();
  return (
    <Modal open={open} onClose={onClose} title="New vault">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); setBusy(true); void createVault(name).then(() => { toast("Vault created", "good"); setName(""); onClose(); }).catch((er) => toast(errorMessage(er), "critical")).finally(() => setBusy(false)); }}>
        <Field label="Name" hint="The name is encrypted with the vault key.">{(id) => <Input id={id} value={name} onChange={(e) => setName(e.target.value)} required autoFocus />}</Field>
        <Button type="submit" variant="primary" className="w-full" loading={busy}>Create</Button>
      </form>
    </Modal>
  );
}

/** Recipient lookup → out-of-band fingerprint verification → signcrypted share. */
export function ShareModal({ title, onClose, onShare, roles, expiry }: { title: string; onClose: () => void; onShare: (u: PublicUser, role: string, hours?: number) => Promise<void>; roles?: boolean; expiry?: boolean }) {
  const [email, setEmail] = useState(""), [user, setUser] = useState<PublicUser | null>(null), [verified, setVerified] = useState(false);
  const [role, setRole] = useState("read"), [hours, setHours] = useState(""), [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const toast = useToast();
  return (
    <Modal open onClose={onClose} title={title}>
      <div className="space-y-4">
        {err && <Alert tone="critical">{err}</Alert>}
        {!user ? (
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); setErr(null); void lookupUser(email).then(setUser).catch((er) => setErr(errorMessage(er))); }}>
            <Input type="email" placeholder="recipient@example.com" value={email} onChange={(e) => setEmail(e.target.value)} required aria-label="Recipient email" /><Button type="submit">Find</Button>
          </form>
        ) : (
          <>
            <p className="text-sm">Ask <span className="font-medium">{user.email}</span> to read you the fingerprint shown in their Security page. It must match exactly:</p>
            <Fingerprint value={user.fingerprint} />
            <label className="flex gap-2 text-sm"><input type="checkbox" checked={verified} onChange={(e) => setVerified(e.target.checked)} className="mt-0.5" />I verified this fingerprint with the recipient through another channel.</label>
            <p className="text-[12px] text-faint">This stops a compromised server from substituting its own key. The secret is encrypted to their key and signed with yours.</p>
            {roles && <Field label="Permission">{(id) => <Select id={id} value={role} onChange={(e) => setRole(e.target.value)}><option value="read">Can view</option><option value="write">Can edit</option><option value="manage">Can manage & share</option></Select>}</Field>}
            {expiry && <Field label="Expires after (hours, optional)">{(id) => <Input id={id} type="number" min={1} value={hours} onChange={(e) => setHours(e.target.value)} />}</Field>}
            <Button variant="primary" className="w-full" disabled={!verified} loading={busy}
              onClick={() => { setBusy(true); void onShare(user, role, hours ? Number(hours) : undefined).then(() => { toast("Shared securely", "good"); onClose(); }).catch((er) => setErr(errorMessage(er))).finally(() => setBusy(false)); }}>Share</Button>
          </>
        )}
      </div>
    </Modal>
  );
}
