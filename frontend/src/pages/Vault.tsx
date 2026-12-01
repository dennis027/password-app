import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { Copy, Eye, FolderPlus, Globe, History, KeyRound, Paperclip, Plus, RotateCcw, Share2, Star, Trash2, Users, WandSparkles, Pencil, ExternalLink, Download, Inbox, Upload, X } from "lucide-react";
import { ITEM_TYPES, hostOf, typeDef, type ItemData } from "../lib/items";
import { attachmentMeta, createVault, downloadAttachment, lookupUser, renameVault, restoreItem, rotateVault, saveItem, shareItem, shareVault, trashItem, uploadAttachment, useSession, type ItemView, type PublicUser } from "../lib/session";
import { errorMessage } from "../lib/api";
import { totpCode } from "../lib/crypto/totp";
import { generatePassword, DEFAULT_POLICY } from "../lib/crypto/generator";
import { Alert, Avatar, Badge, Button, CopyButton, Empty, Field, Fingerprint, Input, Modal, PageHeader, RowMenu, SearchInput, SecretInput, Select, StrengthMeter, Tabs, Td, TextArea, Th, cx, fmtBytes, fmtDate, timeAgo, useToast } from "../components/ui";
import { Stat } from "../components/charts";
import { secureCopy } from "../lib/clipboard";

type Tab = "all" | "favorites" | "shared" | "trash";

export default function Vault() {
  const items = useSession((s) => s.items), vaults = useSession((s) => s.vaults), shared = useSession((s) => s.shared), offline = useSession((s) => s.offline);
  const [params, setParams] = useSearchParams();
  const [tab, setTab] = useState<Tab>("all");
  const [vaultF, setVaultF] = useState(params.get("vault") ?? "");
  const [typeF, setTypeF] = useState("");
  const [folderF, setFolderF] = useState("");
  const [q, setQ] = useState(params.get("q") ?? "");
  const [selected, setSelected] = useState<string | null>(params.get("item"));
  const [editing, setEditing] = useState<ItemView | "new" | null>(params.get("new") ? "new" : null);
  const [newVault, setNewVault] = useState(false);
  const [shareVaultId, setShareVaultId] = useState<string | null>(null);
  const toast = useToast();

  // The header search, vault switcher and setup guide navigate here with ?q= / ?vault= / ?new=1.
  useEffect(() => {
    setQ(params.get("q") ?? ""); setVaultF(params.get("vault") ?? "");
    if (params.get("new")) setEditing("new");
  }, [params]);
  const updateParams = (patch: Record<string, string | null>) => setParams((prev) => {
    const next = new URLSearchParams(prev);
    for (const [k, v] of Object.entries(patch)) v ? next.set(k, v) : next.delete(k);
    return next;
  }, { replace: true });
  useEffect(() => { updateParams({ item: selected, new: null }); }, [selected]); // eslint-disable-line react-hooks/exhaustive-deps

  const active = useMemo(() => items.filter((i) => !i.deleted), [items]);
  const folders = useMemo(() => [...new Set(active.map((i) => i.data.folder).filter(Boolean) as string[])].sort(), [active]);
  const counts = { all: active.length, favorites: active.filter((i) => i.data.favorite).length, shared: shared.length, trash: items.length - active.length };

  const list = useMemo(() => {
    let base: (ItemView & { sharedFrom?: string })[] = tab === "shared" ? shared.map((s) => ({ ...s.item, sharedFrom: s.sender.email })) : items;
    base = base.filter((i) => (tab === "trash" ? i.deleted : !i.deleted));
    if (tab === "favorites") base = base.filter((i) => i.data.favorite);
    if (vaultF && tab !== "shared") base = base.filter((i) => i.vaultId === vaultF);
    if (typeF) base = base.filter((i) => i.data.type === typeF);
    if (folderF) base = base.filter((i) => i.data.folder === folderF);
    const needle = q.trim().toLowerCase();
    if (needle) base = base.filter((i) => [i.data.name, i.data.username, i.data.email, i.data.notes, ...(i.data.urls ?? []), ...(i.data.tags ?? []), i.data.folder, i.data.service, i.data.ssid, i.data.host]
      .some((v) => typeof v === "string" && v.toLowerCase().includes(needle)));
    return base.sort((a, b) => Number(!!b.data.favorite) - Number(!!a.data.favorite) || (a.data.name ?? "").localeCompare(b.data.name ?? ""));
  }, [items, shared, tab, vaultF, typeF, folderF, q]);

  const current = list.find((i) => i.id === selected) ?? [...items, ...shared.map((s) => s.item)].find((i) => i.id === selected) ?? null;
  useEffect(() => {
    if (!current) return;
    const k = (e: KeyboardEvent) => e.key === "Escape" && !editing && setSelected(null);
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [current, editing]);

  const vault = vaults.find((v) => v.id === vaultF);
  const secs = useSession((s) => s.profile?.settings?.clipboard_clear_seconds ?? 30);
  const copy = (value: string, what: string) => void secureCopy(value, secs).then(() => toast(`${what} copied — clipboard clears in ${secs}s`, "good"));
  const writable = (i: ItemView) => tab !== "shared" && !offline && vaults.find((v) => v.id === i.vaultId)?.role !== "read";
  const isShared = (i: ItemView) => shared.some((s) => s.item.id === i.id);

  return (
    <>
      <PageHeader title="Vault" subtitle="Everything you store, decrypted only on this device."
        actions={<>
          <Button variant="outline" onClick={() => setNewVault(true)} disabled={offline}><FolderPlus className="size-4" />New vault</Button>
          <Button variant="primary" onClick={() => setEditing("new")} disabled={offline}><Plus className="size-4" />Add item</Button>
        </>} />

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
        <Stat label="Items" value={counts.all} sub={`${vaults.length} vault${vaults.length === 1 ? "" : "s"}`} icon={KeyRound} tone="blue" />
        <Stat label="Logins" value={active.filter((i) => i.data.type === "login").length} sub="Websites & apps" icon={Globe} tone="green" />
        <Stat label="Favorites" value={counts.favorites} sub="Pinned to the top" icon={Star} tone="purple" />
        <Stat label="Shared with me" value={counts.shared} sub="Read-only copies" icon={Users} tone="pink" />
      </div>

      <section className="bg-surface border border-line rounded-2xl" style={{ boxShadow: "var(--shadow)" }}>
        <div className="flex flex-wrap items-center gap-3 p-5 pb-3">
          <Tabs<Tab> value={tab} onChange={(t) => { setTab(t); setSelected(null); }}
            tabs={[{ id: "all", label: "All", count: counts.all }, { id: "favorites", label: "Favorites", count: counts.favorites }, { id: "shared", label: "Shared with me", count: counts.shared }, { id: "trash", label: "Trash", count: counts.trash }]} />
          <SearchInput className="w-full md:w-80 md:ml-auto" placeholder="Search name, username, URL or tag" aria-label="Search vault" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <div className="flex flex-wrap items-center gap-2 px-5 pb-5">
          <Select aria-label="Vault" value={vaultF} onChange={(e) => { setVaultF(e.target.value); updateParams({ vault: e.target.value || null }); }} className="w-full! sm:w-48! h-10 rounded-xl bg-surface" disabled={tab === "shared"}>
            <option value="">All vaults</option>{vaults.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
          </Select>
          <Select aria-label="Type" value={typeF} onChange={(e) => setTypeF(e.target.value)} className="w-full! sm:w-44! h-10 rounded-xl bg-surface">
            <option value="">All types</option>{ITEM_TYPES.map((t) => <option key={t.type} value={t.type}>{t.label}</option>)}
          </Select>
          {folders.length > 0 && <Select aria-label="Folder" value={folderF} onChange={(e) => setFolderF(e.target.value)} className="w-full! sm:w-44! h-10 rounded-xl bg-surface">
            <option value="">All folders</option>{folders.map((f) => <option key={f} value={f}>{f}</option>)}
          </Select>}
          {(vaultF || typeF || folderF) && <Button size="sm" variant="ghost" onClick={() => { setVaultF(""); setTypeF(""); setFolderF(""); updateParams({ vault: null }); }}>Clear filters</Button>}
        </div>

        {vault && tab !== "shared" && (
          <div className="px-5 pb-4 space-y-2">
            {vault.blocked && <Alert tone="warn">Your organization requires two-step verification to open this collection. Enable it in Security.</Alert>}
            {vault.rotationRecommended && vault.role === "manage" && <Alert tone="warn" title="Key rotation recommended">Someone who had access was removed. Rotate the vault key so they can't decrypt future changes.<div className="mt-2"><RotateButton vaultId={vault.id} /></div></Alert>}
            {vault.role === "manage" && !vault.blocked && <div className="flex gap-2">
              <Button size="sm" variant="soft" onClick={() => setShareVaultId(vault.id)}><Share2 className="size-3.5" />Share vault</Button>
              {vault.kind === "personal" && <Button size="sm" variant="ghost" onClick={() => { const n = prompt("Rename vault", vault.name); if (n) void renameVault(vault.id, n); }}><Pencil className="size-3.5" />Rename</Button>}
            </div>}
          </div>
        )}

        <div className="overflow-x-auto border-t border-line">
          <table className="w-full text-sm">
            <thead><tr><Th>Item</Th><Th className="hidden md:table-cell">Details</Th><Th className="hidden lg:table-cell">Vault</Th><Th className="hidden sm:table-cell">Status</Th><Th><span className="sr-only">Actions</span></Th></tr></thead>
            <tbody>
              {list.map((i) => {
                const T = typeDef(i.data.type);
                const v = vaults.find((x) => x.id === i.vaultId);
                const primary = T.primary ? i.data[T.primary] : undefined;
                const user = (i.data.username ?? i.data.email) as string | undefined;
                const host = hostOf(i.data.urls?.[0]);
                const canWrite = writable(i);
                return (
                  <tr key={i.id} onClick={() => setSelected(i.id)} className={cx("border-t border-line cursor-pointer transition-colors", selected === i.id ? "bg-accent-soft/50" : "hover:bg-surface-2/60")}>
                    <Td>
                      <div className="flex items-center gap-3 min-w-0">
                        <Avatar icon={T.icon} />
                        <div className="min-w-0">
                          <p className="font-semibold truncate flex items-center gap-1.5">{i.data.name || "Untitled"}{i.data.favorite && <Star className="size-3.5 fill-current text-warn shrink-0" />}</p>
                          <p className="text-[12px] text-muted truncate">{T.label}{i.data.folder ? ` · ${i.data.folder}` : ""}</p>
                        </div>
                      </div>
                    </Td>
                    <Td className="hidden md:table-cell max-w-64">
                      <p className="truncate">{String(i.data[T.subtitle ?? "username"] ?? user ?? "") || "—"}</p>
                      {host && <p className="text-[12px] text-muted truncate">{host}</p>}
                    </Td>
                    <Td className="hidden lg:table-cell">
                      <p className="truncate">{(i as any).sharedFrom ? "Shared item" : v?.name ?? "—"}</p>
                      <p className="text-[12px] text-muted truncate">{(i as any).sharedFrom ? `from ${(i as any).sharedFrom}` : v?.kind === "org" ? v.orgName ?? "Organization" : "Personal"}</p>
                    </Td>
                    <Td className="hidden sm:table-cell">
                      {i.deleted ? <Badge tone="critical">In trash</Badge> : (i as any).sharedFrom || isShared(i) ? <Badge tone="accent">Shared</Badge> : <Badge tone="good">Updated {timeAgo(i.updatedAt)}</Badge>}
                    </Td>
                    <Td>
                      <div className="flex items-center justify-end gap-1.5" onClick={(e) => e.stopPropagation()}>
                        <Button size="sm" variant="soft" onClick={() => setSelected(i.id)}><Eye className="size-3.5" />Open</Button>
                        <RowMenu items={[
                          !i.deleted && typeof primary === "string" && !!primary && { label: `Copy ${T.fields.find((f) => f.key === T.primary)?.label.toLowerCase() ?? "secret"}`, icon: Copy, onClick: () => copy(primary, "Secret") },
                          !i.deleted && !!user && { label: "Copy username", icon: Copy, onClick: () => copy(user!, "Username") },
                          canWrite && !i.deleted && { label: "Edit", icon: Pencil, onClick: () => setEditing(i) },
                          canWrite && !i.deleted && { label: i.data.favorite ? "Remove from favorites" : "Add to favorites", icon: Star, onClick: () => void saveItem(i.vaultId, { ...i.data, favorite: !i.data.favorite }, i) },
                          canWrite && i.deleted && { label: "Restore", icon: RotateCcw, onClick: () => void restoreItem(i).then(() => toast("Restored", "good")) },
                          canWrite && !i.deleted && { label: "Move to trash", icon: Trash2, danger: true, onClick: () => void trashItem(i).then(() => toast("Moved to trash")) },
                        ]} />
                      </div>
                    </Td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {list.length === 0 && <Empty icon={Inbox} title={q ? "No matches" : tab === "trash" ? "Trash is empty" : "Nothing here yet"}>{!q && tab === "all" && "Add your first login, card, or secure note."}</Empty>}
        </div>
      </section>

      {current && (
        <div className="fixed inset-0 z-40 bg-black/40 backdrop-blur-[1px]" onMouseDown={(e) => e.target === e.currentTarget && setSelected(null)}>
          <div className="absolute right-0 top-0 h-full w-full max-w-2xl overflow-y-auto bg-bg p-4 sm:p-6 border-l border-line shadow-2xl">
            <ItemDetail key={current.id} item={current} readOnly={tab === "shared" || isShared(current) || offline} onBack={() => setSelected(null)} onEdit={() => setEditing(current)} />
          </div>
        </div>
      )}
      {editing && <ItemEditor item={editing === "new" ? null : editing} defaultVault={vaultF || undefined} onClose={(saved) => { setEditing(null); updateParams({ new: null }); if (saved) setSelected(saved); }} />}
      <NewVaultModal open={newVault} onClose={() => setNewVault(false)} />
      {shareVaultId && <ShareModal title="Share vault" onClose={() => setShareVaultId(null)} roles onShare={(u, role) => shareVault(shareVaultId, u, role)} />}
    </>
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
        <button onClick={onBack} className="p-2 rounded-lg hover:bg-surface-2 text-muted" aria-label="Close"><X className="size-4" /></button>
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
