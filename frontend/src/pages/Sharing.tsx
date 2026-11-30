import { useEffect, useState } from "react";
import { Link2, LifeBuoy, Send, Trash2, UserCheck } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { useSession, type PublicUser } from "../lib/session";
import { createLinkShare } from "../lib/crypto/sharing";
import * as V from "../lib/crypto/vault";
import { PublicIdentity } from "../lib/crypto/asymmetric";
import { utf8 } from "../lib/crypto/encoding";
import { typeDef } from "../lib/items";
import { Alert, Badge, Button, Card, CopyButton, Empty, Field, Fingerprint, Input, Modal, PageHeader, SecretInput, Tabs, TextArea, fmtDate, timeAgo, useToast } from "../components/ui";

export default function Sharing() {
  const [tab, setTab] = useState<"links" | "sent" | "emergency">("links");
  return (
    <>
      <PageHeader title="Sharing" subtitle="End-to-end encrypted. The server stores ciphertext and access rules — never the secrets." />
      <Tabs tabs={[{ id: "links", label: "Secure links" }, { id: "sent", label: "Shared items" }, { id: "emergency", label: "Emergency access" }]} value={tab} onChange={setTab} />
      <div className="mt-5">{tab === "links" ? <Links /> : tab === "sent" ? <Sent /> : <Emergency />}</div>
    </>
  );
}

function Links() {
  const [list, setList] = useState<any[]>([]);
  const [text, setText] = useState(""), [pw, setPw] = useState(""), [hours, setHours] = useState(24), [views, setViews] = useState<number | "">(1);
  const [url, setUrl] = useState<string | null>(null), [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const load = () => api<any[]>("GET", "/api/links").then(setList);
  useEffect(() => { void load(); }, []);
  const create = async () => {
    setBusy(true); setErr(null);
    try {
      await new Promise((r) => setTimeout(r, 20));
      const id = crypto.randomUUID();
      const { server, fragment } = createLinkShare(id, utf8(text), pw || null);
      await api("POST", "/api/links", { ...server, expires_in_hours: hours, max_views: views === "" ? null : views });
      setUrl(`${location.origin}${import.meta.env.BASE_URL}s/${id}#${fragment}`); setText(""); setPw(""); void load();
    } catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };
  return (
    <div className="grid lg:grid-cols-2 gap-5">
      <Card title="Send a secret" subtitle="Anyone with the link (and password, if set) can open it — no account needed.">
        <div className="space-y-4">
          {err && <Alert tone="critical">{err}</Alert>}
          <Field label="Secret">{(id) => <TextArea id={id} value={text} onChange={(e) => setText(e.target.value)} placeholder="e.g. Wi-Fi password, API token…" className="font-mono" />}</Field>
          <Field label="Password (optional)" hint="Send it through a different channel than the link.">{(id) => <SecretInput id={id} value={pw} onChange={setPw} autoComplete="new-password" />}</Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Expires after (hours)">{(id) => <Input id={id} type="number" min={1} max={720} value={hours} onChange={(e) => setHours(+e.target.value)} />}</Field>
            <Field label="Max views" hint="Empty = unlimited">{(id) => <Input id={id} type="number" min={1} max={1000} value={views} onChange={(e) => setViews(e.target.value ? +e.target.value : "")} />}</Field>
          </div>
          <Button variant="primary" className="w-full" disabled={!text} loading={busy} onClick={create}><Link2 className="size-4" />Create encrypted link</Button>
          {url && <div className="space-y-2"><Alert tone="good">Link created. It contains the key, so treat it like the secret itself.</Alert>
            <div className="flex items-center gap-2 rounded-lg bg-surface-2 border border-line p-2"><code className="flex-1 text-[12px] break-all">{url}</code><CopyButton value={url} /></div></div>}
        </div>
      </Card>
      <Card title="Active links">
        {list.length === 0 ? <Empty icon={Link2} title="No active links" /> : (
          <ul className="divide-y divide-[var(--border)]">{list.map((l) => (
            <li key={l.id} className="flex items-center gap-3 py-3 text-sm">
              <div className="flex-1 min-w-0"><p className="font-mono text-[12px] truncate">{l.id}</p>
                <p className="text-[12px] text-muted">{l.views}{l.max_views ? `/${l.max_views}` : ""} views · expires {timeAgo(l.expires_at).replace(" ago", "")} {l.password_protected && "· 🔒 password"}</p></div>
              <Button size="sm" variant="ghost" onClick={() => void api("POST", `/api/links/${l.id}/revoke`).then(load)}><Trash2 className="size-3.5" />Revoke</Button>
            </li>))}</ul>)}
      </Card>
    </div>
  );
}

function Sent() {
  const [list, setList] = useState<any[]>([]);
  const items = useSession((s) => s.items);
  const shared = useSession((s) => s.shared);
  const load = () => api<any[]>("GET", "/api/shares").then(setList);
  useEffect(() => { void load(); }, []);
  return (
    <div className="grid lg:grid-cols-2 gap-5">
      <Card title="Items you shared" subtitle="Revoking stops future access; it can't erase what was already seen.">
        {list.length === 0 ? <Empty icon={Send} title="Nothing shared yet">Open an item in the vault and choose Share.</Empty> : (
          <ul className="divide-y divide-[var(--border)]">{list.map((s) => (
            <li key={s.id} className="flex items-center gap-3 py-3 text-sm">
              <div className="flex-1 min-w-0"><p className="font-medium truncate">{items.find((i) => i.id === s.item_id)?.data.name ?? "Item"}</p>
                <p className="text-[12px] text-muted">to {s.recipient.email} · {s.last_accessed_at ? `opened ${timeAgo(s.last_accessed_at)}` : "not opened yet"}{s.expires_at ? ` · expires ${fmtDate(s.expires_at)}` : ""}</p></div>
              <Button size="sm" variant="ghost" onClick={() => void api("POST", `/api/shares/${s.id}/revoke`).then(load)}>Revoke</Button>
            </li>))}</ul>)}
      </Card>
      <Card title="Shared with you">
        {shared.length === 0 ? <Empty title="No items shared with you" /> : (
          <ul className="divide-y divide-[var(--border)]">{shared.map((s) => (
            <li key={s.shareId} className="py-3 text-sm"><p className="font-medium">{s.item.data.name}</p><p className="text-[12px] text-muted">from {s.sender.email} · signature verified</p></li>))}</ul>)}
      </Card>
    </div>
  );
}

function Emergency() {
  const me = useSession((s) => s.account)!;
  const [data, setData] = useState<{ granted: any[]; received: any[] }>({ granted: [], received: [] });
  const [email, setEmail] = useState(""), [wait, setWait] = useState(7), [err, setErr] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<any>(null), [viewing, setViewing] = useState<any>(null);
  const toast = useToast();
  const load = () => api<any>("GET", "/api/emergency").then(setData);
  useEffect(() => { void load(); }, []);
  const act = (p: Promise<unknown>, msg: string) => p.then(() => { toast(msg, "good"); void load(); }).catch((e) => toast(errorMessage(e), "critical"));

  const openVault = async (e: any) => {
    try {
      const d = await api<any>("GET", `/api/emergency/${e.id}/vault`);
      const grantor = PublicIdentity.fromJSON(d.grantor.public_identity);
      const accountKey = V.openEmergencyKey(d.sealed_account_key, d.grantor.account_id, me, grantor);
      const acct = { accountId: d.grantor.account_id, accountKey, identity: null as any };
      const keys = new Map(d.vaults.map((v: any) => [v.id, V.unwrapVaultKey(acct, v.id, v.wrapped_key)]));
      setViewing({ grantor: d.grantor.email, items: d.items.map((i: any) => V.decryptItem(keys.get(i.vault_id) as Uint8Array, i.vault_id, i)) });
    } catch (er) { toast(errorMessage(er), "critical"); }
  };

  return (
    <div className="space-y-5">
      <Alert tone="accent" title="How it works">A trusted contact can request read-only access to your vault. Unless you reject it, access is granted after the waiting period. Your account key is signcrypted to their key, so the server never sees it.</Alert>
      <div className="grid lg:grid-cols-2 gap-5">
        <Card title="Your emergency contacts">
          <form className="flex flex-wrap gap-2 mb-4" onSubmit={(e) => { e.preventDefault(); setErr(null); api("POST", "/api/emergency", { email, wait_days: wait }).then(() => { setEmail(""); void load(); }).catch((er) => setErr(errorMessage(er))); }}>
            <Input className="flex-1 min-w-40" type="email" placeholder="contact@example.com" value={email} onChange={(e) => setEmail(e.target.value)} required aria-label="Contact email" />
            <Input className="w-24" type="number" min={1} max={90} value={wait} onChange={(e) => setWait(+e.target.value)} aria-label="Waiting days" title="Waiting period (days)" />
            <Button type="submit"><LifeBuoy className="size-4" />Invite</Button>
          </form>
          {err && <Alert tone="critical">{err}</Alert>}
          <ul className="divide-y divide-[var(--border)]">{data.granted.map((g) => (
            <li key={g.id} className="py-3 text-sm flex flex-wrap items-center gap-2">
              <span className="font-medium">{g.grantee_email}</span><Badge tone={g.status === "recovery_requested" ? "critical" : g.status === "confirmed" ? "good" : "neutral"}>{g.status.replace("_", " ")}</Badge><span className="text-[12px] text-faint">{g.wait_days}d wait</span>
              <span className="ml-auto flex gap-1">
                {g.status === "accepted" && <Button size="sm" variant="primary" onClick={() => setConfirming(g)}><UserCheck className="size-3.5" />Confirm</Button>}
                {g.status === "recovery_requested" && <><Button size="sm" onClick={() => act(api("POST", `/api/emergency/${g.id}/approve`), "Approved")}>Approve now</Button><Button size="sm" variant="danger" onClick={() => act(api("POST", `/api/emergency/${g.id}/reject`), "Rejected")}>Reject</Button></>}
                <Button size="sm" variant="ghost" onClick={() => act(api("DELETE", `/api/emergency/${g.id}`), "Removed")}>Remove</Button>
              </span>
              {g.status === "recovery_requested" && <p className="w-full text-[12px] text-critical">Access will be granted automatically {fmtDate(g.auto_approve_at)}.</p>}
            </li>))}</ul>
        </Card>
        <Card title="People who trust you">
          {data.received.length === 0 ? <Empty title="No one has named you yet" /> : <ul className="divide-y divide-[var(--border)]">{data.received.map((g) => (
            <li key={g.id} className="py-3 text-sm flex flex-wrap items-center gap-2">
              <span className="font-medium">{g.grantor_email}</span><Badge>{g.status.replace("_", " ")}</Badge>
              <span className="ml-auto flex gap-1">
                {g.status === "invited" && <Button size="sm" onClick={() => act(api("POST", `/api/emergency/${g.id}/accept`), "Accepted")}>Accept</Button>}
                {(g.status === "confirmed" || g.status === "recovery_rejected") && <Button size="sm" variant="danger" onClick={() => confirm(`Request emergency access to ${g.grantor_email}'s vault? They will be notified.`) && act(api("POST", `/api/emergency/${g.id}/request`), "Requested")}>Request access</Button>}
                {g.status === "recovery_approved" && <Button size="sm" variant="primary" onClick={() => void openVault(g)}>Open vault</Button>}
              </span>
              {g.status === "recovery_requested" && <p className="w-full text-[12px] text-muted">Available {fmtDate(g.auto_approve_at)} unless rejected.</p>}
            </li>))}</ul>}
        </Card>
      </div>
      {confirming && <Modal open onClose={() => setConfirming(null)} title="Confirm emergency contact">
        <div className="space-y-4 text-sm"><p>Verify {confirming.grantee_email}'s fingerprint with them directly:</p><Fingerprint value={confirming.other.fingerprint} />
          <Button variant="primary" className="w-full" onClick={() => { const u: PublicUser = confirming.other; act(api("POST", `/api/emergency/${confirming.id}/confirm`, { sealed_account_key: V.sealEmergencyKey(me, u.account_id, PublicIdentity.fromJSON(u.public_identity)) }), "Confirmed"); setConfirming(null); }}>Fingerprint matches — confirm</Button></div>
      </Modal>}
      {viewing && <Modal open wide onClose={() => setViewing(null)} title={`${viewing.grantor}'s vault (read-only)`}>
        <ul className="divide-y divide-[var(--border)]">{viewing.items.map((d: any, i: number) => { const T = typeDef(d.type); return (
          <li key={i} className="py-3 text-sm"><p className="font-medium flex items-center gap-2"><T.icon className="size-4 text-muted" />{d.name}</p>
            <div className="mt-1 grid grid-cols-[120px_1fr] gap-x-3 text-[13px]">{T.fields.filter((f) => d[f.key]).map((f) => <><span className="text-muted" key={f.key + "l"}>{f.label}</span><span key={f.key} className="break-all font-mono">{Array.isArray(d[f.key]) ? d[f.key].join(", ") : String(d[f.key])}</span></>)}</div></li>); })}</ul>
      </Modal>}
    </div>
  );
}
