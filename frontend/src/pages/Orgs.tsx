import { useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { Building2, Download, FolderPlus, Plus, ShieldCheck, Trash2, UserPlus, Users } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { getState, rotateVault, sync, useSession } from "../lib/session";
import * as V from "../lib/crypto/vault";
import { PublicIdentity } from "../lib/crypto/asymmetric";
import { Alert, Badge, Button, Card, Empty, Field, Fingerprint, Input, Modal, PageHeader, Select, Spinner, Tabs, Toggle, fmtDate, useToast } from "../components/ui";
import { BarList, Stat } from "../components/charts";
import { download } from "../lib/importExport";

export default function Orgs() {
  const [orgs, setOrgs] = useState<any[] | null>(null), [creating, setCreating] = useState(false);
  const toast = useToast();
  const load = () => api<any[]>("GET", "/api/orgs").then(setOrgs);
  useEffect(() => { void load(); }, []);
  return (
    <>
      <PageHeader title="Organizations" subtitle="Families, teams, and enterprises share encrypted collections. Keys are exchanged member-to-member; the server never holds them."
        actions={<Button variant="primary" onClick={() => setCreating(true)}><Plus className="size-4" />New organization</Button>} />
      {!orgs ? <Spinner /> : orgs.length === 0 ? <Card><Empty icon={Building2} title="No organizations yet">Create one for your family or team.</Empty></Card> : (
        <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
          {orgs.map((o) => (
            <Card key={o.id}>
              <div className="flex items-start gap-3"><div className="size-10 rounded-xl bg-accent-soft grid place-items-center"><Building2 className="size-5 text-accent" /></div>
                <div className="flex-1 min-w-0"><p className="font-semibold truncate">{o.name}</p><p className="text-[12px] text-muted capitalize">{o.kind} · {o.plan} plan</p></div><Badge tone={o.status === "confirmed" ? "good" : "warn"}>{o.status === "confirmed" ? o.role : o.status}</Badge></div>
              <div className="mt-4">
                {o.status === "invited" ? <Button size="sm" variant="primary" onClick={() => void api("POST", `/api/orgs/${o.id}/accept`).then(() => { toast("Accepted — an admin must now confirm you", "good"); void load(); })}>Accept invitation</Button>
                  : o.status === "accepted" ? <p className="text-[13px] text-muted">Waiting for an admin to verify your fingerprint and grant access.</p>
                  : <Link to={`/orgs/${o.id}`} className="text-sm text-accent">Open →</Link>}
              </div>
            </Card>
          ))}
        </div>
      )}
      {creating && <CreateOrg onClose={() => { setCreating(false); void load(); }} />}
    </>
  );
}

function CreateOrg({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState(""), [kind, setKind] = useState("business"), [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const go = async () => {
    setBusy(true); setErr(null);
    try {
      const a = getState().account!;
      const cid = crypto.randomUUID(), ck = V.newKey();
      await api("POST", "/api/orgs", { name, kind, collection_id: cid, collection_name_ciphertext: V.encryptVaultName(ck, cid, "Shared"),
        collection_wrapped_key: V.shareVaultKey(ck, cid, a.identity, a.accountId, a.identity.public) });
      await sync(); onClose();
    } catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };
  return (
    <Modal open onClose={onClose} title="New organization">
      <div className="space-y-4">
        {err && <Alert tone="critical">{err}</Alert>}
        <Field label="Name">{(id) => <Input id={id} value={name} onChange={(e) => setName(e.target.value)} autoFocus />}</Field>
        <Field label="Type" hint="Business and Enterprise start with a 14-day trial and enforce two-step verification by default.">{(id) => <Select id={id} value={kind} onChange={(e) => setKind(e.target.value)}><option value="family">Family (up to 6)</option><option value="business">Business</option><option value="enterprise">Enterprise</option></Select>}</Field>
        <Button variant="primary" className="w-full" disabled={!name} loading={busy} onClick={go}>Create</Button>
      </div>
    </Modal>
  );
}

export function OrgDetail() {
  const { id } = useParams();
  const [org, setOrg] = useState<any>(null), [tab, setTab] = useState<"overview" | "members" | "collections" | "policies" | "audit">("collections");
  const [err, setErr] = useState<string | null>(null);
  const load = () => api<any>("GET", `/api/orgs/${id}`).then(setOrg).catch((e) => setErr(errorMessage(e)));
  useEffect(() => { void load(); }, [id]);
  if (err) return <Alert tone="critical">{err}</Alert>;
  if (!org) return <Spinner />;
  const admin = ["owner", "admin"].includes(org.role), manager = admin || org.role === "manager";
  const tabs = [{ id: "collections" as const, label: "Collections" }, ...(manager ? [{ id: "members" as const, label: "Members", count: org.members?.length }] : []),
    ...(admin ? [{ id: "overview" as const, label: "Security dashboard" }, { id: "policies" as const, label: "Policies" }, { id: "audit" as const, label: "Audit log" }] : [])];
  return (
    <>
      <PageHeader title={org.name} subtitle={<><span className="capitalize">{org.kind}</span> · {org.subscription?.plan} plan ({org.subscription?.status}) · you are {org.role}</>} />
      <Tabs tabs={tabs} value={tab} onChange={setTab} />
      <div className="mt-5">
        {tab === "overview" && <OrgDashboard id={id!} />}
        {tab === "members" && <Members org={org} reload={load} admin={admin} />}
        {tab === "collections" && <Collections org={org} reload={load} manager={manager} admin={admin} />}
        {tab === "policies" && <Policies org={org} reload={load} />}
        {tab === "audit" && <OrgAudit org={org} />}
      </div>
    </>
  );
}

function OrgDashboard({ id }: { id: string }) {
  const [d, setD] = useState<any>(null);
  useEffect(() => { void api("GET", `/api/orgs/${id}/dashboard`).then(setD); }, [id]);
  if (!d) return <Spinner />;
  const mfaPct = d.members.confirmed ? Math.round((100 * d.members.mfa_enabled) / d.members.confirmed) : 0;
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <Stat label="Members" value={d.members.confirmed} sub={`${d.members.pending} pending`} icon={Users} tone="blue" />
        <Stat label="MFA adoption" value={`${mfaPct}%`} sub={`${d.members.mfa_enabled} of ${d.members.confirmed}`} icon={ShieldCheck} tone="green" />
        <Stat label="Avg. password health" value={d.health.avg ? Math.round(d.health.avg) : "—"} sub={`${d.health.reporting} member(s) reporting`} tone="purple" />
        <Stat label="Failed sign-ins (7d)" value={d.logins_7d.failed} sub={`${d.logins_7d.high_risk} high-risk`} tone="pink" />
      </div>
      <div className="grid lg:grid-cols-2 gap-5">
        <Card title="Credential risk across members" subtitle="Aggregate counts reported by members' clients (no credential data).">
          <BarList rows={[{ key: "w", label: "Weak passwords", value: d.health.weak ?? 0 }, { key: "r", label: "Reused passwords", value: d.health.reused ?? 0 }, { key: "b", label: "Breached passwords", value: d.health.breached ?? 0 }]} />
        </Card>
        <Card title="Compliance">
          <ul className="space-y-2 text-sm">
            <li className="flex justify-between"><span>Collections needing key rotation</span><Badge tone={d.collections.needing_rotation ? "warn" : "good"} icon>{d.collections.needing_rotation}</Badge></li>
            <li className="flex justify-between"><span>Members violating MFA policy</span><Badge tone={d.non_compliant.length ? "critical" : "good"} icon>{d.non_compliant.length}</Badge></li>
            {d.non_compliant.map((e: string) => <li key={e} className="text-[12px] text-muted pl-2">• {e}</li>)}
            <li className="flex justify-between"><span>Shared items</span><span className="tabular">{d.collections.items}</span></li>
          </ul>
        </Card>
      </div>
    </div>
  );
}

function Members({ org, reload, admin }: { org: any; reload: () => void; admin: boolean }) {
  const [email, setEmail] = useState(""), [role, setRole] = useState("member"), [confirming, setConfirming] = useState<any>(null), [err, setErr] = useState<string | null>(null);
  const vaults = useSession((s) => s.vaults.filter((v) => v.orgId === org.id && v.key && v.role === "manage"));
  const toast = useToast();
  const act = (p: Promise<any>, msg: string) => p.then((r) => { toast(msg, "good"); reload(); return r; }).catch((e) => setErr(errorMessage(e)));
  const confirmMember = (m: any) => {
    const pub = PublicIdentity.fromJSON(m.public.public_identity), a = getState().account!;
    void act(api("POST", `/api/orgs/${org.id}/members/${m.id}/confirm`, { grants: vaults.map((v) => ({ vault_id: v.id, role: "write", wrapped_key: V.shareVaultKey(v.key!, v.id, a.identity, m.public.account_id, pub) })) }), "Member confirmed");
    setConfirming(null);
  };
  return (
    <div className="space-y-4">
      {err && <Alert tone="critical">{err}</Alert>}
      {admin && <Card title="Invite member">
        <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); void act(api("POST", `/api/orgs/${org.id}/invite`, { email, role }), "Invitation sent").then(() => setEmail("")); }}>
          <Input type="email" className="flex-1 min-w-52" placeholder="person@company.com" value={email} onChange={(e) => setEmail(e.target.value)} required aria-label="Email" />
          <Select className="w-36" value={role} onChange={(e) => setRole(e.target.value)} aria-label="Role">{["member", "manager", "admin", ...(org.role === "owner" ? ["owner"] : [])].map((r) => <option key={r}>{r}</option>)}</Select>
          <Button type="submit" variant="primary"><UserPlus className="size-4" />Invite</Button>
        </form>
      </Card>}
      <Card>
        <div className="overflow-x-auto"><table className="w-full text-sm">
          <thead><tr className="text-left text-[12px] text-muted"><th className="py-2 font-medium">Member</th><th className="font-medium">Role</th><th className="font-medium">Status</th><th className="font-medium">MFA</th><th /></tr></thead>
          <tbody>{org.members.map((m: any) => (
            <tr key={m.id} className="border-t border-line">
              <td className="py-2.5">{m.email}</td>
              <td>{admin && m.status === "confirmed" ? <Select className="h-8 w-32" value={m.role} onChange={(e) => void act(api("PATCH", `/api/orgs/${org.id}/members/${m.id}`, { role: e.target.value }), "Role updated")}>{["member", "manager", "admin", "owner"].map((r) => <option key={r}>{r}</option>)}</Select> : m.role}</td>
              <td><Badge tone={m.status === "confirmed" ? "good" : "warn"}>{m.status}</Badge></td>
              <td>{m.mfa_enabled === null ? "—" : m.mfa_enabled ? <Badge tone="good" icon>on</Badge> : <Badge tone="critical" icon>off</Badge>}</td>
              <td className="text-right space-x-1 whitespace-nowrap">
                {admin && m.status === "accepted" && <Button size="sm" variant="primary" onClick={() => setConfirming(m)}>Confirm</Button>}
                {admin && <Button size="sm" variant="ghost" onClick={() => confirm(`Remove ${m.email}? Their access is revoked and affected collections are flagged for key rotation.`) && void act(api("DELETE", `/api/orgs/${org.id}/members/${m.id}`), "Member removed").then(() => sync())}><Trash2 className="size-3.5" /></Button>}
              </td>
            </tr>))}</tbody>
        </table></div>
      </Card>
      {confirming && <Modal open onClose={() => setConfirming(null)} title={`Confirm ${confirming.email}`}>
        <div className="space-y-4 text-sm">
          <p>Ask them to read the fingerprint from their Security page. Only confirm if it matches exactly — this protects against a compromised server substituting keys.</p>
          <Fingerprint value={confirming.public.fingerprint} />
          <p className="text-muted">They'll receive keys for {vaults.length} collection(s) you manage.</p>
          <Button variant="primary" className="w-full" onClick={() => confirmMember(confirming)}>Fingerprint matches — confirm</Button>
        </div>
      </Modal>}
    </div>
  );
}

function Collections({ org, reload, manager, admin }: { org: any; reload: () => void; manager: boolean; admin: boolean }) {
  const vaults = useSession((s) => s.vaults.filter((v) => v.orgId === org.id));
  const [creating, setCreating] = useState(false), [name, setName] = useState(""), [picked, setPicked] = useState<string[]>([]);
  const toast = useToast();
  const confirmed = (org.members ?? []).filter((m: any) => m.status === "confirmed" && m.public);
  const create = async () => {
    try {
      const a = getState().account!, id = crypto.randomUUID(), k = V.newKey();
      const grants = [{ account_id: a.accountId, role: "manage", wrapped_key: V.shareVaultKey(k, id, a.identity, a.accountId, a.identity.public) },
        ...confirmed.filter((m: any) => picked.includes(m.public.account_id) && m.public.account_id !== a.accountId).map((m: any) => ({ account_id: m.public.account_id, role: "write",
          wrapped_key: V.shareVaultKey(k, id, a.identity, m.public.account_id, PublicIdentity.fromJSON(m.public.public_identity)) }))];
      await api("POST", `/api/orgs/${org.id}/collections`, { id, name_ciphertext: V.encryptVaultName(k, id, name), grants });
      await sync(); reload(); setCreating(false); setName(""); setPicked([]); toast("Collection created", "good");
    } catch (e) { toast(errorMessage(e), "critical"); }
  };
  return (
    <div className="space-y-4">
      {manager && <div><Button onClick={() => setCreating(true)}><FolderPlus className="size-4" />New collection</Button></div>}
      <div className="grid md:grid-cols-2 gap-4">
        {org.collections.map((c: any) => { const v = vaults.find((x) => x.id === c.id); return (
          <Card key={c.id}>
            <div className="flex items-start gap-3">
              <div className="flex-1"><p className="font-medium">{v?.name ?? "🔒 No access"}</p><p className="text-[12px] text-muted">{c.items} items · {c.members} members{v ? ` · your role: ${v.role}` : ""}</p></div>
              {c.rotation_recommended && <Badge tone="warn" icon>rotate key</Badge>}
            </div>
            <div className="flex gap-2 mt-3">
              {v && <Link to="/vault" className="text-sm text-accent">Open in vault →</Link>}
              {v?.role === "manage" && c.rotation_recommended && <Button size="sm" variant="primary" onClick={() => void rotateVault(c.id).then(() => { toast("Key rotated", "good"); reload(); }).catch((e) => toast(errorMessage(e), "critical"))}>Rotate now</Button>}
              {admin && <Button size="sm" variant="ghost" className="ml-auto" onClick={() => confirm("Delete this collection and all its items?") && void api("DELETE", `/api/orgs/${org.id}/collections/${c.id}`).then(() => { void sync(); reload(); })}><Trash2 className="size-3.5" /></Button>}
            </div>
          </Card>); })}
      </div>
      {creating && <Modal open onClose={() => setCreating(false)} title="New collection">
        <div className="space-y-4">
          <Field label="Name">{(id) => <Input id={id} value={name} onChange={(e) => setName(e.target.value)} autoFocus />}</Field>
          <p className="text-[13px] font-medium text-muted">Give access to</p>
          {confirmed.length === 0 && <p className="text-sm text-muted">No other confirmed members yet.</p>}
          {confirmed.map((m: any) => <label key={m.id} className="flex gap-2 text-sm"><input type="checkbox" checked={picked.includes(m.public.account_id)} onChange={(e) => setPicked(e.target.checked ? [...picked, m.public.account_id] : picked.filter((x) => x !== m.public.account_id))} />{m.email}</label>)}
          <Button variant="primary" className="w-full" disabled={!name} onClick={() => void create()}>Create</Button>
        </div>
      </Modal>}
    </div>
  );
}

function Policies({ org, reload }: { org: any; reload: () => void }) {
  const [p, setP] = useState<any>(org.policies), [err, setErr] = useState<string | null>(null);
  const toast = useToast();
  const save = (next: any) => { setP(next); api("PATCH", `/api/orgs/${org.id}`, { policies: next }).then(() => { toast("Policy saved", "good"); reload(); }).catch((e) => { setErr(errorMessage(e)); setP(org.policies); }); };
  if (org.kind === "family") return <Alert tone="accent">Security policies are available on Business and Enterprise organizations.</Alert>;
  return (
    <Card title="Organization security policies" subtitle="Applied to every confirmed member.">
      {err && <Alert tone="critical">{err}</Alert>}
      <div className="divide-y divide-[var(--border)]">
        <Toggle label="Require two-step verification" description="Members without MFA can't open organization collections." checked={!!p.require_mfa} onChange={(v) => save({ ...p, require_mfa: v })} />
        <Toggle label="Disable vault export" description="Hides export for members (client-enforced; the server also refuses to log exports)." checked={!!p.disable_export} onChange={(v) => save({ ...p, disable_export: v })} />
        <div className="py-3 grid sm:grid-cols-2 gap-4">
          <Field label="Minimum generated password length">{(id) => <Input id={id} type="number" min={0} max={128} defaultValue={p.min_generated_length ?? 0} onBlur={(e) => save({ ...p, min_generated_length: +e.target.value })} />}</Field>
          <Field label="Maximum vault timeout (minutes)">{(id) => <Input id={id} type="number" min={0} max={1440} defaultValue={p.max_vault_timeout_minutes ?? 0} onBlur={(e) => save({ ...p, max_vault_timeout_minutes: +e.target.value })} />}</Field>
        </div>
      </div>
    </Card>
  );
}

function OrgAudit({ org }: { org: any }) {
  const [rows, setRows] = useState<any[] | null>(null);
  useEffect(() => { void api<any[]>("GET", `/api/orgs/${org.id}/audit`).then(setRows); }, [org.id]);
  return (
    <Card title="Organization audit log" action={org.kind === "enterprise" && <Button size="sm" onClick={() => void api<string>("GET", `/api/orgs/${org.id}/audit?format=csv`).then((t) => download(`audit-${org.id}.csv`, t, "text/csv"))}><Download className="size-3.5" />Export CSV</Button>}>
      {!rows ? <Spinner /> : <div className="overflow-x-auto"><table className="w-full text-sm">
        <thead><tr className="text-left text-[12px] text-muted"><th className="py-2 font-medium">Time</th><th className="font-medium">Event</th><th className="font-medium">Actor</th><th className="font-medium">Details</th></tr></thead>
        <tbody>{rows.map((e) => <tr key={e.id} className="border-t border-line"><td className="py-2 whitespace-nowrap text-muted">{fmtDate(e.ts)}</td><td className="font-mono text-[12px]">{e.type}</td><td>{e.actor ?? "system"}</td><td className="text-[12px] text-muted max-w-sm truncate">{JSON.stringify(e.metadata)}</td></tr>)}</tbody>
      </table></div>}
    </Card>
  );
}
