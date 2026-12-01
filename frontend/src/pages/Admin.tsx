import { useEffect, useState } from "react";
import { Activity, Building2, Database, HardDrive, KeyRound, Laptop, Server, ShieldAlert, Users } from "lucide-react";
import { api, ApiError, errorMessage } from "../lib/api";
import { reauthKey, useSession } from "../lib/session";
import { Alert, Badge, Button, Card, Input, PageHeader, Spinner, Tabs, fmtBytes, fmtDate, timeAgo, useToast } from "../components/ui";
import { BarList, Stat, TimeChart } from "../components/charts";

export default function Admin() {
  const isStaff = useSession((s) => s.profile?.is_staff);
  const [tab, setTab] = useState<"overview" | "users" | "incidents" | "orgs" | "integrity">("overview");
  const [o, setO] = useState<any>(null), [err, setErr] = useState<string | null>(null);
  useEffect(() => { if (isStaff) void api("GET", "/api/admin/overview").then(setO).catch((e) => setErr(e instanceof ApiError && e.code === "mfa_required" ? "The admin console requires a session that completed two-step verification. Enable MFA, sign out, and sign in again." : errorMessage(e))); }, [isStaff]);
  if (!isStaff) return <Alert tone="critical">Platform administrators only.</Alert>;
  return (
    <>
      <PageHeader title="Admin console" subtitle="Platform operations. Metadata only — there is no plaintext vault data on the server to see." />
      {err ? <Alert tone="critical">{err}</Alert> : !o ? <Spinner /> : (
        <>
          <Tabs tabs={[{ id: "overview", label: "Overview" }, { id: "users", label: "Users" }, { id: "incidents", label: "Security incidents", count: o.incidents_24h }, { id: "orgs", label: "Organizations" }, { id: "integrity", label: "Audit integrity" }]} value={tab} onChange={setTab} />
          <div className="mt-5">
            {tab === "overview" && <Overview o={o} />}
            {tab === "users" && <UsersTab />}
            {tab === "incidents" && <Incidents />}
            {tab === "orgs" && <OrgsTab />}
            {tab === "integrity" && <Integrity />}
          </div>
        </>
      )}
    </>
  );
}

function Overview({ o }: { o: any }) {
  const usage = o.api_usage;
  const hours = Array.from({ length: 7 * 24 }, (_, i) => { const d = new Date(Date.now() - (7 * 24 - 1 - i) * 3600000); d.setMinutes(0, 0, 0); return d.toISOString().slice(0, 13); });
  const authSeries = [true, false].map((ok) => ({ key: String(ok), label: ok ? "Successful" : "Failed", color: ok ? "var(--series-1)" : "var(--series-2)",
    values: hours.map((h) => o.auth_timeline.filter((r: any) => r.success === ok && new Date(r.hour).toISOString().slice(0, 13) === h).reduce((a: number, r: any) => a + r.n, 0)) }));
  const sys = o.system;
  const health = (name: string, s: any, Icon: any) => (
    <div className="flex items-center gap-3 py-2"><Icon className="size-4 text-muted" /><span className="text-sm flex-1">{name}</span>
      <Badge tone={s?.ok ? "good" : "critical"} icon>{s?.ok ? "healthy" : "down"}</Badge><span className="text-[12px] text-faint w-20 text-right tabular">{s?.ms !== undefined ? `${s.ms} ms` : s?.workers !== undefined ? `${s.workers} worker(s)` : ""}</span></div>
  );
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <Stat label="Users" value={o.users.total} sub={`${o.users.new_7d} new this week · ${o.users.mfa} with MFA`} icon={Users} tone="blue" />
        <Stat label="Active sessions" value={o.sessions.active} sub={`${o.devices.total} devices · ${o.devices.pending} pending`} icon={Laptop} tone="green" />
        <Stat label="Auth failures (24h)" value={o.auth.failures_24h} sub={`${o.auth.lockouts_24h} lockouts · ${o.auth.high_risk_24h} high-risk`} icon={ShieldAlert} tone="pink" />
        <Stat label="Encrypted storage" value={fmtBytes(o.storage.items_bytes + o.storage.attachments_bytes)} sub={`DB ${fmtBytes(sys.db_size_bytes ?? 0)}`} icon={HardDrive} tone="purple" />
      </div>
      <div className="grid lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)] gap-5">
        <Card title="Authentication (7 days, hourly)"><TimeChart labels={hours} series={authSeries} formatLabel={(h) => new Date(h + ":00:00Z").toLocaleString(undefined, { weekday: "short", hour: "2-digit" })} /></Card>
        <Card title="System health">{health("PostgreSQL", sys.database, Database)}{health("Redis", sys.redis, Server)}{health("Celery workers", sys.celery, Activity)}</Card>
      </div>
      <div className="grid lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)] gap-5">
        <Card title="API requests (last 60 min)">
          <TimeChart labels={usage.map((u: any) => String(u.minute))} formatLabel={(m) => new Date(+m * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}
            series={[{ key: "t", label: "Requests", color: "var(--series-1)", values: usage.map((u: any) => u.total) }, { key: "e", label: "4xx/5xx", color: "var(--series-2)", values: usage.map((u: any) => u.errors_4xx + u.errors_5xx) }]} />
        </Card>
        <Card title="Subscriptions"><BarList rows={o.subscriptions.map((s: any) => ({ key: s.plan_id + s.status, label: `${s.plan_id} · ${s.status}`, value: s.n }))} /></Card>
      </div>
    </div>
  );
}

function useStepUp() {
  const toast = useToast();
  return async (path: string, msg: string) => {
    const pw = prompt("Confirm with your master password"); if (!pw) return;
    try { await api("POST", path, { auth_key: reauthKey(pw) }); toast(msg, "good"); } catch (e) { toast(errorMessage(e), "critical"); }
  };
}

function UsersTab() {
  const [q, setQ] = useState(""), [users, setUsers] = useState<any[] | null>(null);
  const stepUp = useStepUp();
  const load = () => api<any[]>("GET", `/api/admin/users?q=${encodeURIComponent(q)}`).then(setUsers);
  useEffect(() => { const t = setTimeout(load, 250); return () => clearTimeout(t); }, [q]);
  return (
    <Card>
      <Input placeholder="Search by email" value={q} onChange={(e) => setQ(e.target.value)} className="mb-3 max-w-sm" aria-label="Search users" />
      {!users ? <Spinner /> : <div className="overflow-x-auto"><table className="w-full text-sm">
        <thead><tr className="text-left text-[12px] text-muted"><th className="py-2 font-medium">Email</th><th className="font-medium">Plan</th><th className="font-medium">MFA</th><th className="font-medium">Devices</th><th className="font-medium">Last login</th><th className="font-medium">Status</th><th /></tr></thead>
        <tbody>{users.map((u) => (
          <tr key={u.id} className="border-t border-line">
            <td className="py-2">{u.email}{u.is_staff && <Badge tone="accent">staff</Badge>}{!u.email_verified && <Badge tone="warn">unverified</Badge>}</td>
            <td>{u.plan}</td><td>{u.mfa ? <Badge tone="good" icon>on</Badge> : <Badge tone="warn" icon>off</Badge>}</td><td className="tabular">{u.devices}</td>
            <td className="text-muted">{timeAgo(u.last_login)}</td><td>{u.is_active ? <Badge tone="good">active</Badge> : <Badge tone="critical">disabled</Badge>}</td>
            <td className="text-right whitespace-nowrap space-x-1">
              <Button size="sm" variant="ghost" onClick={() => void stepUp(`/api/admin/users/${u.id}/revoke-sessions`, "Sessions revoked").then(load)}>End sessions</Button>
              <Button size="sm" variant={u.is_active ? "danger" : "secondary"} onClick={() => void stepUp(`/api/admin/users/${u.id}/${u.is_active ? "disable" : "enable"}`, "Updated").then(load)}>{u.is_active ? "Disable" : "Enable"}</Button>
            </td>
          </tr>))}</tbody></table></div>}
    </Card>
  );
}

function Incidents() {
  const [rows, setRows] = useState<any[] | null>(null);
  useEffect(() => { void api<any[]>("GET", "/api/admin/incidents").then(setRows); }, []);
  return (
    <Card title="Warnings and critical events">
      {!rows ? <Spinner /> : <div className="overflow-x-auto"><table className="w-full text-sm">
        <thead><tr className="text-left text-[12px] text-muted"><th className="py-2 font-medium">Time</th><th className="font-medium">Severity</th><th className="font-medium">Event</th><th className="font-medium">Account</th><th className="font-medium">IP</th><th className="font-medium">Details</th></tr></thead>
        <tbody>{rows.map((e) => <tr key={e.id} className="border-t border-line align-top"><td className="py-2 whitespace-nowrap text-muted">{fmtDate(e.ts)}</td><td><Badge tone={e.severity === "critical" ? "critical" : "warn"} icon>{e.severity}</Badge></td>
          <td className="font-mono text-[12px]">{e.type}</td><td>{e.account ?? "—"}</td><td className="font-mono text-[12px]">{e.ip ?? "—"}</td><td className="text-[12px] text-muted max-w-xs truncate">{JSON.stringify(e.metadata)}</td></tr>)}</tbody></table></div>}
    </Card>
  );
}

function OrgsTab() {
  const [rows, setRows] = useState<any[] | null>(null);
  useEffect(() => { void api<any[]>("GET", "/api/admin/orgs").then(setRows); }, []);
  return (
    <Card>{!rows ? <Spinner /> : <table className="w-full text-sm"><thead><tr className="text-left text-[12px] text-muted"><th className="py-2 font-medium">Organization</th><th className="font-medium">Type</th><th className="font-medium">Members</th><th className="font-medium">Collections</th><th className="font-medium">Plan</th><th className="font-medium">Created</th></tr></thead>
      <tbody>{rows.map((o) => <tr key={o.id} className="border-t border-line"><td className="py-2 flex items-center gap-2"><Building2 className="size-4 text-muted" />{o.name}</td><td className="capitalize">{o.kind}</td><td className="tabular">{o.members}</td><td className="tabular">{o.collections}</td><td>{o.plan} <span className="text-faint">({o.status})</span></td><td className="text-muted">{fmtDate(o.created_at)}</td></tr>)}</tbody></table>}</Card>
  );
}

function Integrity() {
  const [r, setR] = useState<any>(null), [busy, setBusy] = useState(false);
  return (
    <Card title="Audit log integrity" subtitle="Recomputes the SHA-256 hash chain over every event and verifies all signed checkpoints.">
      <Button variant="primary" loading={busy} onClick={() => { setBusy(true); void api("GET", "/api/admin/audit/verify").then(setR).finally(() => setBusy(false)); }}><KeyRound className="size-4" />Verify now</Button>
      {r && <div className="mt-4 space-y-2">
        <Alert tone={r.ok ? "good" : "critical"} title={r.ok ? "Chain intact" : "Tampering detected"}>{r.checked} events verified{r.first_bad_id ? `; first inconsistent event #${r.first_bad_id}` : ""}. Checkpoints {r.checkpoints_ok ? "valid" : "INVALID"}.</Alert>
        <p className="text-[12px] text-muted">Chain head: <code className="font-mono">{r.head}</code></p>
        <p className="text-[12px] text-muted">Checkpoint signing key (Ed25519): <code className="font-mono break-all">{r.audit_public_key}</code></p>
      </div>}
    </Card>
  );
}
