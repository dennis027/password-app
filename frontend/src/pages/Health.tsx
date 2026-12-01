import { useState } from "react";
import { Link } from "react-router";
import { Activity, AlertTriangle, Clock, Copy as CopyIcon, ShieldAlert, ShieldOff } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { analyze, type HealthSummary } from "../lib/health";
import { useSession } from "../lib/session";
import { Alert, Badge, Button, Card, Empty, PageHeader, Tabs } from "../components/ui";
import { BarList, ScoreRing, Stat } from "../components/charts";

export default function Health() {
  const items = useSession((s) => s.items.filter((i) => !i.deleted));
  const breachSetting = useSession((s) => s.profile?.settings?.breach_check ?? true);
  const [res, setRes] = useState<HealthSummary | null>(null), [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const [tab, setTab] = useState<"weak" | "reused" | "breached" | "old">("weak");

  const run = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await analyze(items.map((i) => ({ id: i.id, data: i.data, updatedAt: i.updatedAt })), breachSetting);
      setRes(r);
      await api("POST", "/api/account/health-report", { score: r.score, total: r.total, weak: r.weak, reused: r.reused, breached: r.breached, old: r.old });
    } catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };

  const rows = res?.items.filter((i) => (tab === "weak" ? i.weak : tab === "reused" ? i.reusedWith.length : tab === "breached" ? (i.breached ?? 0) > 0 : i.old)) ?? [];
  return (
    <>
      <PageHeader title="Password health" subtitle="Analysis runs on this device. Only aggregate counts are reported to the server."
        actions={<Button variant="primary" loading={busy} onClick={run}><Activity className="size-4" />{res ? "Re-analyze" : "Analyze vault"}</Button>} />
      <div className="mb-5"><Alert tone="accent" title="How breach checks stay private">We hash each password with SHA-1 locally and send only the first 5 hex characters to Have I Been Pwned (k-anonymity, with response padding). The full hash and the password never leave this device. {!breachSetting && "Breach checks are turned off in Settings."}</Alert></div>
      {err && <Alert tone="critical">{err}</Alert>}
      {!res ? <Card><Empty icon={Activity} title="Run an analysis">Checks strength (zxcvbn), reuse, age, and known breaches across {items.filter((i) => i.data.password).length} passwords.</Empty></Card> : (
        <div className="space-y-5">
          {res.breachCheckError && <Alert tone="warn">Breach check unavailable ({res.breachCheckError}). Other results are complete.</Alert>}
          <div className="grid lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)] gap-5">
            <Card title="Vault health"><ScoreRing score={res.score} label={`${res.total} passwords analyzed`} /></Card>
            <Card title="Issues by type"><BarList rows={[{ key: "w", label: "Weak", value: res.weak }, { key: "r", label: "Reused", value: res.reused }, { key: "b", label: "Found in breaches", value: res.breached }, { key: "o", label: "Older than 1 year", value: res.old }]} /></Card>
          </div>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <Stat label="Weak" value={res.weak} icon={ShieldOff} tone="pink" /><Stat label="Reused" value={res.reused} icon={CopyIcon} tone="orange" />
            <Stat label="Breached" value={res.breached} icon={ShieldAlert} tone="purple" /><Stat label="Old" value={res.old} icon={Clock} tone="blue" />
          </div>
          <Card>
            <Tabs tabs={[{ id: "weak", label: "Weak", count: res.weak }, { id: "reused", label: "Reused", count: res.reused }, { id: "breached", label: "Breached", count: res.breached }, { id: "old", label: "Old", count: res.old }]} value={tab} onChange={setTab} />
            {rows.length === 0 ? <Empty title="Nothing to fix here" /> : (
              <ul className="divide-y divide-[var(--border)]">
                {rows.map((r) => (
                  <li key={r.id} className="flex flex-wrap items-center gap-3 py-3">
                    <AlertTriangle className="size-4 text-warn" />
                    <Link to={`/vault?item=${r.id}`} className="font-medium text-sm hover:text-accent">{r.name}</Link>
                    {tab === "weak" && <Badge tone="warn">strength {r.score}/4</Badge>}
                    {tab === "weak" && r.warning && <span className="text-[12px] text-muted">{r.warning}</span>}
                    {tab === "reused" && <span className="text-[12px] text-muted">also used by {r.reusedWith.length} other item(s)</span>}
                    {tab === "breached" && <Badge tone="critical" icon>seen {r.breached?.toLocaleString()} times</Badge>}
                    {tab === "old" && <span className="text-[12px] text-muted">{r.ageDays} days old</span>}
                    <Link to={`/vault?item=${r.id}`} className="ml-auto text-[13px] text-accent">Change password →</Link>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      )}
    </>
  );
}
