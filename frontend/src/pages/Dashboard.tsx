import { useEffect, useState } from "react";
import { Link } from "react-router";
import { Activity, AlertTriangle, CheckCircle2, KeyRound, Laptop, MinusCircle, ShieldCheck, XCircle } from "lucide-react";
import { api } from "../lib/api";
import { useSession } from "../lib/session";
import { Badge, Card, PageHeader, Spinner, cx, timeAgo } from "../components/ui";
import { ScoreRing, Stat, TimeChart } from "../components/charts";

export default function Dashboard() {
  const profile = useSession((s) => s.profile)!;
  const items = useSession((s) => s.items.filter((i) => !i.deleted));
  const vaults = useSession((s) => s.vaults);
  const [report, setReport] = useState<any>(null), [events, setEvents] = useState<any[]>([]);
  useEffect(() => { void api("GET", "/api/account/security-report").then(setReport); void api<any[]>("GET", "/api/audit/events").then((e) => setEvents(e.slice(0, 8))); }, []);

  const days = Array.from({ length: 30 }, (_, i) => new Date(Date.now() - (29 - i) * 86400000).toISOString().slice(0, 10));
  const series = report ? [
    { key: "ok", label: "Successful sign-ins", color: "var(--series-1)", values: days.map((d) => report.login_timeline.filter((r: any) => r.day === d && r.success).reduce((a: number, r: any) => a + r.n, 0)) },
    { key: "fail", label: "Failed attempts", color: "var(--series-2)", values: days.map((d) => report.login_timeline.filter((r: any) => r.day === d && !r.success).reduce((a: number, r: any) => a + r.n, 0)) },
  ] : [];

  return (
    <>
      <PageHeader title={`Welcome back${profile.name ? `, ${profile.name.split(" ")[0]}` : ""}`} subtitle="Your security posture at a glance. Vault contents were decrypted on this device only." />
      {!report ? <Spinner /> : (
        <div className="space-y-5">
          <div className="grid lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)] gap-5">
            <Card title="Security score" subtitle="Weighted from account protections and vault health">
              <div className="flex flex-wrap items-center gap-8">
                <ScoreRing score={report.score} label="Account security" />
                <ul className="flex-1 min-w-56 space-y-2">
                  {report.checks.map((c: any) => (
                    <li key={c.id} className="flex items-center gap-2 text-sm">
                      {!c.applicable ? <MinusCircle className="size-4 text-faint shrink-0" aria-label="Not applicable" /> : c.ok ? <CheckCircle2 className="size-4 text-good shrink-0" aria-label="Pass" /> : <XCircle className="size-4 text-critical shrink-0" aria-label="Fail" />}
                      <span className={cx(!c.ok && c.applicable && "font-medium", !c.applicable && "text-faint")}>{c.title}{!c.applicable && " (not monitored)"}</span><span className="ml-auto text-[12px] text-faint tabular">{c.applicable ? `${c.weight} pts` : "n/a"}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </Card>
            <div className="grid grid-cols-2 gap-4">
              <Stat label="Items" value={items.length} sub={`${vaults.length} vault${vaults.length === 1 ? "" : "s"}`} icon={KeyRound} />
              <Stat label="Password health" value={report.health ? report.health.score : "—"} sub={report.health ? `${report.health.weak} weak · ${report.health.reused} reused` : <Link className="text-accent" to="/health">Run analysis</Link>} icon={Activity} />
              <Stat label="Trusted devices" value={report.devices.approved} sub={report.devices.pending ? <span className="text-warn">{report.devices.pending} awaiting approval</span> : "None pending"} icon={Laptop} />
              <Stat label="High-risk sign-ins (30d)" value={report.logins_30d.high_risk} sub={`${report.logins_30d.failed} failed attempts`} icon={AlertTriangle} />
            </div>
          </div>
          <div className="grid lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)] gap-5">
            <Card title="Sign-in activity" subtitle="Last 30 days, all devices">
              <TimeChart labels={days} series={series} formatLabel={(d) => new Date(d).toLocaleDateString(undefined, { month: "short", day: "numeric" })} empty="No sign-ins in the last 30 days" />
            </Card>
            <Card title="Recent security events" action={<Link to="/audit" className="text-[13px] text-accent">View all</Link>}>
              <ul className="space-y-3">
                {events.map((e) => (
                  <li key={e.id} className="flex items-start gap-3 text-sm">
                    <Badge tone={e.severity === "critical" ? "critical" : e.severity === "warning" ? "warn" : "neutral"} icon>{e.severity}</Badge>
                    <span className="flex-1 min-w-0 truncate font-mono text-[12px] mt-0.5">{e.type}</span><span className="text-[12px] text-faint whitespace-nowrap">{timeAgo(e.ts)}</span>
                  </li>
                ))}
              </ul>
            </Card>
          </div>
          {!profile.mfa_enabled && (
            <Card className="border-warn/50"><div className="flex flex-wrap items-center gap-4"><ShieldCheck className="size-8 text-warn" /><div className="flex-1 min-w-52"><p className="font-medium">Turn on two-step verification</p><p className="text-sm text-muted">A passkey makes phishing your account practically impossible.</p></div><Link to="/security" className="text-sm font-medium text-accent">Set up now →</Link></div></Card>
          )}
          {report.breaches?.length > 0 && <Card title="Email exposure"><p className="text-sm">Your email appeared in: {report.breaches.join(", ")}.</p></Card>}
        </div>
      )}
    </>
  );
}
