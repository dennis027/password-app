import { useEffect, useState } from "react";
import { Laptop, LogOut, Monitor, ShieldX, Smartphone, Terminal } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { onEvent } from "../lib/session";
import { Badge, Button, Card, PageHeader, Spinner, Tabs, fmtDate, timeAgo, useToast } from "../components/ui";

export default function Devices() {
  const [devices, setDevices] = useState<any[] | null>(null), [history, setHistory] = useState<any[]>([]);
  const [tab, setTab] = useState<"devices" | "history">("devices");
  const toast = useToast();
  const load = () => { void api<any[]>("GET", "/api/devices/").then(setDevices); void api<any[]>("GET", "/api/devices/login-history").then(setHistory); };
  useEffect(() => { load(); return onEvent((e) => e.type.startsWith("device.") && load()); }, []);
  const act = (path: string, msg: string, body?: unknown) => api("POST", path, body).then(() => { toast(msg, "good"); load(); }).catch((e) => toast(errorMessage(e), "critical"));
  const Icon = (d: any) => (d.client_type === "cli" ? Terminal : /Android|iOS/.test(d.os) ? Smartphone : d.client_type === "web" ? Monitor : Laptop);

  return (
    <>
      <PageHeader title="Devices & sessions" subtitle="Zero-trust: each device holds its own non-extractable key and must be approved by a device you already trust."
        actions={<Button variant="danger" onClick={() => confirm("Sign out every other session?") && act("/api/devices/revoke-all", "Other sessions signed out", { keep_current: true })}><LogOut className="size-4" />Sign out everywhere else</Button>} />
      <Tabs tabs={[{ id: "devices", label: "Devices", count: devices?.length }, { id: "history", label: "Sign-in history" }]} value={tab} onChange={setTab} />
      <div className="mt-5">
        {!devices ? <Spinner /> : tab === "devices" ? (
          <div className="grid md:grid-cols-2 gap-4">
            {devices.map((d) => { const I = Icon(d); return (
              <Card key={d.id} className={d.status === "pending" ? "border-warn/60" : ""}>
                <div className="flex items-start gap-3">
                  <div className="size-10 rounded-xl bg-surface-2 grid place-items-center"><I className="size-5 text-muted" /></div>
                  <div className="flex-1 min-w-0">
                    <p className="font-medium truncate flex items-center gap-2">{d.name}{d.current && <Badge tone="accent">This device</Badge>}</p>
                    <p className="text-[12px] text-muted">{d.os} · {d.browser} · {d.client_type}</p>
                  </div>
                  <Badge tone={d.status === "approved" ? "good" : d.status === "pending" ? "warn" : "critical"} icon>{d.status}</Badge>
                </div>
                <dl className="grid grid-cols-2 gap-y-1.5 gap-x-3 mt-4 text-[12px]">
                  <dt className="text-muted">Last active</dt><dd>{timeAgo(d.last_seen)}</dd>
                  <dt className="text-muted">Last IP</dt><dd className="font-mono">{d.last_ip ?? "—"}{d.last_country && ` (${d.last_country})`}</dd>
                  <dt className="text-muted">Registered</dt><dd>{fmtDate(d.created_at)}</dd>
                  <dt className="text-muted">Approved via</dt><dd>{d.approved_via || "—"}</dd>
                  <dt className="text-muted">Key fingerprint</dt><dd className="font-mono">{d.key_fingerprint}</dd>
                  <dt className="text-muted">Active sessions</dt><dd>{d.sessions.length}{d.sessions.some((s: any) => s.anomalies.length) && <Badge tone="warn">network changed</Badge>}</dd>
                </dl>
                <div className="flex flex-wrap gap-2 mt-4">
                  {d.status === "pending" && <><Button size="sm" variant="primary" onClick={() => act(`/api/devices/${d.id}/approve`, "Device approved")}>Approve</Button><Button size="sm" variant="danger" onClick={() => act(`/api/devices/${d.id}/reject`, "Rejected")}>Reject</Button></>}
                  {d.status === "approved" && !d.current && <Button size="sm" variant="danger" onClick={() => confirm(`Revoke "${d.name}"? It is signed out immediately and its key can never sign in again.`) && act(`/api/devices/${d.id}/revoke`, "Device revoked")}><ShieldX className="size-3.5" />Revoke (lost / stolen)</Button>}
                  {d.sessions.filter((s: any) => !s.current).map((s: any) => <Button key={s.id} size="sm" variant="ghost" onClick={() => act(`/api/devices/sessions/${s.id}/revoke`, "Session ended")}>End session from {s.ip}</Button>)}
                </div>
              </Card>); })}
          </div>
        ) : (
          <Card>
            <div className="overflow-x-auto"><table className="w-full text-sm">
              <thead><tr className="text-left text-[12px] text-muted"><th className="py-2 font-medium">When</th><th className="font-medium">Result</th><th className="font-medium">Device</th><th className="font-medium">IP</th><th className="font-medium">Risk</th></tr></thead>
              <tbody>{history.map((h, i) => (
                <tr key={i} className="border-t border-line align-top">
                  <td className="py-2 whitespace-nowrap">{fmtDate(h.ts)}</td>
                  <td><Badge tone={h.success ? (h.stage === "complete" ? "good" : "neutral") : "critical"} icon>{h.success ? h.stage.replace("_", " ") : h.reason || "failed"}</Badge></td>
                  <td className="text-muted">{h.device ?? "—"}</td><td className="font-mono text-[12px]">{h.ip}{h.country && ` ${h.country}`}</td>
                  <td>{h.risk_score > 0 && <span title={h.risk_factors.join(", ")}><Badge tone={h.risk_score >= 60 ? "critical" : h.risk_score >= 30 ? "warn" : "neutral"}>{h.risk_score} · {h.risk_factors.join(", ")}</Badge></span>}</td>
                </tr>))}</tbody>
            </table></div>
          </Card>
        )}
      </div>
    </>
  );
}
