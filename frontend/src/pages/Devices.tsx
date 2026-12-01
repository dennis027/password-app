import { useEffect, useState } from "react";
import { Activity, Clock, Laptop, LogOut, Monitor, ShieldCheck, ShieldX, Smartphone, Terminal } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { onEvent } from "../lib/session";
import { Avatar, Badge, Button, Empty, PageHeader, RowMenu, Spinner, Tabs, Td, Th, cx, fmtDate, timeAgo, useToast } from "../components/ui";
import { Stat } from "../components/charts";

export default function Devices() {
  const [devices, setDevices] = useState<any[] | null>(null), [history, setHistory] = useState<any[]>([]);
  const [tab, setTab] = useState<"devices" | "history">("devices");
  const toast = useToast();
  const load = () => { void api<any[]>("GET", "/api/devices/").then(setDevices); void api<any[]>("GET", "/api/devices/login-history").then(setHistory); };
  useEffect(() => { load(); return onEvent((e) => e.type.startsWith("device.") && load()); }, []);
  const act = (path: string, msg: string, body?: unknown) => api("POST", path, body).then(() => { toast(msg, "good"); load(); }).catch((e) => toast(errorMessage(e), "critical"));
  const Icon = (d: any) => (d.client_type === "cli" ? Terminal : /Android|iOS/.test(d.os) ? Smartphone : d.client_type === "web" ? Monitor : Laptop);

  const pendingN = devices?.filter((d) => d.status === "pending").length ?? 0;
  const sessionsN = devices?.reduce((a, d) => a + d.sessions.length, 0) ?? 0;
  return (
    <>
      <PageHeader title="Devices & sessions" subtitle="Zero-trust: each device holds its own non-extractable key and must be approved by a device you already trust."
        actions={<Button variant="outline" onClick={() => confirm("Sign out every other session?") && act("/api/devices/revoke-all", "Other sessions signed out", { keep_current: true })}><LogOut className="size-4" />Sign out everywhere else</Button>} />
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
        <Stat label="Devices" value={devices?.length ?? "—"} sub="Registered keys" icon={Laptop} tone="blue" />
        <Stat label="Trusted" value={devices?.filter((d) => d.status === "approved").length ?? "—"} sub="Can open your vault" icon={ShieldCheck} tone="green" />
        <Stat label="Awaiting approval" value={pendingN} sub={pendingN ? <span className="text-warn">Review below</span> : "Nothing pending"} icon={Clock} tone="purple" />
        <Stat label="Active sessions" value={sessionsN} sub="Across all devices" icon={Activity} tone="pink" />
      </div>
      <section className="bg-surface border border-line rounded-2xl" style={{ boxShadow: "var(--shadow)" }}>
        <div className="p-5"><Tabs tabs={[{ id: "devices", label: "Devices", count: devices?.length }, { id: "history", label: "Sign-in history", count: history.length }]} value={tab} onChange={setTab} /></div>
        {!devices ? <div className="p-5"><Spinner /></div> : tab === "devices" ? (
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full text-sm">
              <thead><tr><Th>Device</Th><Th className="hidden md:table-cell">Last active</Th><Th className="hidden lg:table-cell">Key fingerprint</Th><Th>Status</Th><Th><span className="sr-only">Actions</span></Th></tr></thead>
              <tbody>
                {devices.map((d) => { const I = Icon(d); const others = d.sessions.filter((s: any) => !s.current); return (
                  <tr key={d.id} className={cx("border-t border-line", d.status === "pending" && "bg-warn-soft/40")}>
                    <Td>
                      <div className="flex items-center gap-3 min-w-0">
                        <Avatar icon={I} />
                        <div className="min-w-0">
                          <p className="font-semibold truncate flex items-center gap-2">{d.name}{d.current && <Badge tone="accent">This device</Badge>}</p>
                          <p className="text-[12px] text-muted truncate">{d.os} · {d.browser} · registered {fmtDate(d.created_at)}</p>
                        </div>
                      </div>
                    </Td>
                    <Td className="hidden md:table-cell">
                      <p>{timeAgo(d.last_seen)}</p>
                      <p className="text-[12px] text-muted font-mono">{d.last_ip ?? "—"}{d.last_country && ` (${d.last_country})`}</p>
                    </Td>
                    <Td className="hidden lg:table-cell">
                      <p className="font-mono text-[13px]">{d.key_fingerprint}</p>
                      <p className="text-[12px] text-muted">{d.approved_via ? `approved via ${d.approved_via.split(":")[0].replace("_", " ")}` : "not approved"}</p>
                    </Td>
                    <Td>
                      <div className="flex flex-wrap gap-1.5">
                        <Badge tone={d.status === "approved" ? "good" : d.status === "pending" ? "warn" : "critical"}>{d.status === "approved" ? "Trusted" : d.status === "pending" ? "Awaiting approval" : d.status}</Badge>
                        {d.sessions.some((s: any) => s.anomalies.length) && <Badge tone="warn">network changed</Badge>}
                      </div>
                    </Td>
                    <Td>
                      <div className="flex items-center justify-end gap-1.5">
                        {d.status === "pending" && <><Button size="sm" variant="primary" onClick={() => act(`/api/devices/${d.id}/approve`, "Device approved")}>Approve</Button><Button size="sm" variant="soft" onClick={() => act(`/api/devices/${d.id}/reject`, "Rejected")}>Reject</Button></>}
                        <RowMenu items={[
                          ...others.map((s: any) => ({ label: `End session from ${s.ip}`, icon: LogOut, onClick: () => act(`/api/devices/sessions/${s.id}/revoke`, "Session ended") })),
                          d.status === "approved" && !d.current && { label: "Revoke (lost / stolen)", icon: ShieldX, danger: true, onClick: () => confirm(`Revoke "${d.name}"? It is signed out immediately and its key can never sign in again.`) && act(`/api/devices/${d.id}/revoke`, "Device revoked") },
                        ]} />
                      </div>
                    </Td>
                  </tr>); })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full text-sm">
              <thead><tr><Th>When</Th><Th>Result</Th><Th className="hidden md:table-cell">Device</Th><Th className="hidden sm:table-cell">IP</Th><Th>Risk</Th></tr></thead>
              <tbody>{history.map((h, i) => (
                <tr key={i} className="border-t border-line">
                  <Td className="whitespace-nowrap">{fmtDate(h.ts)}</Td>
                  <Td><Badge tone={h.success ? (h.stage === "complete" ? "good" : "neutral") : "critical"}>{h.success ? h.stage.replace("_", " ") : h.reason || "failed"}</Badge></Td>
                  <Td className="hidden md:table-cell text-muted">{h.device ?? "—"}</Td><Td className="hidden sm:table-cell font-mono text-[12px]">{h.ip}{h.country && ` ${h.country}`}</Td>
                  <Td>{h.risk_score > 0 ? <span title={h.risk_factors.join(", ")}><Badge tone={h.risk_score >= 60 ? "critical" : h.risk_score >= 30 ? "warn" : "neutral"}>{h.risk_score} · {h.risk_factors.join(", ")}</Badge></span> : <span className="text-faint">—</span>}</Td>
                </tr>))}</tbody>
            </table>
            {history.length === 0 && <Empty title="No sign-ins yet" />}
          </div>
        )}
      </section>
    </>
  );
}
