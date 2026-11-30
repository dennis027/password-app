import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { Badge, Card, PageHeader, Select, Spinner, fmtDate } from "../components/ui";

export default function Audit() {
  const [events, setEvents] = useState<any[] | null>(null), [sev, setSev] = useState(""), [type, setType] = useState("");
  useEffect(() => { setEvents(null); void api<any[]>("GET", `/api/audit/events?${new URLSearchParams({ ...(sev && { severity: sev }), ...(type && { type }) })}`).then(setEvents); }, [sev, type]);
  return (
    <>
      <PageHeader title="Activity log" subtitle="Tamper-evident: each event is hash-chained to the previous one and checkpoints are signed. Contains no secrets." />
      <div className="flex flex-wrap gap-2 mb-4">
        <Select aria-label="Severity" className="w-40" value={sev} onChange={(e) => setSev(e.target.value)}><option value="">All severities</option><option value="info">Info</option><option value="warning">Warning</option><option value="critical">Critical</option></Select>
        <Select aria-label="Category" className="w-48" value={type} onChange={(e) => setType(e.target.value)}><option value="">All categories</option>{["auth", "account", "mfa", "device", "session", "vault", "item", "share", "emergency", "org"].map((t) => <option key={t} value={t}>{t}</option>)}</Select>
      </div>
      <Card>
        {!events ? <Spinner /> : <div className="overflow-x-auto"><table className="w-full text-sm">
          <thead><tr className="text-left text-[12px] text-muted"><th className="py-2 font-medium">Time</th><th className="font-medium">Event</th><th className="font-medium">Severity</th><th className="font-medium">IP</th><th className="font-medium">Details</th><th className="font-medium">Chain hash</th></tr></thead>
          <tbody>{events.map((e) => (
            <tr key={e.id} className="border-t border-line align-top">
              <td className="py-2 whitespace-nowrap text-muted">{fmtDate(e.ts)}</td><td className="font-mono text-[12px]">{e.type}</td>
              <td><Badge tone={e.severity === "critical" ? "critical" : e.severity === "warning" ? "warn" : "neutral"} icon>{e.severity}</Badge></td>
              <td className="font-mono text-[12px]">{e.ip ?? "—"}</td>
              <td className="text-[12px] text-muted max-w-xs truncate" title={JSON.stringify(e.metadata)}>{Object.entries(e.metadata).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(",") : v}`).join(" · ")}</td>
              <td className="font-mono text-[11px] text-faint">{e.hash}…</td>
            </tr>))}</tbody></table></div>}
      </Card>
    </>
  );
}
