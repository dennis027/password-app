import { useEffect, useState } from "react";
import { Check } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { Alert, Badge, Button, Card, PageHeader, Spinner, cx, fmtDate, useToast } from "../components/ui";

const FEATURES: Record<string, string[]> = {
  free: ["Up to 500 items", "Unlimited devices", "Secure links", "Passkeys & TOTP"],
  premium: ["Unlimited items", "1 GB encrypted attachments", "Emergency access", "Breach monitoring"],
  family: ["Up to 6 members", "Shared collections", "1 GB attachments"],
  business: ["Up to 1,000 members", "Security policies", "Admin dashboard", "5 GB attachments"],
  enterprise: ["Unlimited members", "Audit log export (CSV)", "All policies", "10 GB attachments"],
};

export default function Billing() {
  const [plans, setPlans] = useState<any[]>([]), [sub, setSub] = useState<any>(null), [err, setErr] = useState<string | null>(null);
  const toast = useToast();
  const load = () => { void api("GET", "/api/billing/plans").then(setPlans); void api("GET", "/api/billing/subscription").then(setSub); };
  useEffect(load, []);
  const upgrade = async (code: string) => {
    setErr(null);
    try { const r = await api<any>("POST", "/api/billing/checkout", { plan: code }); if (r.checkout_url) location.href = r.checkout_url; else { toast("Plan updated (dev billing mode)", "good"); load(); } }
    catch (e) { setErr(errorMessage(e)); }
  };
  if (!sub) return <Spinner />;
  return (
    <>
      <PageHeader title="Plan & billing" subtitle={<>Current plan: <span className="text-ink font-medium">{sub.plan_name}</span> · {sub.usage.items} items{sub.limits.max_items ? ` of ${sub.limits.max_items}` : ""}{sub.current_period_end ? ` · renews ${fmtDate(sub.current_period_end)}` : ""}</>} />
      {err && <div className="mb-4"><Alert tone="critical">{err}</Alert></div>}
      {!sub.billing_configured && <div className="mb-4"><Alert tone="accent">{sub.dev_mode ? "Billing runs in development mode: plan changes apply instantly without payment." : "Payments aren't configured on this server (set STRIPE_SECRET_KEY)."}</Alert></div>}
      <div className="grid md:grid-cols-2 xl:grid-cols-5 gap-4">
        {plans.map((p) => (
          <Card key={p.code} className={cx(p.code === sub.plan && "border-accent")}>
            <div className="flex items-center justify-between"><p className="font-semibold">{p.name}</p>{p.code === sub.plan && <Badge tone="accent">current</Badge>}</div>
            <p className="mt-2"><span className="text-2xl font-semibold tabular">${(p.monthly_price_cents / 100).toFixed(2)}</span><span className="text-[12px] text-muted"> /{p.per_seat ? "user/" : ""}month</span></p>
            <ul className="mt-4 space-y-1.5 text-[13px]">{FEATURES[p.code]?.map((f) => <li key={f} className="flex gap-2"><Check className="size-4 text-good shrink-0" />{f}</li>)}</ul>
            <div className="mt-5">
              {p.code === "premium" && sub.plan !== "premium" && <Button variant="primary" className="w-full" onClick={() => void upgrade("premium")}>Upgrade</Button>}
              {["family", "business", "enterprise"].includes(p.code) && <p className="text-[12px] text-muted">Create an organization of this type to start a 14-day trial.</p>}
            </div>
          </Card>
        ))}
      </div>
    </>
  );
}
