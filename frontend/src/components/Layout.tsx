import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router";
import { Activity, Bell, Building2, CreditCard, Gauge, KeyRound, Laptop, Lock, LogOut, Menu, Moon, ScrollText, Settings as Cog, Share2, ShieldCheck, Sun, Monitor, Vault as VaultIcon, WandSparkles, ServerCog, X, WifiOff } from "lucide-react";
import { api } from "../lib/api";
import { lock, logout, onEvent, useSession } from "../lib/session";
import { applyTheme, getTheme, type Theme } from "../lib/theme";
import { Badge, Button, cx, timeAgo, useToast } from "./ui";

const NAV = [
  { to: "/", label: "Dashboard", icon: Gauge, end: true },
  { to: "/vault", label: "Vault", icon: VaultIcon },
  { to: "/generator", label: "Generator", icon: WandSparkles },
  { to: "/health", label: "Password health", icon: Activity },
  { to: "/sharing", label: "Sharing", icon: Share2 },
  { to: "/orgs", label: "Organizations", icon: Building2 },
  { to: "/devices", label: "Devices", icon: Laptop },
  { to: "/security", label: "Security", icon: ShieldCheck },
  { to: "/audit", label: "Activity log", icon: ScrollText },
  { to: "/billing", label: "Plan & billing", icon: CreditCard },
  { to: "/settings", label: "Settings", icon: Cog },
];

function useAutoLock() {
  const profile = useSession((s) => s.profile);
  const policies = useSession((s) => s.policies);
  const timer = useRef<number>(0);
  useEffect(() => {
    let minutes = profile?.settings?.vault_timeout_minutes ?? 15;
    if (policies?.max_vault_timeout_minutes) minutes = Math.min(minutes, policies.max_vault_timeout_minutes);
    const reset = () => { window.clearTimeout(timer.current); timer.current = window.setTimeout(lock, minutes * 60_000); };
    const onHide = () => { if (document.hidden && profile?.settings?.lock_on_hidden) lock(); };
    const evs = ["pointerdown", "keydown", "mousemove", "scroll", "touchstart"];
    evs.forEach((e) => window.addEventListener(e, reset, { passive: true }));
    document.addEventListener("visibilitychange", onHide);
    reset();
    return () => { window.clearTimeout(timer.current); evs.forEach((e) => window.removeEventListener(e, reset)); document.removeEventListener("visibilitychange", onHide); };
  }, [profile, policies]);
}

function Notifications() {
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<any[]>([]);
  const load = () => api<any[]>("GET", "/api/account/notifications").then(setItems).catch(() => undefined);
  useEffect(() => { void load(); return onEvent((e) => e.type === "notification" && void load()); }, []);
  const unread = items.filter((i) => !i.read).length;
  return (
    <div className="relative">
      <button onClick={() => { setOpen(!open); if (!open && unread) void api("POST", "/api/account/notifications/read").then(load); }} className="relative p-2 rounded-lg hover:bg-surface-2 text-muted hover:text-ink" aria-label={`Notifications${unread ? ` (${unread} unread)` : ""}`}>
        <Bell className="size-[18px]" />
        {unread > 0 && <span className="absolute top-1 right-1 min-w-4 h-4 px-1 rounded-full bg-critical text-white text-[10px] font-semibold grid place-items-center tabular">{unread}</span>}
      </button>
      {open && (
        <div className="animate-in absolute right-0 mt-2 w-96 max-w-[calc(100vw-2rem)] bg-surface border border-line rounded-xl shadow-2xl z-40 max-h-[70vh] overflow-y-auto">
          <p className="px-4 py-3 text-sm font-semibold border-b border-line">Security notifications</p>
          {items.length === 0 && <p className="p-6 text-sm text-muted text-center">You're all caught up.</p>}
          {items.slice(0, 30).map((n) => (
            <div key={n.id} className="px-4 py-3 border-b border-line last:border-0">
              <div className="flex items-center gap-2"><Badge tone={n.severity === "critical" ? "critical" : n.severity === "warning" ? "warn" : "accent"} icon>{n.severity}</Badge><span className="text-[11px] text-faint ml-auto">{timeAgo(n.created_at)}</span></div>
              <p className="text-sm font-medium mt-1.5">{n.title}</p><p className="text-[13px] text-muted mt-0.5">{n.body}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function ThemeSwitch() {
  const [t, setT] = useState<Theme>(getTheme());
  const next: Record<Theme, Theme> = { system: "dark", dark: "light", light: "system" };
  const Icon = t === "dark" ? Moon : t === "light" ? Sun : Monitor;
  return <button onClick={() => { applyTheme(next[t]); setT(next[t]); }} className="p-2 rounded-lg hover:bg-surface-2 text-muted hover:text-ink" title={`Theme: ${t}`} aria-label={`Theme: ${t}. Switch`}><Icon className="size-[18px]" /></button>;
}

export default function Layout() {
  useAutoLock();
  const profile = useSession((s) => s.profile)!;
  const offline = useSession((s) => s.offline);
  const [mobile, setMobile] = useState(false);
  const [pending, setPending] = useState<any | null>(null);
  const toast = useToast();
  const nav = useNavigate();
  useEffect(() => onEvent((e) => {
    if (e.type === "device.pending") setPending(e);
    if (e.type === "notification" && e.severity === "critical") toast(e.title, "critical");
  }), [toast]);

  const sidebar = (
    <nav className="flex flex-col h-full">
      <div className="flex items-center gap-2.5 px-4 h-16">
        <div className="size-8 rounded-lg bg-accent grid place-items-center"><KeyRound className="size-4 text-white" /></div>
        <div><p className="font-semibold leading-none">DenPass</p><p className="text-[11px] text-faint mt-1">Zero-knowledge vault</p></div>
      </div>
      <div className="flex-1 overflow-y-auto px-2 space-y-0.5">
        {NAV.map(({ to, label, icon: Icon, end }) => (
          <NavLink key={to} to={to} end={end} onClick={() => setMobile(false)}
            className={({ isActive }) => cx("flex items-center gap-3 px-3 h-9 rounded-lg text-sm transition-colors", isActive ? "bg-accent-soft text-accent font-medium" : "text-muted hover:bg-surface-2 hover:text-ink")}>
            <Icon className="size-4" />{label}
          </NavLink>
        ))}
        {profile.is_staff && (
          <NavLink to="/admin" onClick={() => setMobile(false)} className={({ isActive }) => cx("flex items-center gap-3 px-3 h-9 rounded-lg text-sm mt-3", isActive ? "bg-accent-soft text-accent font-medium" : "text-muted hover:bg-surface-2 hover:text-ink")}>
            <ServerCog className="size-4" />Admin console
          </NavLink>
        )}
      </div>
      <div className="p-3 border-t border-line">
        <div className="flex items-center gap-2.5 px-1">
          <div className="size-8 rounded-full bg-surface-3 grid place-items-center text-[13px] font-semibold">{(profile.name || profile.email)[0].toUpperCase()}</div>
          <div className="min-w-0 flex-1"><p className="text-sm font-medium truncate">{profile.name || profile.email}</p><p className="text-[11px] text-faint truncate">{profile.email}</p></div>
          <button onClick={() => void logout().then(() => nav("/login"))} className="p-1.5 rounded-md text-muted hover:text-ink hover:bg-surface-2" title="Sign out" aria-label="Sign out"><LogOut className="size-4" /></button>
        </div>
      </div>
    </nav>
  );

  return (
    <div className="h-full flex">
      <aside className="hidden lg:block w-60 shrink-0 border-r border-line bg-surface">{sidebar}</aside>
      {mobile && <div className="lg:hidden fixed inset-0 z-40 bg-black/50" onClick={() => setMobile(false)}><aside className="w-64 h-full bg-surface border-r border-line" onClick={(e) => e.stopPropagation()}>{sidebar}</aside></div>}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 shrink-0 flex items-center gap-2 px-4 sm:px-6 border-b border-line bg-surface/80 backdrop-blur sticky top-0 z-30">
          <button className="lg:hidden p-2 -ml-2 text-muted" onClick={() => setMobile(true)} aria-label="Open menu"><Menu className="size-5" /></button>
          {offline && <Badge tone="warn" icon><WifiOff className="size-3" /> Offline · read-only</Badge>}
          <div className="ml-auto flex items-center gap-1">
            <ThemeSwitch /><Notifications />
            <Button size="sm" variant="secondary" onClick={lock} className="ml-1"><Lock className="size-3.5" />Lock</Button>
          </div>
        </header>
        {pending && (
          <div className="mx-4 sm:mx-6 mt-4 animate-in flex flex-wrap items-center gap-3 rounded-xl border border-warn/40 bg-warn-soft px-4 py-3">
            <Laptop className="size-5 text-warn" />
            <p className="text-sm flex-1 min-w-52"><span className="font-medium">New device is trying to sign in:</span> {pending.name} ({pending.os} · {pending.browser}) from {pending.ip}</p>
            <Button size="sm" variant="primary" onClick={() => void api("POST", `/api/devices/${pending.device_id}/approve`).then(() => { toast("Device approved", "good"); setPending(null); }).catch((e) => toast(e.message, "critical"))}>Approve</Button>
            <Button size="sm" variant="danger" onClick={() => void api("POST", `/api/devices/${pending.device_id}/reject`).then(() => { toast("Device rejected"); setPending(null); })}>Reject</Button>
            <button onClick={() => setPending(null)} aria-label="Dismiss" className="p-1 text-muted"><X className="size-4" /></button>
          </div>
        )}
        <main className="flex-1 overflow-y-auto"><div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 animate-in"><Outlet /></div></main>
      </div>
    </div>
  );
}
