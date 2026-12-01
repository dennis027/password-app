import { useCallback, useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate, useSearchParams } from "react-router";
import {
  Activity, ArrowRight, Bell, Building2, ChevronDown, ChevronsLeft, ChevronsRight, CreditCard, Folder, Gauge, KeyRound, Laptop, Lightbulb,
  Lock, LogOut, Menu, Monitor, Moon, ScrollText, Search, ServerCog, Settings as Cog, Share2, ShieldCheck, Sun, Users, Vault as VaultIcon,
  WandSparkles, WifiOff, X, type LucideIcon,
} from "lucide-react";
import { api } from "../lib/api";
import { lock, logout, onEvent, useSession } from "../lib/session";
import { applyTheme, getTheme, type Theme } from "../lib/theme";
import { Badge, Button, cx, timeAgo, useDismiss, useToast } from "./ui";

type NavItem = { to: string; label: string; icon: LucideIcon; end?: boolean };
const NAV: { section: string; items: NavItem[] }[] = [
  { section: "Overview", items: [{ to: "/", label: "Dashboard", icon: Gauge, end: true }] },
  { section: "Vault", items: [
    { to: "/vault", label: "Vault", icon: VaultIcon },
    { to: "/generator", label: "Generator", icon: WandSparkles },
    { to: "/health", label: "Password health", icon: Activity },
  ] },
  { section: "Share", items: [
    { to: "/sharing", label: "Sharing", icon: Share2 },
    { to: "/orgs", label: "Organizations", icon: Building2 },
  ] },
  { section: "Security", items: [
    { to: "/devices", label: "Devices", icon: Laptop },
    { to: "/security", label: "Security", icon: ShieldCheck },
    { to: "/audit", label: "Activity log", icon: ScrollText },
  ] },
  { section: "Account", items: [
    { to: "/billing", label: "Plan & billing", icon: CreditCard },
    { to: "/settings", label: "Settings", icon: Cog },
  ] },
];
const TITLES: Record<string, string> = Object.fromEntries(NAV.flatMap((g) => g.items.map((i) => [i.to, i.label])));
const titleFor = (path: string) => TITLES[path] ?? (path.startsWith("/orgs/") ? "Organization" : path === "/admin" ? "Admin console" : "DenPass");

const store = { get: (k: string) => { try { return localStorage.getItem(k); } catch { return null; } }, set: (k: string, v: string) => { try { localStorage.setItem(k, v); } catch { /* ignore */ } } };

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

/** Square, bordered icon button used across the top bar. */
function BarButton({ children, className, ...p }: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return <button {...p} className={cx("relative size-11 shrink-0 grid place-items-center rounded-xl border border-line bg-surface text-muted hover:text-ink hover:bg-surface-2 transition-colors", className)}>{children}</button>;
}

function Popover({ button, children, align = "right", width = "w-72" }: { button: (open: boolean, toggle: () => void) => React.ReactNode; children: (close: () => void) => React.ReactNode; align?: "left" | "right"; width?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const close = useCallback(() => setOpen(false), []);
  useDismiss(ref, open, close);
  return (
    <div ref={ref} className="relative">
      {button(open, () => setOpen((o) => !o))}
      {open && <div className={cx("animate-in absolute mt-2 max-w-[calc(100vw-2rem)] bg-surface border border-line rounded-2xl shadow-2xl z-40", width, align === "right" ? "right-0" : "left-0")}>{children(close)}</div>}
    </div>
  );
}

function Notifications() {
  const [items, setItems] = useState<any[]>([]);
  const load = () => api<any[]>("GET", "/api/account/notifications").then(setItems).catch(() => undefined);
  useEffect(() => { void load(); return onEvent((e) => e.type === "notification" && void load()); }, []);
  const unread = items.filter((i) => !i.read).length;
  return (
    <Popover width="w-96" button={(open, toggle) => (
      <BarButton onClick={() => { toggle(); if (!open && unread) void api("POST", "/api/account/notifications/read").then(load); }} aria-label={`Notifications${unread ? ` (${unread} unread)` : ""}`}>
        <Bell className="size-[18px]" />
        {unread > 0 && <span className="absolute -top-1.5 -right-1.5 min-w-5 h-5 px-1 rounded-full bg-critical text-white text-[11px] font-semibold grid place-items-center tabular ring-2 ring-[var(--bg)]">{unread > 99 ? "99+" : unread}</span>}
      </BarButton>
    )}>
      {() => (
        <div className="max-h-[70vh] overflow-y-auto">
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
    </Popover>
  );
}

function ThemeSwitch() {
  const [t, setT] = useState<Theme>(getTheme());
  const next: Record<Theme, Theme> = { system: "dark", dark: "light", light: "system" };
  const Icon = t === "dark" ? Moon : t === "light" ? Sun : Monitor;
  return <BarButton onClick={() => { applyTheme(next[t]); setT(next[t]); }} title={`Theme: ${t}`} aria-label={`Theme: ${t}. Switch`}><Icon className="size-[18px]" /></BarButton>;
}

/** Ctrl/⌘+K search that jumps into the vault with the query applied (decrypted locally). */
function HeaderSearch() {
  const nav = useNavigate();
  const loc = useLocation();
  const [params] = useSearchParams();
  const [q, setQ] = useState(loc.pathname === "/vault" ? params.get("q") ?? "" : "");
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); ref.current?.focus(); } };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  const go = (value: string) => nav(`/vault${value.trim() ? `?q=${encodeURIComponent(value.trim())}` : ""}`);
  return (
    <form role="search" className="relative hidden md:block flex-1 max-w-md mx-auto" onSubmit={(e) => { e.preventDefault(); go(q); }}>
      <Search className="size-[18px] absolute left-3.5 top-1/2 -translate-y-1/2 text-faint pointer-events-none" />
      <input ref={ref} value={q} onChange={(e) => { setQ(e.target.value); if (loc.pathname === "/vault") go(e.target.value); }} placeholder="Search logins, cards, notes…" aria-label="Search vault"
        className="w-full h-11 rounded-xl bg-surface border border-line pl-10 pr-16 text-sm placeholder:text-faint focus:border-accent outline-none" />
      <kbd className="absolute right-3 top-1/2 -translate-y-1/2 text-[11px] text-faint border border-line rounded-md px-1.5 py-0.5 font-sans">Ctrl K</kbd>
    </form>
  );
}

/** Quick switch to a vault, like KodiDesk's property selector. */
function VaultSwitcher() {
  const vaults = useSession((s) => s.vaults);
  const loc = useLocation();
  const [params] = useSearchParams();
  const nav = useNavigate();
  const current = loc.pathname === "/vault" ? vaults.find((v) => v.id === params.get("vault")) : undefined;
  return (
    <Popover width="w-72" button={(_open, toggle) => (
      <button onClick={toggle} className="hidden sm:inline-flex items-center gap-2 h-11 px-3.5 rounded-xl border border-line bg-surface text-sm font-medium hover:bg-surface-2 max-w-60">
        <VaultIcon className="size-4 text-accent shrink-0" /><span className="truncate">{current?.name ?? "All vaults"}</span><ChevronDown className="size-4 text-muted shrink-0" />
      </button>
    )}>
      {(close) => (
        <div className="p-1.5 max-h-80 overflow-y-auto">
          <button onClick={() => { close(); nav("/vault"); }} className="w-full flex items-center gap-2.5 px-3 h-10 rounded-lg text-sm hover:bg-surface-2"><VaultIcon className="size-4 text-muted" />All vaults</button>
          {vaults.map((v) => (
            <button key={v.id} onClick={() => { close(); nav(`/vault?vault=${v.id}`); }}
              className={cx("w-full flex items-center gap-2.5 px-3 h-10 rounded-lg text-sm hover:bg-surface-2", current?.id === v.id && "bg-accent-soft text-accent font-medium")}>
              {v.kind === "org" ? <Users className="size-4 shrink-0" /> : <Folder className="size-4 shrink-0" />}<span className="truncate">{v.name}</span>
              {v.orgName && <span className="ml-auto text-[11px] text-faint truncate">{v.orgName}</span>}
            </button>
          ))}
        </div>
      )}
    </Popover>
  );
}

function UserMenu() {
  const profile = useSession((s) => s.profile)!;
  const nav = useNavigate();
  const name = profile.name || profile.email.split("@")[0];
  return (
    <Popover width="w-64" button={(_open, toggle) => (
      <button onClick={toggle} className="inline-flex items-center gap-2 h-11 pl-1.5 pr-3 rounded-xl border border-line bg-surface hover:bg-surface-2" aria-label="Account menu">
        <span className="size-8 rounded-full bg-accent text-white grid place-items-center text-[13px] font-semibold">{name[0]!.toUpperCase()}</span>
        <span className="hidden sm:block text-sm font-medium max-w-28 truncate">{name}</span><ChevronDown className="size-4 text-muted" />
      </button>
    )}>
      {(close) => (
        <div className="p-1.5">
          <div className="px-3 py-2.5 border-b border-line mb-1"><p className="text-sm font-semibold truncate">{profile.name || name}</p><p className="text-[12px] text-muted truncate">{profile.email}</p></div>
          {[{ to: "/settings", label: "Settings", icon: Cog }, { to: "/security", label: "Security", icon: ShieldCheck }, { to: "/devices", label: "Devices", icon: Laptop }].map((i) => (
            <button key={i.to} onClick={() => { close(); nav(i.to); }} className="w-full flex items-center gap-2.5 px-3 h-10 rounded-lg text-sm hover:bg-surface-2"><i.icon className="size-4 text-muted" />{i.label}</button>
          ))}
          <button onClick={() => { close(); lock(); }} className="w-full flex items-center gap-2.5 px-3 h-10 rounded-lg text-sm hover:bg-surface-2"><Lock className="size-4 text-muted" />Lock vault</button>
          <button onClick={() => { close(); void logout().then(() => nav("/login")); }} className="w-full flex items-center gap-2.5 px-3 h-10 rounded-lg text-sm text-critical hover:bg-critical-soft"><LogOut className="size-4" />Sign out</button>
        </div>
      )}
    </Popover>
  );
}

/** "Step n of N" setup guide, like KodiDesk's onboarding banner. */
function SetupGuide() {
  const profile = useSession((s) => s.profile)!;
  const itemCount = useSession((s) => s.items.filter((i) => !i.deleted).length);
  const [healthRun, setHealthRun] = useState<boolean | null>(null);
  const [dismissed, setDismissed] = useState(store.get("dp.guide.dismissed") === "1");
  useEffect(() => { if (!dismissed) void api<any>("GET", "/api/account/security-report").then((r) => setHealthRun(!!r.health)).catch(() => setHealthRun(true)); }, [dismissed]);
  const steps = [
    { done: itemCount > 0, text: "Your vault is empty. Add a login, card or secure note — it's encrypted before it leaves this device.", next: "Add an item", to: "/vault?new=1" },
    { done: !!profile.mfa_enabled, text: "Protect your account with two-step verification. A passkey makes phishing practically impossible.", next: "Set up two-step", to: "/security" },
    { done: healthRun !== false, text: "Check your passwords for weak, reused and breached entries — the analysis runs on this device.", next: "Run health check", to: "/health" },
  ];
  const i = steps.findIndex((s) => !s.done);
  const nav = useNavigate();
  if (dismissed || healthRun === null || i < 0) return null;
  return (
    <div className="animate-in flex flex-wrap items-center gap-x-4 gap-y-2 rounded-2xl border border-accent/25 bg-accent-soft/60 px-5 py-3.5 mb-6">
      <Lightbulb className="size-[18px] text-accent shrink-0" />
      <span className="text-[13px] font-semibold text-accent whitespace-nowrap">Step {i + 1} of {steps.length}</span>
      <p className="text-sm flex-1 min-w-52">{steps[i]!.text}</p>
      <button onClick={() => nav(steps[i]!.to)} className="inline-flex items-center gap-1 text-sm font-medium text-accent hover:underline whitespace-nowrap">Next: {steps[i]!.next}<ArrowRight className="size-4" /></button>
      <button onClick={() => { store.set("dp.guide.dismissed", "1"); setDismissed(true); }} className="p-1 text-muted hover:text-ink" aria-label="Dismiss setup guide"><X className="size-4" /></button>
    </div>
  );
}

export default function Layout() {
  useAutoLock();
  const profile = useSession((s) => s.profile)!;
  const offline = useSession((s) => s.offline);
  const [mobile, setMobile] = useState(false);
  const [collapsed, setCollapsed] = useState(store.get("dp.sidebar") === "collapsed");
  const [pending, setPending] = useState<any | null>(null);
  const toast = useToast();
  const loc = useLocation();
  useEffect(() => onEvent((e) => {
    if (e.type === "device.pending") setPending(e);
    if (e.type === "notification" && e.severity === "critical") toast(e.title, "critical");
  }), [toast]);
  useEffect(() => setMobile(false), [loc.pathname]);
  const toggleCollapsed = () => { const c = !collapsed; setCollapsed(c); store.set("dp.sidebar", c ? "collapsed" : "open"); };

  const sidebar = (rail: boolean) => (
    <nav className="flex flex-col h-full" aria-label="Main">
      <div className={cx("flex items-center gap-3 h-[88px] shrink-0", rail ? "justify-center" : "px-7")}>
        <div className="size-10 rounded-xl bg-accent grid place-items-center shrink-0"><KeyRound className="size-5 text-white" /></div>
        {!rail && <p className="text-[22px] font-bold tracking-tight">DenPass</p>}
      </div>
      <div className={cx("flex-1 overflow-y-auto pb-6", rail ? "px-3" : "px-5")}>
        {[...NAV, ...(profile.is_staff ? [{ section: "Platform", items: [{ to: "/admin", label: "Admin console", icon: ServerCog }] }] : [])].map((g) => (
          <div key={g.section} className="mt-5 first:mt-1">
            {rail ? <div className="mx-auto mb-2 h-px w-6 bg-line" /> : <p className="px-3 mb-2 text-[12px] font-medium uppercase tracking-[0.08em] text-faint">{g.section}</p>}
            <div className="space-y-1">
              {g.items.map(({ to, label, icon: Icon, end }: NavItem) => (
                <NavLink key={to} to={to} end={end} title={rail ? label : undefined}
                  className={({ isActive }) => cx("flex items-center gap-3.5 h-11 rounded-xl text-[15px] transition-colors", rail ? "justify-center" : "px-3",
                    isActive ? "bg-accent-soft text-accent font-semibold" : "text-ink/80 hover:bg-surface-2 hover:text-ink")}>
                  <Icon className="size-[19px] shrink-0" />{!rail && <span className="truncate">{label}</span>}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </div>
    </nav>
  );

  return (
    <div className="h-full flex">
      <aside className={cx("hidden lg:block shrink-0 border-r border-line bg-surface transition-[width] duration-200", collapsed ? "w-[84px]" : "w-[290px]")}>{sidebar(collapsed)}</aside>
      {mobile && <div className="lg:hidden fixed inset-0 z-40 bg-black/50" onClick={() => setMobile(false)}><aside className="w-[290px] max-w-[85vw] h-full bg-surface border-r border-line" onClick={(e) => e.stopPropagation()}>{sidebar(false)}</aside></div>}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-[76px] shrink-0 flex items-center gap-3 px-4 sm:px-6 border-b border-line bg-surface/90 backdrop-blur sticky top-0 z-30">
          <BarButton className="lg:hidden" onClick={() => setMobile(true)} aria-label="Open menu"><Menu className="size-5" /></BarButton>
          <BarButton className="hidden lg:grid" onClick={toggleCollapsed} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}>{collapsed ? <ChevronsRight className="size-5" /> : <ChevronsLeft className="size-5" />}</BarButton>
          <h1 className="text-lg font-semibold truncate min-w-0 shrink">{titleFor(loc.pathname)}</h1>
          {offline && <Badge tone="warn" icon><WifiOff className="size-3" /> Offline · read-only</Badge>}
          <HeaderSearch />
          <div className="ml-auto md:ml-0 flex items-center gap-2.5">
            <VaultSwitcher /><ThemeSwitch /><Notifications /><UserMenu />
          </div>
        </header>
        <main className="flex-1 overflow-y-auto">
          <div className="max-w-[1400px] mx-auto px-4 sm:px-6 lg:px-12 py-6 lg:py-8 animate-in">
            {pending && (
              <div className="mb-6 animate-in flex flex-wrap items-center gap-3 rounded-2xl border border-warn/40 bg-warn-soft px-5 py-3.5">
                <Laptop className="size-5 text-warn" />
                <p className="text-sm flex-1 min-w-52"><span className="font-medium">New device is trying to sign in:</span> {pending.name} ({pending.os} · {pending.browser}) from {pending.ip}</p>
                <Button size="sm" variant="primary" onClick={() => void api("POST", `/api/devices/${pending.device_id}/approve`).then(() => { toast("Device approved", "good"); setPending(null); }).catch((e) => toast(e.message, "critical"))}>Approve</Button>
                <Button size="sm" variant="danger" onClick={() => void api("POST", `/api/devices/${pending.device_id}/reject`).then(() => { toast("Device rejected"); setPending(null); })}>Reject</Button>
                <button onClick={() => setPending(null)} aria-label="Dismiss" className="p-1 text-muted"><X className="size-4" /></button>
              </div>
            )}
            <SetupGuide />
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
