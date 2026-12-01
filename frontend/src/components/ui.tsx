import { clsx } from "clsx";
import { AlertTriangle, Check, CheckCircle2, Copy, EllipsisVertical, Eye, EyeOff, Info, Loader2, Search, ShieldAlert, X, XCircle, type LucideIcon } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type RefObject } from "react";
import { secureCopy } from "../lib/clipboard";
import { getState } from "../lib/session";
import { zxcvbn } from "../lib/health";

export const cx = clsx;

type Variant = "primary" | "secondary" | "ghost" | "danger" | "soft" | "outline";
export function Button({ variant = "secondary", size = "md", loading, className, children, ...p }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md"; loading?: boolean }) {
  return (
    <button {...p} disabled={p.disabled || loading}
      className={cx("inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed select-none whitespace-nowrap",
        size === "sm" ? "h-8 px-3 text-[13px]" : "h-10 px-4 text-sm",
        variant === "primary" && "bg-accent text-white hover:bg-accent-hover shadow-sm",
        variant === "secondary" && "bg-surface border border-line hover:bg-surface-2 text-ink",
        variant === "ghost" && "hover:bg-surface-2 text-muted hover:text-ink",
        variant === "danger" && "bg-critical text-white hover:opacity-90",
        variant === "soft" && "bg-accent-soft text-accent hover:bg-accent hover:text-white",
        variant === "outline" && "bg-surface border border-accent/50 text-accent hover:bg-accent-soft",
        className)}>
      {loading && <Loader2 className="size-4 animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

export function Card({ className, children, title, action, subtitle }: { className?: string; children: ReactNode; title?: ReactNode; subtitle?: ReactNode; action?: ReactNode }) {
  return (
    <section className={cx("bg-surface border border-line rounded-2xl", className)} style={{ boxShadow: "var(--shadow)" }}>
      {(title || action) && (
        <header className="flex items-start justify-between gap-3 px-5 pt-4 pb-2">
          <div><h2 className="text-[15px] font-semibold">{title}</h2>{subtitle && <p className="text-[13px] text-muted mt-0.5">{subtitle}</p>}</div>
          {action}
        </header>
      )}
      <div className={cx(title || action ? "px-5 pb-5 pt-1" : "p-5")}>{children}</div>
    </section>
  );
}

export function Field({ label, hint, error, children }: { label: string; hint?: ReactNode; error?: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="block text-[13px] font-medium text-muted">{label}</label>
      {children(id)}
      {error ? <p className="text-[12px] text-critical">{error}</p> : hint ? <p className="text-[12px] text-faint">{hint}</p> : null}
    </div>
  );
}

export const inputCls = "w-full h-10 rounded-lg bg-surface-2 border border-line px-3 text-sm placeholder:text-faint focus:border-accent outline-none transition-colors";
export const Input = ({ className, ...p }: InputHTMLAttributes<HTMLInputElement>) => <input {...p} className={cx(inputCls, className)} />;
export function TextArea({ className, ...p }: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...p} className={cx(inputCls, "h-auto min-h-24 py-2 font-[inherit]", className)} />;
}
export function Select({ className, children, ...p }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...p} className={cx(inputCls, "pr-8", className)}>{children}</select>;
}

export function SecretInput({ value, onChange, className, ...p }: Omit<InputHTMLAttributes<HTMLInputElement>, "onChange" | "value"> & { value: string; onChange: (v: string) => void }) {
  const [show, setShow] = useState(false);
  return (
    <div className="relative">
      <input {...p} type={show ? "text" : "password"} value={value} onChange={(e) => onChange(e.target.value)} spellCheck={false} autoCapitalize="off"
        className={cx(inputCls, "pr-10 font-mono", className)} />
      <button type="button" onClick={() => setShow(!show)} className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-faint hover:text-ink" aria-label={show ? "Hide" : "Show"}>
        {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
      </button>
    </div>
  );
}

export function StrengthMeter({ password, inputs = [] }: { password: string; inputs?: string[] }) {
  if (!password) return null;
  const z = zxcvbn(password, inputs);
  const labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];
  const tone = z.score < 2 ? "bg-critical" : z.score < 3 ? "bg-serious" : z.score < 4 ? "bg-warn" : "bg-good";
  return (
    <div className="space-y-1" aria-live="polite">
      <div className="flex gap-1" aria-hidden>{[0, 1, 2, 3].map((i) => <div key={i} className={cx("h-1 flex-1 rounded-full", i < Math.max(1, z.score) ? tone : "bg-surface-3")} />)}</div>
      <p className="text-[12px] text-muted"><span className="font-medium text-ink">{labels[z.score]}</span>
        {` · ~${z.crackTimes.offlineSlowHashingXPerSecond.display} to crack offline`}{z.feedback.warning ? ` · ${z.feedback.warning}` : ""}</p>
    </div>
  );
}

export function Badge({ tone = "neutral", children, icon = false }: { tone?: "neutral" | "good" | "warn" | "critical" | "accent"; children: ReactNode; icon?: boolean }) {
  const Icon = tone === "good" ? CheckCircle2 : tone === "warn" ? AlertTriangle : tone === "critical" ? XCircle : Info;
  return (
    <span className={cx("inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[12px] font-medium border whitespace-nowrap",
      tone === "neutral" && "bg-surface-2 text-muted border-line", tone === "good" && "bg-good-soft text-good border-transparent",
      tone === "warn" && "bg-warn-soft text-warn border-transparent", tone === "critical" && "bg-critical-soft text-critical border-transparent",
      tone === "accent" && "bg-accent-soft text-accent border-transparent")}>
      {icon && <Icon className="size-3" aria-hidden />}{children}
    </span>
  );
}

export function Toggle({ checked, onChange, label, description }: { checked: boolean; onChange: (v: boolean) => void; label: string; description?: string }) {
  return (
    <label className="flex items-start justify-between gap-4 cursor-pointer py-2">
      <span><span className="block text-sm font-medium">{label}</span>{description && <span className="block text-[12px] text-muted mt-0.5">{description}</span>}</span>
      <button type="button" role="switch" aria-checked={checked} onClick={() => onChange(!checked)}
        className={cx("relative mt-0.5 h-5 w-9 shrink-0 rounded-full transition-colors", checked ? "bg-accent" : "bg-surface-3 border border-line")}>
        <span className={cx("absolute top-0.5 size-4 rounded-full bg-white shadow transition-transform", checked ? "translate-x-4.5" : "translate-x-0.5")} />
      </button>
    </label>
  );
}

export function Modal({ open, onClose, title, children, wide }: { open: boolean; onClose: () => void; title: string; children: ReactNode; wide?: boolean }) {
  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-start sm:items-center justify-center p-4 bg-black/50 backdrop-blur-[2px]" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div role="dialog" aria-modal="true" aria-label={title} className={cx("animate-in w-full bg-surface border border-line rounded-2xl shadow-2xl max-h-[90vh] overflow-y-auto", wide ? "max-w-2xl" : "max-w-md")}>
        <div className="flex items-center justify-between px-5 py-4 border-b border-line sticky top-0 bg-surface z-10">
          <h2 className="font-semibold">{title}</h2>
          <button onClick={onClose} className="p-1 rounded-md text-muted hover:text-ink hover:bg-surface-2" aria-label="Close"><X className="size-4" /></button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

export function CopyButton({ value, label = "Copy", className }: { value: string; label?: string; className?: string }) {
  const [done, setDone] = useState(false);
  const toast = useToast();
  const secs = getState().profile?.settings?.clipboard_clear_seconds ?? 30;
  return (
    <button type="button" title={label} aria-label={label} className={cx("p-1.5 rounded-md text-muted hover:text-ink hover:bg-surface-2", className)}
      onClick={async () => { await secureCopy(value, secs); setDone(true); toast(`Copied — clipboard clears in ${secs}s`, "good"); setTimeout(() => setDone(false), 1500); }}>
      {done ? <Check className="size-4 text-good" /> : <Copy className="size-4" />}
    </button>
  );
}

export const Spinner = ({ className }: { className?: string }) => <Loader2 className={cx("animate-spin text-muted", className ?? "size-5")} aria-label="Loading" />;

export function Empty({ icon: Icon = ShieldAlert, title, children }: { icon?: React.ComponentType<{ className?: string }>; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-14 px-6">
      <div className="size-12 rounded-xl bg-surface-2 grid place-items-center mb-3"><Icon className="size-6 text-faint" /></div>
      <p className="font-medium">{title}</p>
      {children && <div className="text-sm text-muted mt-1 max-w-sm">{children}</div>}
    </div>
  );
}

export function Alert({ tone = "warn", title, children }: { tone?: "warn" | "critical" | "good" | "accent"; title?: string; children: ReactNode }) {
  const Icon = tone === "good" ? CheckCircle2 : tone === "critical" ? XCircle : tone === "accent" ? Info : AlertTriangle;
  return (
    <div role={tone === "critical" ? "alert" : "status"} className={cx("flex gap-3 rounded-lg p-3 text-sm",
      tone === "warn" && "bg-warn-soft", tone === "critical" && "bg-critical-soft", tone === "good" && "bg-good-soft", tone === "accent" && "bg-accent-soft")}>
      <Icon className={cx("size-4 shrink-0 mt-0.5", tone === "warn" && "text-warn", tone === "critical" && "text-critical", tone === "good" && "text-good", tone === "accent" && "text-accent")} />
      <div className="min-w-0">{title && <p className="font-medium">{title}</p>}<div className="text-ink/80">{children}</div></div>
    </div>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; label: string; count?: number }[]; value: T; onChange: (v: T) => void }) {
  return (
    <div className="max-w-full overflow-x-auto">
      <div role="tablist" className="inline-flex gap-1 p-1 rounded-xl bg-surface-2 border border-line">
        {tabs.map((t) => {
          const on = value === t.id;
          return (
            <button key={t.id} role="tab" aria-selected={on} onClick={() => onChange(t.id)}
              className={cx("inline-flex items-center gap-2 h-9 px-3.5 rounded-lg text-sm font-medium whitespace-nowrap transition-colors",
                on ? "bg-surface text-ink shadow-sm" : "text-muted hover:text-ink")}>
              {t.label}
              {t.count !== undefined && <span className={cx("min-w-6 h-5 px-1.5 rounded-md text-[11px] font-semibold grid place-items-center tabular", on ? "bg-accent-soft text-accent" : "bg-surface-3 text-muted")}>{t.count}</span>}
            </button>
          );
        })}
      </div>
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-6">
      <div className="min-w-0"><h1 className="text-[26px] leading-tight font-bold tracking-tight">{title}</h1>{subtitle && <p className="text-sm text-muted mt-1">{subtitle}</p>}</div>
      {actions && <div className="flex gap-2 flex-wrap">{actions}</div>}
    </div>
  );
}

export function Fingerprint({ value }: { value: string }) {
  return <code className="block font-mono text-[13px] tracking-wide bg-surface-2 border border-line rounded-lg px-3 py-2 break-words">{value}</code>;
}

/** Close a popover when clicking outside it or pressing Escape. */
export function useDismiss(ref: RefObject<HTMLElement | null>, open: boolean, close: () => void) {
  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) close(); };
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && close();
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("pointerdown", onDown); document.removeEventListener("keydown", onKey); };
  }, [ref, open, close]);
}

const initials = (name: string) => name.trim().split(/[\s@._-]+/).filter(Boolean).slice(0, 2).map((w) => w[0]!.toUpperCase()).join("") || "?";
/** Round avatar: initials of a name, or an icon. */
export function Avatar({ name, icon: Icon, className }: { name?: string; icon?: LucideIcon | React.ComponentType<{ className?: string }>; className?: string }) {
  return (
    <span className={cx("size-10 shrink-0 rounded-full bg-accent-soft text-accent grid place-items-center text-[13px] font-semibold", className)} aria-hidden>
      {Icon ? <Icon className="size-[18px]" /> : initials(name ?? "")}
    </span>
  );
}

export type MenuItem = { label: string; icon?: LucideIcon; onClick: () => void; danger?: boolean; disabled?: boolean } | null | false;
/** Kebab (⋮) menu for table rows. */
export function RowMenu({ items, label = "More actions" }: { items: MenuItem[]; label?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const close = useCallback(() => setOpen(false), []);
  useDismiss(ref, open, close);
  const list = items.filter(Boolean) as Exclude<MenuItem, null | false>[];
  if (!list.length) return <span className="size-9" />;
  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen(!open)} className="size-9 grid place-items-center rounded-lg text-muted hover:text-ink hover:bg-surface-2" aria-label={label} aria-haspopup="menu" aria-expanded={open}>
        <EllipsisVertical className="size-[18px]" />
      </button>
      {open && (
        <div role="menu" className="animate-in absolute right-0 mt-1 w-56 rounded-xl border border-line bg-surface shadow-xl z-40 p-1">
          {list.map((m) => (
            <button key={m.label} role="menuitem" disabled={m.disabled} onClick={() => { setOpen(false); m.onClick(); }}
              className={cx("w-full flex items-center gap-2.5 px-3 h-9 rounded-lg text-sm text-left disabled:opacity-50", m.danger ? "text-critical hover:bg-critical-soft" : "hover:bg-surface-2")}>
              {m.icon && <m.icon className="size-4 shrink-0" />}{m.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** Search field with the icon on the right (KodiDesk style). */
export function SearchInput({ className, ...p }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <div className={cx("relative", className)}>
      <input {...p} type="search" className={cx(inputCls, "h-11 rounded-xl bg-surface pr-10")} />
      <Search className="size-[18px] absolute right-3 top-1/2 -translate-y-1/2 text-muted pointer-events-none" />
    </div>
  );
}

/** Table shell: header row + rows; use <Td>/<Th>. */
export const Th = ({ children, className }: { children?: ReactNode; className?: string }) => <th className={cx("px-4 py-3 text-left text-[13px] font-medium text-muted whitespace-nowrap", className)}>{children}</th>;
export const Td = ({ children, className }: { children?: ReactNode; className?: string }) => <td className={cx("px-4 py-3.5 align-middle", className)}>{children}</td>;

export const fmtDate = (d?: string | number | null) => (d ? new Date(d).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—");
export function timeAgo(d?: string | null) {
  if (!d) return "never";
  const s = (Date.now() - Date.parse(d)) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
export const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

// ------------------------------------------------------------------ toasts
type Toast = { id: number; msg: string; tone: "good" | "critical" | "neutral" };
const ToastCtx = createContext<(msg: string, tone?: Toast["tone"]) => void>(() => undefined);
export const useToast = () => useContext(ToastCtx);
export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((msg: string, tone: Toast["tone"] = "neutral") => {
    const id = Math.random();
    setToasts((t) => [...t, { id, msg, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4000);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="fixed bottom-4 right-4 z-[60] space-y-2" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className="animate-in flex items-center gap-2 rounded-lg bg-surface border border-line px-4 py-2.5 text-sm shadow-lg">
            {t.tone === "good" ? <CheckCircle2 className="size-4 text-good" /> : t.tone === "critical" ? <XCircle className="size-4 text-critical" /> : <Info className="size-4 text-accent" />}
            {t.msg}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}
