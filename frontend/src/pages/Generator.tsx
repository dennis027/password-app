import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { DEFAULT_POLICY, generatePassphrase, generatePassword, type PasswordPolicy } from "../lib/crypto/generator";
import { useSession } from "../lib/session";
import { Alert, Card, CopyButton, Field, Input, PageHeader, StrengthMeter, Tabs, Toggle, cx } from "../components/ui";

export default function Generator() {
  const minLen = useSession((s) => s.policies?.min_generated_length ?? 0);
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [p, setP] = useState<PasswordPolicy>({ ...DEFAULT_POLICY, length: Math.max(20, minLen) });
  const [words, setWords] = useState(6), [sep, setSep] = useState("-"), [caps, setCaps] = useState(true), [num, setNum] = useState(true);
  const [out, setOut] = useState({ value: "", entropy: 0 }), [err, setErr] = useState<string | null>(null);
  const regen = useCallback(() => {
    try { setErr(null); setOut(mode === "password" ? generatePassword(p) : generatePassphrase(words, sep, caps, num)); } catch (e) { setErr((e as Error).message); }
  }, [mode, p, words, sep, caps, num]);
  useEffect(regen, [regen]);
  const bits = Math.round(out.entropy);
  return (
    <>
      <PageHeader title="Generator" subtitle="Cryptographically secure (Web Crypto CSPRNG, rejection-sampled, no modulo bias). Nothing is sent anywhere." />
      <div className="grid lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] gap-5">
        <Card>
          <Tabs tabs={[{ id: "password", label: "Password" }, { id: "passphrase", label: "Passphrase" }]} value={mode} onChange={setMode} />
          <div className="mt-6 rounded-xl bg-surface-2 border border-line p-5 flex items-center gap-3">
            <p className="flex-1 font-mono text-lg break-all leading-relaxed" aria-live="polite">{out.value}</p>
            <button onClick={regen} className="p-2 rounded-lg hover:bg-surface-3 text-muted" aria-label="Regenerate"><RefreshCw className="size-5" /></button>
            <CopyButton value={out.value} />
          </div>
          <div className="mt-3 flex items-center gap-3 text-sm"><span className="tabular font-medium">{bits} bits of entropy</span>
            <span className={cx("text-[12px]", bits >= 80 ? "text-good" : bits >= 60 ? "text-warn" : "text-critical")}>{bits >= 100 ? "Excellent" : bits >= 80 ? "Strong" : bits >= 60 ? "OK for online accounts" : "Too weak"}</span></div>
          <div className="mt-2"><StrengthMeter password={out.value} /></div>
          {err && <div className="mt-3"><Alert tone="critical">{err}</Alert></div>}
          {minLen > 0 && <p className="mt-3 text-[12px] text-faint">Your organization requires generated passwords of at least {minLen} characters.</p>}
        </Card>
        <Card title="Options">
          {mode === "password" ? (
            <div className="space-y-2">
              <Field label={`Length: ${p.length}`}>{(id) => <input id={id} type="range" min={Math.max(8, minLen)} max={128} value={p.length} onChange={(e) => setP({ ...p, length: +e.target.value })} className="w-full accent-[var(--accent)]" />}</Field>
              <Toggle label="Uppercase (A–Z)" checked={p.uppercase} onChange={(v) => setP({ ...p, uppercase: v })} />
              <Toggle label="Lowercase (a–z)" checked={p.lowercase} onChange={(v) => setP({ ...p, lowercase: v })} />
              <Toggle label="Digits (0–9)" checked={p.digits} onChange={(v) => setP({ ...p, digits: v })} />
              <Toggle label="Symbols" checked={p.symbols} onChange={(v) => setP({ ...p, symbols: v })} />
              <Toggle label="Avoid look-alikes" description="Excludes I l 1 O 0 o and quotes" checked={p.excludeAmbiguous} onChange={(v) => setP({ ...p, excludeAmbiguous: v })} />
              <div className="grid grid-cols-2 gap-3 pt-2">
                <Field label="Min digits">{(id) => <Input id={id} type="number" min={0} max={10} value={p.minDigits} onChange={(e) => setP({ ...p, minDigits: +e.target.value })} />}</Field>
                <Field label="Min symbols">{(id) => <Input id={id} type="number" min={0} max={10} value={p.minSymbols} onChange={(e) => setP({ ...p, minSymbols: +e.target.value })} />}</Field>
              </div>
            </div>
          ) : (
            <div className="space-y-2">
              <Field label={`Words: ${words}`} hint="EFF large wordlist (7,776 words, ~12.9 bits each)">{(id) => <input id={id} type="range" min={4} max={12} value={words} onChange={(e) => setWords(+e.target.value)} className="w-full accent-[var(--accent)]" />}</Field>
              <Field label="Separator">{(id) => <Input id={id} value={sep} maxLength={3} onChange={(e) => setSep(e.target.value)} />}</Field>
              <Toggle label="Capitalize words" checked={caps} onChange={setCaps} />
              <Toggle label="Include a number" checked={num} onChange={setNum} />
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
