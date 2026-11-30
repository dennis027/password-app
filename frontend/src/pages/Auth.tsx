import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Fingerprint as FpIcon, KeyRound, Laptop, Lock, MailCheck, ShieldCheck, Smartphone } from "lucide-react";
import { api, ApiError, errorMessage } from "../lib/api";
import { logout, mfaPasskey, mfaRecovery, mfaTotp, pollDevice, startLogin, unlock, useSession, type LoginStep } from "../lib/session";
import * as keys from "../lib/crypto/keys";
import * as V from "../lib/crypto/vault";
import { b64e } from "../lib/crypto/encoding";
import { InvalidMasterPassword, WeakParameters } from "../lib/crypto/errors";
import { download } from "../lib/importExport";
import { zxcvbn } from "../lib/health";
import { Alert, Button, CopyButton, Field, Input, SecretInput, Spinner, StrengthMeter } from "../components/ui";

function Shell({ title, subtitle, children, footer }: { title: string; subtitle?: ReactNode; children: ReactNode; footer?: ReactNode }) {
  return (
    <div className="min-h-full flex">
      <div className="hidden lg:flex w-[44%] relative overflow-hidden border-r border-line bg-surface flex-col justify-between p-10">
        <div className="flex items-center gap-2.5"><div className="size-9 rounded-xl bg-accent grid place-items-center"><KeyRound className="size-5 text-white" /></div><span className="text-lg font-semibold">DenPass</span></div>
        <div className="max-w-md">
          <h2 className="text-3xl font-semibold tracking-tight leading-tight">Your secrets are encrypted before they leave this device.</h2>
          <ul className="mt-8 space-y-4 text-sm text-muted">
            {[["Zero-knowledge", "Argon2id + XChaCha20-Poly1305 in your browser. The server only ever stores ciphertext."],
              ["Zero-trust devices", "Every new device needs approval from one you already trust."],
              ["Phishing-resistant", "Passkeys (WebAuthn) bound to this site's origin."]].map(([t, d]) => (
              <li key={t} className="flex gap-3"><ShieldCheck className="size-5 text-accent shrink-0" /><span><span className="text-ink font-medium">{t}.</span> {d}</span></li>
            ))}
          </ul>
        </div>
        <p className="text-[12px] text-faint">We can't read, reset, or recover your master password. Keep your recovery key safe.</p>
      </div>
      <div className="flex-1 grid place-items-center p-6">
        <div className="w-full max-w-sm animate-in">
          <div className="lg:hidden flex items-center gap-2 mb-8"><div className="size-8 rounded-lg bg-accent grid place-items-center"><KeyRound className="size-4 text-white" /></div><span className="font-semibold">DenPass</span></div>
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {subtitle && <p className="text-sm text-muted mt-1.5">{subtitle}</p>}
          <div className="mt-7">{children}</div>
          {footer && <div className="mt-6 text-sm text-muted">{footer}</div>}
        </div>
      </div>
    </div>
  );
}

const useReady = () => useSession((s) => s.phase) !== "boot";

// ====================================================================== login

export function Login() {
  const ready = useReady();
  const phase = useSession((s) => s.phase);
  const nav = useNavigate();
  const [email, setEmail] = useState(""), [pw, setPw] = useState("");
  const [step, setStep] = useState<LoginStep | null>(null);
  const [code, setCode] = useState(""), [useRecovery, setUseRecovery] = useState(false);
  const [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  useEffect(() => { if (phase === "unlocked") nav("/", { replace: true }); }, [phase, nav]);

  useEffect(() => {
    if (step?.status !== "device_approval_required") return;
    const t = window.setInterval(() => void pollDevice(step.pending_token).catch((e) => { setErr(errorMessage(e)); setStep(null); }), 3000);
    return () => window.clearInterval(t);
  }, [step]);

  const run = async (fn: () => Promise<LoginStep>) => {
    setBusy(true); setErr(null);
    try { setStep(await fn()); } catch (e) {
      if (e instanceof WeakParameters) setErr("The server sent unsafe key-derivation settings. Sign-in was stopped to protect your password.");
      else if (e instanceof ApiError && e.code === "email_not_verified") setErr("Verify your email first — check your inbox for the link.");
      else setErr(errorMessage(e));
    } finally { setBusy(false); }
  };

  if (step?.status === "mfa_required") {
    const methods = step.methods;
    return (
      <Shell title="Two-step verification" subtitle="Confirm it's you with your second factor.">
        <div className="space-y-4">
          {err && <Alert tone="critical">{err}</Alert>}
          {methods.includes("webauthn") && <Button variant="primary" className="w-full" loading={busy} onClick={() => run(() => mfaPasskey(step.mfa_token))}><FpIcon className="size-4" />Use passkey / security key</Button>}
          {(methods.includes("totp") || methods.includes("recovery_code")) && (
            <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void run(() => (useRecovery ? mfaRecovery : mfaTotp)(step.mfa_token, code)); }}>
              <Field label={useRecovery ? "Recovery code" : "6-digit code from your authenticator"}>{(id) =>
                <Input id={id} value={code} onChange={(e) => setCode(e.target.value)} autoFocus autoComplete="one-time-code" inputMode={useRecovery ? "text" : "numeric"} placeholder={useRecovery ? "XXXXX-XXXXX" : "123456"} className="font-mono tracking-widest" />}</Field>
              <Button type="submit" variant={methods.includes("webauthn") ? "secondary" : "primary"} className="w-full" loading={busy}><Smartphone className="size-4" />Verify</Button>
              {methods.includes("recovery_code") && <button type="button" className="text-sm text-accent" onClick={() => setUseRecovery(!useRecovery)}>{useRecovery ? "Use authenticator code" : "Use a recovery code"}</button>}
            </form>
          )}
        </div>
      </Shell>
    );
  }

  if (step?.status === "device_approval_required") {
    return (
      <Shell title="Approve this device" subtitle="This is a new device. For your protection, it needs approval before it can access your vault.">
        <div className="space-y-5">
          <div className="flex gap-3 p-4 rounded-xl bg-surface border border-line"><Laptop className="size-5 text-accent shrink-0" />
            <div className="text-sm space-y-1"><p>Approve it from a device you're already signed in on, or use the link we emailed you.</p>
              <p className="text-muted">Device key fingerprint: <code className="font-mono text-ink">{step.device_fingerprint}</code></p></div></div>
          <div className="flex items-center gap-3 text-sm text-muted"><Spinner className="size-4" />Waiting for approval…</div>
          {err && <Alert tone="critical">{err}</Alert>}
          <Button variant="ghost" onClick={() => setStep(null)}>Cancel</Button>
        </div>
      </Shell>
    );
  }

  return (
    <Shell title="Sign in" subtitle="Your master password never leaves this device." footer={<>New here? <Link className="text-accent" to="/register">Create an account</Link> · <Link className="text-accent" to="/recover">Forgot master password?</Link></>}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run(() => startLogin(email, pw)); }}>
        {err && <Alert tone="critical">{err}</Alert>}
        <Field label="Email">{(id) => <Input id={id} type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} autoFocus />}</Field>
        <Field label="Master password">{(id) => <SecretInput id={id} autoComplete="current-password" required value={pw} onChange={setPw} />}</Field>
        <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={!ready}>{busy ? "Deriving keys…" : "Sign in"}</Button>
        <p className="text-[12px] text-faint text-center">Key derivation (Argon2id, 64 MiB) takes about a second by design.</p>
      </form>
    </Shell>
  );
}

// ====================================================================== registration

export function Register() {
  const ready = useReady();
  const [email, setEmail] = useState(""), [name, setName] = useState(""), [pw, setPw] = useState(""), [pw2, setPw2] = useState(""), [hint, setHint] = useState(false);
  const [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const [recoveryKey, setRecoveryKey] = useState<string | null>(null), [saved, setSaved] = useState(false), [done, setDone] = useState(false);
  const z = pw ? zxcvbn(pw, [email, name]) : null;

  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    if (pw !== pw2) return setErr("Passwords don't match.");
    if ([...pw].length < 12) return setErr("Use at least 12 characters.");
    if (!z || z.score < 3) return setErr("This master password is too easy to guess. Try a passphrase of 4+ random words.");
    if (!hint) return setErr("Please confirm you understand we cannot reset your master password.");
    setBusy(true);
    try {
      await new Promise((r) => setTimeout(r, 30));
      const { payload, account, recoveryKey } = keys.createAccount(pw);
      const vid = crypto.randomUUID(), vk = V.newKey();
      await api("POST", "/api/auth/register", { ...payload, email, name, personal_vault: { id: vid, name_ciphertext: V.encryptVaultName(vk, vid, "Personal"), wrapped_key: V.wrapVaultKey(account, vid, vk) } }, { auth: false });
      setRecoveryKey(recoveryKey);
    } catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };

  if (done) return <Shell title="Check your email" subtitle={<>We sent a verification link to <span className="text-ink">{email}</span>. Verify, then sign in.</>}><div className="space-y-4"><MailCheck className="size-10 text-accent" /><Link to="/login"><Button variant="primary" className="w-full">Go to sign in</Button></Link></div></Shell>;
  if (recoveryKey) return (
    <Shell title="Save your recovery key" subtitle="It's the only way back into your vault if you forget your master password. We can't see it or regenerate it.">
      <div className="space-y-4">
        <div className="relative rounded-xl border-2 border-dashed border-accent/50 bg-accent-soft p-4 font-mono text-[15px] leading-relaxed break-all tracking-wide">{recoveryKey}<CopyButton value={recoveryKey} className="absolute top-2 right-2" /></div>
        <Button className="w-full" onClick={() => download("denpass-recovery-key.txt", `DenPass recovery key for ${email}\n\n${recoveryKey}\n\nStore offline (printed or in a safe). Anyone with this key AND access to your email can recover your account.\n`, "text/plain")}>Download as text file</Button>
        <label className="flex gap-2 text-sm"><input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} className="mt-0.5 accent-[var(--accent)]" />I've stored my recovery key somewhere safe and offline.</label>
        <Button variant="primary" className="w-full" disabled={!saved} onClick={() => { setDone(true); setRecoveryKey(null); }}>Continue</Button>
      </div>
    </Shell>
  );
  return (
    <Shell title="Create your vault" subtitle="Encryption keys are generated in your browser." footer={<>Already have an account? <Link className="text-accent" to="/login">Sign in</Link></>}>
      <form className="space-y-4" onSubmit={submit}>
        {err && <Alert tone="critical">{err}</Alert>}
        <Field label="Name (optional)">{(id) => <Input id={id} value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" />}</Field>
        <Field label="Email">{(id) => <Input id={id} type="email" required value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" />}</Field>
        <Field label="Master password" hint="At least 12 characters. A random passphrase is easier to remember and much stronger.">{(id) => <SecretInput id={id} required value={pw} onChange={setPw} autoComplete="new-password" />}</Field>
        <StrengthMeter password={pw} inputs={[email, name]} />
        <Field label="Confirm master password">{(id) => <SecretInput id={id} required value={pw2} onChange={setPw2} autoComplete="new-password" />}</Field>
        <label className="flex gap-2 text-[13px] text-muted"><input type="checkbox" checked={hint} onChange={(e) => setHint(e.target.checked)} className="mt-0.5 accent-[var(--accent)]" />I understand DenPass cannot see or reset my master password.</label>
        <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={!ready}>Create account</Button>
      </form>
    </Shell>
  );
}

// ====================================================================== token pages

function TokenAction({ title, path, success, cta }: { title: string; path: string; success: string; cta: string }) {
  const [params] = useSearchParams();
  const [state, setState] = useState<"idle" | "busy" | "ok" | "err">("idle"), [msg, setMsg] = useState("");
  const go = () => { setState("busy"); api("POST", path, { token: params.get("token") }, { auth: false }).then(() => setState("ok")).catch((e) => { setMsg(errorMessage(e)); setState("err"); }); };
  return (
    <Shell title={title}>
      {state === "ok" ? <div className="space-y-4"><Alert tone="good">{success}</Alert><Link to="/login"><Button variant="primary" className="w-full">Continue to sign in</Button></Link></div>
        : <div className="space-y-4">{state === "err" && <Alert tone="critical">{msg}</Alert>}<Button variant="primary" className="w-full" loading={state === "busy"} onClick={go}>{cta}</Button></div>}
    </Shell>
  );
}
export const VerifyEmail = () => <TokenAction title="Verify your email" path="/api/auth/verify-email" success="Email verified." cta="Verify email" />;
export const ApproveDevice = () => <TokenAction title="Approve new device" path="/api/devices/approve-by-email" success="Device approved. It can now finish signing in." cta="Yes, this was me — approve" />;

// ====================================================================== recovery (recovery key)

export function Recover() {
  const ready = useReady();
  const [email, setEmail] = useState(""), [rk, setRk] = useState(""), [mfa, setMfa] = useState(""), [needMfa, setNeedMfa] = useState(false);
  const [pw, setPw] = useState(""), [pw2, setPw2] = useState("");
  const [start, setStart] = useState<any>(null), [newKey, setNewKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const begin = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try {
      const body: any = { email, recovery_auth_key: b64e(keys.recoveryAuthKey(rk)) };
      if (needMfa) Object.assign(body, mfa.includes("-") ? { mfa_method: "recovery_code", mfa_code: mfa } : { mfa_method: "totp", mfa_code: mfa });
      setStart(await api("POST", "/api/auth/recover/start", body, { auth: false }));
    } catch (e) { if (e instanceof ApiError && e.code === "mfa_required") setNeedMfa(true); setErr(errorMessage(e)); } finally { setBusy(false); }
  };
  const finish = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    if (pw !== pw2) return setErr("Passwords don't match.");
    if (zxcvbn(pw).score < 3) return setErr("Choose a stronger master password.");
    setBusy(true);
    try {
      await new Promise((r) => setTimeout(r, 30));
      const r = keys.recoverAccount(start.account_id, rk, start.recovery_wrapped_account_key, start.wrapped_identity, pw);
      await api("POST", "/api/auth/recover/complete", { recovery_token: start.recovery_token, master: r.master, recovery: r.recovery }, { auth: false });
      setNewKey(r.newRecoveryKey);
    } catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };
  if (newKey) return <Shell title="Account recovered" subtitle="Your old recovery key no longer works. Save this new one now."><div className="space-y-4"><div className="relative rounded-xl border-2 border-dashed border-accent/50 bg-accent-soft p-4 font-mono break-all">{newKey}<CopyButton value={newKey} className="absolute top-2 right-2" /></div><Link to="/login"><Button variant="primary" className="w-full">Sign in</Button></Link></div></Shell>;
  if (start) return (
    <Shell title="Set a new master password" subtitle="Your vault data is intact — your recovery key unlocked it.">
      <form className="space-y-4" onSubmit={finish}>
        {err && <Alert tone="critical">{err}</Alert>}
        <Field label="New master password">{(id) => <SecretInput id={id} value={pw} onChange={setPw} autoComplete="new-password" />}</Field>
        <StrengthMeter password={pw} />
        <Field label="Confirm">{(id) => <SecretInput id={id} value={pw2} onChange={setPw2} autoComplete="new-password" />}</Field>
        <Button type="submit" variant="primary" className="w-full" loading={busy}>Recover account</Button>
      </form>
    </Shell>
  );
  return (
    <Shell title="Recover your account" subtitle="Use the recovery key you saved when you signed up." footer={<>No recovery key? <button type="button" className="text-accent" onClick={() => {
        if (!email) { setErr("Enter your email above first."); return; }
        if (!confirm("Resetting deletes everything in your vault. Send a reset link to " + email + "?")) return;
        void api("POST", "/api/auth/reset/request", { email }, { auth: false }).then(() => setErr(null)).then(() => alert("If an account exists, a reset link was emailed."));
      }}>Reset account (deletes vault data)</button></>}>
      <form className="space-y-4" onSubmit={begin}>
        {err && <Alert tone="critical">{err}</Alert>}
        <Field label="Email">{(id) => <Input id={id} type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />}</Field>
        <Field label="Recovery key" hint="Typos in O/0 and I/1 are tolerated; a checksum catches other mistakes.">{(id) => <Input id={id} value={rk} onChange={(e) => setRk(e.target.value)} placeholder="DPRK-XXXXX-XXXXX-…" className="font-mono" required />}</Field>
        {needMfa && <Field label="Authenticator code or MFA recovery code">{(id) => <Input id={id} value={mfa} onChange={(e) => setMfa(e.target.value)} className="font-mono" />}</Field>}
        <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={!ready}>Continue</Button>
      </form>
    </Shell>
  );
}

export function ResetAccount() {
  const ready = useReady();
  const [params] = useSearchParams();
  const [pw, setPw] = useState(""), [mfa, setMfa] = useState(""), [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null), [rk, setRk] = useState<string | null>(null);
  const [info, setInfo] = useState<{ account_id: string; mfa_required: boolean } | null>(null);
  useEffect(() => { void api<any>("POST", "/api/auth/reset/info", { token: params.get("token") }, { auth: false }).then(setInfo).catch((e) => setErr(errorMessage(e))); }, [params]);
  const go = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    if (confirm !== "DELETE MY VAULT") return setErr("Type DELETE MY VAULT to confirm.");
    if (zxcvbn(pw).score < 3) return setErr("Choose a stronger master password.");
    setBusy(true);
    try {
      if (!info) throw new Error("Reset link invalid or expired");
      // The account id is kept server-side and bound into every AEAD context, so new keys must use it.
      const { payload, account, recoveryKey } = keys.createAccount(pw, undefined, info.account_id);
      const vid = crypto.randomUUID(), vk = V.newKey();
      await api("POST", "/api/auth/reset/confirm", { token: params.get("token"), ...(mfa ? { mfa_method: mfa.includes("-") ? "recovery_code" : "totp", mfa_code: mfa } : {}),
        master: payload.master, recovery: payload.recovery, public_identity: payload.public_identity, wrapped_identity: payload.wrapped_identity,
        personal_vault: { id: vid, name_ciphertext: V.encryptVaultName(vk, vid, "Personal"), wrapped_key: V.wrapVaultKey(account, vid, vk) } }, { auth: false });
      setRk(recoveryKey);
    } catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };
  return (
    <Shell title="Reset account" subtitle="This permanently deletes everything in your vault. Use only if you lost both your master password and recovery key.">
      {rk ? <div className="space-y-4"><Alert tone="good" title="Reset complete">Save your new recovery key now — it won't be shown again.</Alert>
        <div className="relative rounded-xl border-2 border-dashed border-accent/50 bg-accent-soft p-4 font-mono break-all">{rk}<CopyButton value={rk} className="absolute top-2 right-2" /></div>
        <Link to="/login"><Button variant="primary" className="w-full">Sign in</Button></Link></div> : (
        <form className="space-y-4" onSubmit={go}>
          {err && <Alert tone="critical">{err}</Alert>}
          <Alert tone="critical" title="Irreversible">Shared vault access and emergency contacts will also be reset.</Alert>
          <Field label="New master password">{(id) => <SecretInput id={id} value={pw} onChange={setPw} />}</Field>
          <StrengthMeter password={pw} />
          {info?.mfa_required && <Field label="Authenticator code or MFA recovery code">{(id) => <Input id={id} value={mfa} onChange={(e) => setMfa(e.target.value)} className="font-mono" />}</Field>}
          <Field label="Type DELETE MY VAULT">{(id) => <Input id={id} value={confirm} onChange={(e) => setConfirm(e.target.value)} />}</Field>
          <Button type="submit" variant="danger" className="w-full" loading={busy} disabled={!ready}>Reset and delete vault</Button>
        </form>
      )}
    </Shell>
  );
}

// ====================================================================== lock screen

export function UnlockScreen() {
  const profile = useSession((s) => s.profile)!;
  const offline = useSession((s) => s.offline);
  const [pw, setPw] = useState(""), [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const ref = useRef<HTMLInputElement>(null);
  const go = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try { await unlock(pw); } catch (e) { setErr(e instanceof InvalidMasterPassword ? "Incorrect master password." : errorMessage(e)); setPw(""); ref.current?.focus(); } finally { setBusy(false); }
  };
  return (
    <Shell title="Vault locked" subtitle={<>Signed in as <span className="text-ink">{profile.email}</span>. Unlocking happens entirely on this device.</>}
      footer={<button className="text-accent" onClick={() => void logout()}>Sign out</button>}>
      <form className="space-y-4" onSubmit={go}>
        {offline && <Alert tone="warn">You're offline. The vault will open read-only from the encrypted local cache.</Alert>}
        {err && <Alert tone="critical">{err}</Alert>}
        <Field label="Master password">{(id) => <SecretInput id={id} autoFocus value={pw} onChange={setPw} autoComplete="current-password" />}</Field>
        <Button type="submit" variant="primary" className="w-full" loading={busy}><Lock className="size-4" />{busy ? "Deriving keys…" : "Unlock"}</Button>
      </form>
    </Shell>
  );
}
