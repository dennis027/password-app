import { useEffect, useState, type FormEvent } from "react";
import QRCode from "qrcode";
import { Fingerprint as FpIcon, KeyRound, RefreshCw, ShieldCheck, Smartphone, Trash2 } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { getState, logout, reauthKey, useSession } from "../lib/session";
import * as keys from "../lib/crypto/keys";
import * as V from "../lib/crypto/vault";
import { createPasskey } from "../lib/webauthn";
import { zxcvbn } from "../lib/health";
import { idbSet } from "../lib/idb";
import { Alert, Badge, Button, Card, CopyButton, Field, Fingerprint, Input, Modal, PageHeader, SecretInput, StrengthMeter, fmtDate, useToast } from "../components/ui";

/** Ask for the master password and return the derived auth key (step-up for sensitive actions). */
function useReauth() {
  const [req, setReq] = useState<{ title: string; resolve: (k: string | null) => void } | null>(null);
  const [pw, setPw] = useState(""), [busy, setBusy] = useState(false);
  const ask = (title: string) => new Promise<string | null>((resolve) => setReq({ title, resolve }));
  const modal = req && (
    <Modal open title={req.title} onClose={() => { req.resolve(null); setReq(null); setPw(""); }}>
      <form className="space-y-4" onSubmit={async (e) => { e.preventDefault(); setBusy(true); await new Promise((r) => setTimeout(r, 20)); const k = reauthKey(pw); setBusy(false); setPw(""); req.resolve(k); setReq(null); }}>
        <Field label="Confirm with your master password">{(id) => <SecretInput id={id} value={pw} onChange={setPw} autoFocus autoComplete="current-password" />}</Field>
        <Button type="submit" variant="primary" className="w-full" loading={busy}>Confirm</Button>
      </form>
    </Modal>
  );
  return { ask, modal };
}

function Codes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  return (
    <Modal open title="Save your MFA recovery codes" onClose={onDone}>
      <div className="space-y-4">
        <p className="text-sm text-muted">Each code works once if you lose your authenticator or passkey. They won't be shown again.</p>
        <div className="relative grid grid-cols-2 gap-2 rounded-xl bg-surface-2 border border-line p-4 font-mono text-sm">{codes.map((c) => <span key={c}>{c}</span>)}<CopyButton value={codes.join("\n")} className="absolute top-2 right-2" /></div>
        <Button variant="primary" className="w-full" onClick={onDone}>I've saved them</Button>
      </div>
    </Modal>
  );
}

export default function Security() {
  const profile = useSession((s) => s.profile)!;
  const [mfa, setMfa] = useState<any>(null);
  const [totp, setTotp] = useState<{ secret: string; qr: string } | null>(null), [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null), [err, setErr] = useState<string | null>(null);
  const { ask, modal } = useReauth();
  const toast = useToast();
  const load = () => api("GET", "/api/account/mfa").then(setMfa);
  useEffect(() => { void load(); }, []);
  const guard = async (fn: () => Promise<void>) => { setErr(null); try { await fn(); } catch (e) { setErr(errorMessage(e)); } };

  const startTotp = () => guard(async () => {
    const k = await ask("Set up authenticator app"); if (!k) return;
    const r = await api<any>("POST", "/api/account/mfa/totp/setup", { auth_key: k });
    setTotp({ secret: r.secret, qr: await QRCode.toDataURL(r.otpauth_uri, { margin: 1, width: 200 }) });
  });
  const enableTotp = (e: FormEvent) => { e.preventDefault(); void guard(async () => {
    const r = await api<any>("POST", "/api/account/mfa/totp/enable", { code }); setTotp(null); setCode(""); if (r.recovery_codes) setCodes(r.recovery_codes); toast("Authenticator enabled", "good"); void load();
  }); };
  const addPasskey = () => guard(async () => {
    const k = await ask("Add a passkey"); if (!k) return;
    const opts = await api("POST", "/api/account/mfa/webauthn/options", { auth_key: k });
    const credential = await createPasskey(opts);
    const name = prompt("Name this passkey", "Security key") || "Passkey";
    const r = await api<any>("POST", "/api/account/mfa/webauthn/verify", { credential, name });
    if (r.recovery_codes) setCodes(r.recovery_codes);
    toast("Passkey added", "good"); void load();
  });

  return (
    <>
      <PageHeader title="Security" subtitle="Authentication factors, keys, and recovery." />
      {err && <div className="mb-4"><Alert tone="critical">{err}</Alert></div>}
      <div className="grid lg:grid-cols-2 gap-5">
        <Card title="Two-step verification" subtitle="Required for admin access and organizations that enforce it.">
          {!mfa ? null : (
            <div className="space-y-4">
              <div className="flex items-center gap-3 p-3 rounded-lg bg-surface-2"><FpIcon className="size-5 text-accent" /><div className="flex-1"><p className="text-sm font-medium">Passkeys & security keys</p><p className="text-[12px] text-muted">Phishing-resistant (WebAuthn / FIDO2)</p></div><Button size="sm" variant="primary" onClick={addPasskey}>Add</Button></div>
              {mfa.webauthn.map((c: any) => (
                <div key={c.id} className="flex items-center gap-3 text-sm pl-3"><KeyRound className="size-4 text-muted" /><span className="flex-1">{c.name}{c.backed_up && <Badge>synced</Badge>}</span><span className="text-[12px] text-faint">used {c.last_used_at ? fmtDate(c.last_used_at) : "never"}</span>
                  <button aria-label="Remove passkey" className="p-1 text-muted hover:text-critical" onClick={() => guard(async () => { const k = await ask("Remove passkey"); if (k) { await api("POST", `/api/account/mfa/webauthn/${c.id}/delete`, { auth_key: k }); void load(); } })}><Trash2 className="size-4" /></button></div>
              ))}
              <div className="flex items-center gap-3 p-3 rounded-lg bg-surface-2"><Smartphone className="size-5 text-accent" /><div className="flex-1"><p className="text-sm font-medium">Authenticator app</p><p className="text-[12px] text-muted">TOTP (Google Authenticator, Aegis, 1Password…)</p></div>
                {mfa.totp_enabled ? <><Badge tone="good" icon>on</Badge><Button size="sm" variant="ghost" onClick={() => guard(async () => { const k = await ask("Disable authenticator"); if (k) { await api("POST", "/api/account/mfa/totp/disable", { auth_key: k }); void load(); } })}>Disable</Button></>
                  : <Button size="sm" onClick={startTotp}>Set up</Button>}</div>
              {totp && (
                <form onSubmit={enableTotp} className="flex flex-wrap gap-4 items-start p-3 rounded-lg border border-line">
                  <img src={totp.qr} alt="TOTP QR code" className="size-40 rounded-lg bg-white p-1" />
                  <div className="flex-1 min-w-48 space-y-3"><p className="text-[12px] text-muted">Scan, or enter the key manually:</p><code className="block text-[12px] break-all font-mono">{totp.secret}</code>
                    <Field label="Code from the app">{(id) => <Input id={id} value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" className="font-mono tracking-widest" />}</Field>
                    <Button type="submit" variant="primary">Verify & enable</Button></div>
                </form>
              )}
              {(mfa.totp_enabled || mfa.webauthn.length > 0) && (
                <div className="flex items-center justify-between text-sm"><span>Recovery codes remaining: <span className="font-semibold tabular">{mfa.recovery_codes_remaining}</span></span>
                  <Button size="sm" variant="ghost" onClick={() => guard(async () => { const k = await ask("Generate new recovery codes"); if (k) { setCodes((await api<any>("POST", "/api/account/mfa/recovery-codes", { auth_key: k })).recovery_codes); void load(); } })}><RefreshCw className="size-3.5" />Regenerate</Button></div>
              )}
            </div>
          )}
        </Card>

        <Card title="Your identity fingerprint" subtitle="Others compare this with you before sharing. If it ever changes unexpectedly, stop and investigate.">
          <Fingerprint value={profile.fingerprint} />
          <p className="text-[12px] text-faint mt-3">SHA-256 over your X25519 encryption key and Ed25519 signing key.</p>
        </Card>

        <ChangePassword ask={ask} />
        <RotateKeys ask={ask} />

        <Card title="Delete account" subtitle="Permanently deletes your vaults and all data. Cannot be undone." className="border-critical/40">
          <Button variant="danger" onClick={() => guard(async () => { if (!confirm("Delete your account and all vault data permanently?")) return; const k = await ask("Delete account"); if (!k) return; await api("POST", "/api/account/delete", { auth_key: k }); await logout(); })}><Trash2 className="size-4" />Delete my account</Button>
        </Card>
      </div>
      {modal}
      {codes && <Codes codes={codes} onDone={() => setCodes(null)} />}
    </>
  );
}

function ChangePassword({ ask }: { ask: (t: string) => Promise<string | null> }) {
  const [pw, setPw] = useState(""), [pw2, setPw2] = useState(""), [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null);
  const toast = useToast();
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    if (pw !== pw2) return setErr("Passwords don't match.");
    if (zxcvbn(pw).score < 3) return setErr("Choose a stronger master password.");
    const current = await ask("Confirm current master password"); if (!current) return;
    setBusy(true);
    try {
      const master = keys.changeMasterPassword(getState().account!, pw);
      const r = await api<any>("POST", "/api/account/master-password", { current_auth_key: current, master });
      const me = await api<any>("GET", "/api/account/me"); await idbSet("profile", me);
      toast(`Master password changed · ${r.sessions_revoked} other session(s) signed out`, "good"); setPw(""); setPw2("");
    } catch (er) { setErr(errorMessage(er)); } finally { setBusy(false); }
  };
  return (
    <Card title="Change master password" subtitle="Re-wraps your account key with new Argon2id parameters; vault data stays as is.">
      <form className="space-y-3" onSubmit={submit}>
        {err && <Alert tone="critical">{err}</Alert>}
        <Field label="New master password">{(id) => <SecretInput id={id} value={pw} onChange={setPw} autoComplete="new-password" />}</Field>
        <StrengthMeter password={pw} />
        <Field label="Confirm">{(id) => <SecretInput id={id} value={pw2} onChange={setPw2} autoComplete="new-password" />}</Field>
        <Button type="submit" variant="primary" loading={busy}>Change password</Button>
      </form>
    </Card>
  );
}

function RotateKeys({ ask }: { ask: (t: string) => Promise<string | null> }) {
  const [pw, setPw] = useState(""), [busy, setBusy] = useState(false), [err, setErr] = useState<string | null>(null), [rk, setRk] = useState<string | null>(null);
  const go = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    const current = await ask("Confirm to rotate keys"); if (!current) return;
    setBusy(true);
    try {
      const s = getState();
      const own = Object.fromEntries(s.vaults.filter((v) => v.grantKind === "own" && v.key).map((v) => [v.id, v.key!]));
      const rot = keys.rotateAccountKey(s.account!, pw, own, V.wrapVaultKey);
      await api("POST", "/api/account/rotate-keys", { current_auth_key: current, master: rot.master, recovery: rot.recovery, wrapped_identity: rot.wrappedIdentity, vault_keys: rot.vaultKeys });
      setRk(rot.recoveryKey);
      const me = await api<any>("GET", "/api/account/me"); await idbSet("profile", me);
      s.account!.accountKey.set(rot.account.accountKey); // keep the in-memory session consistent
    } catch (er) { setErr(errorMessage(er)); } finally { setBusy(false); setPw(""); }
  };
  return (
    <Card title="Rotate encryption keys" subtitle="Use if you think your master password or a device was compromised. Generates a new account key and recovery key, and signs out other sessions.">
      {rk ? <div className="space-y-3"><Alert tone="good" title="Keys rotated">Your previous recovery key no longer works. Save this one:</Alert><div className="relative rounded-xl border-2 border-dashed border-accent/50 bg-accent-soft p-3 font-mono text-sm break-all">{rk}<CopyButton value={rk} className="absolute top-1 right-1" /></div></div> : (
        <form className="space-y-3" onSubmit={go}>
          {err && <Alert tone="critical">{err}</Alert>}
          <Field label="Master password to use going forward" hint="Enter your current one to keep it, or a new one.">{(id) => <SecretInput id={id} value={pw} onChange={setPw} autoComplete="new-password" />}</Field>
          <Button type="submit" loading={busy} disabled={!pw}><ShieldCheck className="size-4" />Rotate keys</Button>
        </form>)}
    </Card>
  );
}
