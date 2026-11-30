import { useEffect, useState } from "react";
import { useParams } from "react-router";
import { KeyRound, Lock, ShieldCheck } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { initSodium } from "../lib/crypto/sodium";
import { KdfParams } from "../lib/crypto/kdf";
import { b64e, fromUtf8 } from "../lib/crypto/encoding";
import { accessToken, openLinkShare } from "../lib/crypto/sharing";
import { Alert, Button, Card, CopyButton, Field, SecretInput, Spinner } from "../components/ui";

/** Public page: the decryption key is in the URL fragment (#...), which browsers never send to the server. */
export default function SharedLink() {
  const { id } = useParams();
  const [fragment] = useState(() => location.hash.slice(1)); // captured once; removed from the URL after reveal
  const [meta, setMeta] = useState<any>(null), [pw, setPw] = useState(""), [secret, setSecret] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null), [busy, setBusy] = useState(false);
  useEffect(() => { void initSodium().then(() => api("GET", `/api/links/${id}/meta`, undefined, { auth: false })).then(setMeta).catch((e) => setErr(errorMessage(e))); }, [id]);
  const open = async () => {
    setBusy(true); setErr(null);
    try {
      const params = meta.kdf_params ? KdfParams.fromJSON(meta.kdf_params) : null;
      const p = meta.password_protected ? pw : null;
      const r = await api<any>("POST", `/api/links/${id}/open`, { access_token: b64e(accessToken(fragment, p, params)) }, { auth: false });
      setSecret(fromUtf8(openLinkShare(id!, r.ciphertext, fragment, p, params)));
      history.replaceState(null, "", location.pathname); // drop the key from the address bar
    } catch (e) { setErr(errorMessage(e)); } finally { setBusy(false); }
  };
  return (
    <div className="min-h-full grid place-items-center p-6">
      <div className="w-full max-w-lg space-y-4 animate-in">
        <div className="flex items-center gap-2"><div className="size-8 rounded-lg bg-accent grid place-items-center"><KeyRound className="size-4 text-white" /></div><span className="font-semibold">DenPass secure share</span></div>
        <Card>
          {err && <div className="mb-4"><Alert tone="critical">{err}</Alert></div>}
          {!meta && !err && <Spinner />}
          {!fragment && <Alert tone="critical">This link is missing its decryption key (the part after #).</Alert>}
          {meta && !secret && fragment && (
            <div className="space-y-4">
              <p className="text-sm">Someone shared a secret with you. It's decrypted in your browser{meta.views_left !== null ? ` and can be opened ${meta.views_left} more time(s)` : ""}. Expires {new Date(meta.expires_at).toLocaleString()}.</p>
              {meta.password_protected && <Field label="Password (shared with you separately)">{(fid) => <SecretInput id={fid} value={pw} onChange={setPw} />}</Field>}
              <Button variant="primary" className="w-full" loading={busy} onClick={open}><Lock className="size-4" />Reveal secret</Button>
            </div>
          )}
          {secret !== null && (
            <div className="space-y-3">
              <div className="relative rounded-xl bg-surface-2 border border-line p-4 pr-12 font-mono text-sm whitespace-pre-wrap break-all">{secret}<CopyButton value={secret} className="absolute top-2 right-2" /></div>
              <p className="text-[12px] text-faint flex items-center gap-1.5"><ShieldCheck className="size-3.5" />The server only ever had ciphertext. Copy what you need — this view won't come back if the link was one-time.</p>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
