/** JSON <-> WebAuthn binary conversion for py_webauthn options/responses. */
import { b64d, b64e } from "./crypto/encoding";

const buf = (s: string) => b64d(s).slice().buffer;
const enc = (b: ArrayBuffer | null) => (b ? b64e(new Uint8Array(b)) : null);

export async function createPasskey(o: any) {
  const cred = (await navigator.credentials.create({ publicKey: {
    ...o, challenge: buf(o.challenge), user: { ...o.user, id: buf(o.user.id) },
    excludeCredentials: (o.excludeCredentials ?? []).map((c: any) => ({ ...c, id: buf(c.id) })),
  } })) as PublicKeyCredential;
  const r = cred.response as AuthenticatorAttestationResponse;
  return { id: cred.id, rawId: enc(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults(),
    response: { clientDataJSON: enc(r.clientDataJSON), attestationObject: enc(r.attestationObject), transports: r.getTransports?.() ?? [] } };
}

export async function getPasskey(o: any) {
  const cred = (await navigator.credentials.get({ publicKey: {
    ...o, challenge: buf(o.challenge), allowCredentials: (o.allowCredentials ?? []).map((c: any) => ({ ...c, id: buf(c.id) })),
  } })) as PublicKeyCredential;
  const r = cred.response as AuthenticatorAssertionResponse;
  return { id: cred.id, rawId: enc(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults(),
    response: { clientDataJSON: enc(r.clientDataJSON), authenticatorData: enc(r.authenticatorData), signature: enc(r.signature), userHandle: enc(r.userHandle) } };
}
