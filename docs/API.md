# DenPass API Reference

Base path `/api`. All bodies are JSON. Interactive docs: **`/api/docs`** (Swagger UI) and **`/api/redoc`**, from the OpenAPI schema at `/api/schema`. The function views below are documented by hand because the generated schema leaves their request bodies generic.

**Conventions**
- Authentication: `Authorization: Bearer dpa_…` (15-minute access token). Refresh happens via `POST /api/auth/refresh` with the httpOnly `dp_refresh` cookie, plus a device-key signature.
- Errors: `{"error": "<stable_code>", "detail": "<human text>", ...extra}`. Objects you cannot access return **404**, never 403, so IDs can't be probed.
- Every `*_ciphertext`, `wrapped_*` and `sealed_*` field is a base64url **DP** (symmetric) or **DS** (signcrypted) envelope (see [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md#4-wire-formats)). The server validates the envelope structure but cannot decrypt it.
- **Step-up**: sensitive endpoints require `auth_key` / `current_auth_key`, which the client re-derives from the master password.

## Authentication (`/api/auth/`)

| Method & path | Auth | Body → Response | Notes |
|---|---|---|---|
| `POST register` | – | `{account_id, email, name?, master:{kdf_params, auth_key, wrapped_account_key}, recovery:{wrapped_account_key, auth_key}, public_identity:{encryption_key, verify_key}, wrapped_identity, personal_vault:{id, name_ciphertext, wrapped_key}}` → `202 {status:"check_email"}` | The response is identical whether or not the email already exists (anti-enumeration). 5/hour/IP. |
| `POST verify-email` | – | `{token}` → `{status:"verified"}` | |
| `POST resend-verification` | – | `{email}` → `202` | Generic response. |
| `POST prelogin` | – | `{email}` → `{kdf_params, challenge}` | Unknown emails get stable decoy params. The challenge is single-use and expires in 5 minutes. |
| `POST login` | – | `{email, auth_key, challenge, device:{public_key (P-256 SPKI), signature, name, client_type, os?, browser?}}` | Returns `{status:"ok", access_token, session_id, device_id, account:{…wrapped keys…}, risk}` and sets the refresh cookie; or `{status:"mfa_required", mfa_token, methods}`; or `{status:"device_approval_required", pending_token, device_id, device_fingerprint}`. Errors: `invalid_credentials` (401), `email_not_verified`, `account_locked` (429, `retry_after`), `device_blocked`, `invalid_device_proof`. |
| `POST mfa/totp` | – | `{mfa_token, code}` | Up to 5 attempts per token. Codes are replay-protected. |
| `POST mfa/recovery-code` | – | `{mfa_token, code}` | Single-use codes. |
| `POST mfa/webauthn/options` / `verify` | – | `{mfa_token}` → options; `{mfa_token, credential}` | Origin- and RP-bound. |
| `POST device-status` | – | `{pending_token}` → `{status:"pending"}` or the login-success payload | Clients poll this while waiting for approval. |
| `POST refresh` | cookie | `{session_id, ts, signature}` + header `X-DenPass-Client: 1` → `{access_token, …}` | Rotates both tokens. Replaying a rotated-out token revokes the session. |
| `POST logout` | ✔ | → `{status:"ok"}` | |
| `POST recover/start` | – | `{email, recovery_auth_key, mfa_method?, mfa_code?}` → `{recovery_token, account_id, recovery_wrapped_account_key, wrapped_identity}` | Requires a second factor if MFA is enabled. |
| `POST recover/complete` | – | `{recovery_token, master, recovery}` | Revokes all sessions. The client issues a new recovery key. |
| `POST reset/request` | – | `{email}` → `202` | Emails a link for a destructive reset. |
| `POST reset/info` | – | `{token}` → `{account_id, mfa_required}` | Doesn't consume the token. |
| `POST reset/confirm` | – | `{token, mfa_*?, master, recovery, public_identity, wrapped_identity, personal_vault}` | **Deletes all vault data.** |

## Account (`/api/account/`)

| Endpoint | Purpose |
|---|---|
| `GET/PATCH me` | Profile, wrapped keys, settings (allow-listed keys only), effective organization policies |
| `GET notifications`, `POST notifications/read` | Security notifications |
| `POST master-password` | `{current_auth_key, master}`. Signs out other sessions. |
| `POST rotate-keys` | `{current_auth_key, master, recovery, wrapped_identity, vault_keys:{vault_id: wrapped}}`. Atomic, and must cover every own-kind grant. |
| `POST delete` | `{auth_key}` |
| `GET mfa` | Factor status |
| `POST mfa/totp/setup` (step-up) → `{secret, otpauth_uri}`; `POST mfa/totp/enable {code}`; `POST mfa/totp/disable` (step-up) | TOTP management. The seed is encrypted at rest with the server field key. |
| `POST mfa/webauthn/options` (step-up), `POST mfa/webauthn/verify {credential, name}`, `POST mfa/webauthn/<id>/delete` (step-up) | Passkeys |
| `POST mfa/recovery-codes` (step-up) | Regenerate 10 recovery codes |
| `POST health-report` | `{score,total,weak,reused,breached,old}`: aggregate counts only |
| `GET security-report` | Security score checks, 30-day login timeline, device counts, breach exposure |

## Devices (`/api/devices/`)

`GET /` (devices + active sessions) · `POST <id>/approve` (requires an MFA-verified session if MFA is on) · `POST <id>/reject` · `POST <id>/revoke` (immediate sign-out; the key is blocked) · `POST <id>/rename` · `POST sessions/<id>/revoke` · `POST revoke-all {keep_current}` · `GET login-history` · `POST approve-by-email {token}` (public; 15-minute link)

## Vault

| Endpoint | Purpose |
|---|---|
| `GET /api/sync` | Full encrypted snapshot: vaults (with this user's grant), items, attachments metadata, policies |
| `POST /api/vaults` | Create a personal vault `{id, name_ciphertext, wrapped_key}` |
| `PATCH/DELETE /api/vaults/<vid>` | Rename (manage) / delete (owner) |
| `PUT /api/vaults/<vid>/items/<iid>` | Create or update `{wrapped_item_key, ciphertext, base_revision}`. A stale `base_revision` returns `409 conflict` with the current version. |
| `DELETE …/items/<iid>[?permanent=1]` · `POST …/restore` · `POST …/move {dest_vault_id, …}` | Trash, restore and move (the client re-encrypts for the destination) |
| `POST …/items/<iid>/attachments` · `GET/DELETE …/attachments/<aid>` | Encrypted files up to 10 MiB, subject to plan quota |
| `GET/POST /api/vaults/<vid>/grants` · `DELETE …/grants/<account_id>` | Share a vault (signcrypted key). Revoking flags the vault for rotation. |
| `POST /api/vaults/<vid>/rotate` | Atomic re-key: `{name_ciphertext, items:[…all…], grants:[…all…]}` |
| `GET /api/directory?email=` | Recipient public keys and fingerprint (exact match, rate-limited) |
| `POST /api/vault-export-event` | The client reports exports for the audit trail. Refused when org policy disables export. |

## Sharing

| Endpoint | Purpose |
|---|---|
| `GET/POST /api/shares`, `GET /api/shares/received`, `POST /api/shares/<id>/revoke` | Per-item shares (signcrypted item key) |
| `GET/POST /api/links`, `POST /api/links/<id>/revoke` | Owner management of secure links |
| `GET /api/links/<id>/meta` (public) | `{password_protected, kdf_params, expires_at, views_left}` |
| `POST /api/links/<id>/open` (public) | `{access_token}` → `{ciphertext}`. The link is destroyed after 10 wrong passwords. |
| `GET/POST /api/emergency`, `POST /api/emergency/<id>/{accept,confirm,request,approve,reject}`, `GET …/vault`, `DELETE …` | Emergency-access state machine |

## Organizations and billing

`GET/POST /api/orgs` · `GET/PATCH/DELETE /api/orgs/<id>` · `POST …/invite {email, role}` · `POST …/accept` · `POST …/members/<mid>/confirm {grants:[{vault_id, wrapped_key, role}]}` · `PATCH/DELETE …/members/<mid>` (role / offboard) · `POST …/collections` · `DELETE …/collections/<vid>` · `GET …/dashboard` (admin) · `GET …/audit[?format=csv]` (admin; CSV on Enterprise)

`GET /api/billing/plans` · `GET /api/billing/subscription` · `POST /api/billing/checkout {plan, org_id?}` (Stripe Checkout, or an instant change in `BILLING_DEV_MODE`) · `POST /api/billing/webhook` (Stripe-signed)

## Audit and admin

- `GET /api/audit/events?type=&severity=`: your own events.
- `/api/admin/*` requires **is_staff + an MFA-verified session**: `overview`, `users?q=`, `users/<id>/{disable,enable,revoke-sessions}` (step-up), `incidents`, `orgs`, `audit/verify`.

## Realtime

`ws(s)://host/ws/events`. After connecting, send `{"type":"auth","token":"dpa_…"}` within 10 seconds. The token never goes in the URL, and foreign origins are rejected. Events: `vault.changed`, `device.pending`, `device.approved`, `notification`, `session.revoked`.

## Health and metrics

`GET /api/health` (database + Redis) · `GET /metrics` (Prometheus; blocked at the public proxy)
