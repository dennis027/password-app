# DenPass Architecture

## 1. System overview

```
┌──────────────── Clients (all crypto happens here) ────────────────┐
│ Web app (React + TS + Tailwind)   Browser extension   CLI (Python) │
│        └─────── libsodium.js ───────┘                  denpass_crypto│
└───────────────────────────────┬─────────────────────────────────────┘
                                │ HTTPS (ciphertext + metadata only)
                        ┌───────▼────────┐
                        │ Nginx (TLS,    │  HSTS, CSP, rate limits, request size caps
                        │ static, proxy) │
                        └───┬────────┬───┘
                 REST /api  │        │ WebSocket /ws  (sync notifications, device approvals)
                  ┌─────────▼──┐  ┌──▼──────────┐
                  │ Django+DRF │  │ Channels    │
                  └──┬───┬─────┘  └──┬──────────┘
                     │   │           │
          ┌──────────▼┐ ┌▼───────────▼┐   ┌──────────────┐
          │PostgreSQL │ │ Redis       │◀──│ Celery worker │ email, breach monitoring,
          │(ciphertext│ │ (rate limit,│   │ + beat        │ audit checkpoints, cleanup,
          │ + metadata│ │ sessions,   │   └──────────────┘ backups
          └───────────┘ │ broker)     │
                        └─────────────┘
   Admin console: a separate Django app on a separate host or path, with separate auth and MFA required.
   It reads metadata only.
```

## 2. Backend layout (planned Django apps)

| App | Responsibility | Phase |
|---|---|---|
| `denpass_crypto` | Pure crypto core: no I/O, no Django | ✅ |
| `denpass_client` | Python reference client + CLI (uses only the public API) | ✅ |
| `core` | Token auth, rate limiting, notifications, WebSocket consumer, logging, health | ✅ |
| `accounts` | Registration, prelogin, login, MFA (TOTP, WebAuthn), recovery, email verification | 3 |
| `vault` | Vaults, items, folders, attachments, sync (revision counters), manifests | 4 |
| `devices` | Device registry, approvals, sessions, revocation, risk scoring | 5 |
| `health` | Password health aggregation (client-computed), breach monitoring jobs | 6 |
| `audit` | Hash-chained event log, notifications, reports | 7 |
| `sharing` | Item/folder shares, link shares, key directory, emergency access | 8 |
| `orgs` | Organizations, RBAC, team vaults, policies, billing, usage limits | 9 |
| `adminconsole` | Platform monitoring (metadata only) | 9–10 |

## 3. Core data model (server view: everything sensitive is opaque)

```
Account(id uuid PK, email, email_verified, kdf_params jsonb, auth_verifier bytea,
        wrapped_account_key text, recovery_wrapped_account_key text, recovery_verifier bytea,
        public_encryption_key bytea, public_verify_key bytea, wrapped_identity text,
        crypto_version int, created_at, …)
Vault(id uuid, owner_account_id | organization_id, revision bigint, manifest_sig text)
VaultKeyGrant(vault_id, account_id, wrapped_key text, kind {own|sealed}, granted_by, role)
Item(id uuid, vault_id, wrapped_item_key text, ciphertext text, revision, deleted_at)
Device(id uuid, account_id, public_key (P-256 SPKI), key_fingerprint, name, os, browser,
       status pending|approved|rejected|revoked, approved_via, last_seen, last_ip)
LoginEvent(account, device, ip, ip_prefix, country, success, stage, risk_score, risk_factors)
Session(id, device_id, refresh_family, expires_at, revoked_at, ip, asn)
AuditEvent(id, account_id|org_id, type, ts, ip, device_id, metadata jsonb, prev_hash, hash)
LinkShare(id, ciphertext, access_verifier, kdf_params, expires_at, max_views, views, guesses)
```

Item names, URLs, folders, and tags are **inside** the ciphertext. A design that leaves URLs in plaintext lets a database breach reveal which banks and sites each user has accounts with.

## 4. Key design decisions

| Decision | Choice | Rationale |
|---|---|---|
| Where encryption happens | Client only | The zero-knowledge requirement |
| Search | Client-side, after decryption | Server-side encrypted search leaks equality and frequency |
| Sync | Full encrypted snapshot + per-item optimistic concurrency (`base_revision`, 409 on conflict); WebSocket `vault.changed` triggers re-sync | Simple and auditable. Signed manifests for rollback detection are not yet implemented. |
| Auth token | Opaque access token (15 min) + rotating refresh token in an httpOnly SameSite=Strict cookie; both stored as SHA-256 hashes; every refresh is signed by the device key | Instantly revocable (no JWT validity window); replay of a rotated token kills the session |
| Second factor | WebAuthn first, TOTP fallback, recovery codes | Phishing resistance |
| Server auth hash | HMAC-SHA256 with pepper over a 256-bit auth_key | See CRYPTOGRAPHY.md §6 |
| Crypto library | libsodium on every client | One implementation; shared test vectors |

## 5. Differentiating features (designed in, not bolted on)

1. **Credential exposure intelligence**. Client-side k-anonymity breach checks of every password, a health dashboard (weak / reused / breached / old), an organization-level aggregate view, and daily server-side email breach monitoring when an HIBP key is configured. The server never learns which password is checked.
2. **Zero-trust device access**. Every device has a non-extractable P-256 key and signs every login and refresh. A new device needs the master password, MFA, **and** approval from an already-trusted device (realtime prompt) or a 15-minute email link. Until then no keys or ciphertext are released. Revoking a device ends its sessions instantly and blocks its key forever.
3. **Account takeover detection**. Metadata-only risk scoring (new device, new network, failure bursts, and new country / impossible travel when GeoIP is configured). Lockouts and brute-force alerts, session-anomaly detection, refresh-token replay detection, critical notifications, and admin incident views.

## 6. Roadmap and status

| # | Phase | Status |
|---|---|---|
| 1 | Architecture and threat model | ✅ this document, [THREAT_MODEL.md](THREAT_MODEL.md) |
| 2 | Cryptographic foundation | ✅ Python + TypeScript, cross-verified ([CRYPTOGRAPHY.md](CRYPTOGRAPHY.md)) |
| 3 | Authentication and identity | ✅ registration, email verification, Argon2id/HKDF login, TOTP, passkeys, recovery codes, recovery key, account reset, lockout |
| 4 | Encrypted vault | ✅ 11 item types, vaults, folders, tags, favorites, trash, history, attachments, import/export, offline cache |
| 5 | Devices and sessions | ✅ device keys, approval, revocation, risk scoring, session anomalies |
| 6 | Password security engine | ✅ generator, zxcvbn, reuse, age, k-anonymity breach checks, health dashboard |
| 7 | Audit and monitoring | ✅ hash-chained audit log, signed checkpoints, notifications, admin incidents |
| 8 | Secure sharing | ✅ item shares, vault shares, secure links, emergency access |
| 9 | SaaS and organizations | ✅ family/business/enterprise orgs, RBAC, onboarding/offboarding, key rotation, policies, plans, Stripe |
| 10 | Frontend | ✅ React + TypeScript + Tailwind, dark/light, responsive, admin console |
| 11 | Security validation | ✅ [SECURITY_TESTING_REPORT.md](SECURITY_TESTING_REPORT.md) (open items listed there) |
| 12 | Production deployment | ✅ [DEPLOYMENT.md](DEPLOYMENT.md), CI pipeline. Not yet deployed to a real host. |

**Not built** (documented rather than faked): browser extension / autofill, native mobile and desktop clients, signed vault manifests (rollback detection), passwordless unlock via passkey PRF.
