# DenPass: zero-knowledge password manager

DenPass is an end-to-end encrypted password manager and team vault. Everything is encrypted in your browser with Argon2id, XChaCha20-Poly1305, X25519 and Ed25519, so the server stores only ciphertext. Neither the server nor its administrators can read vault contents, master passwords, or keys.

**Stack:** Django 6 · DRF · Channels (WebSockets) · Celery · PostgreSQL 17 · Redis · React 19 + TypeScript + Tailwind 4 · libsodium · Docker · nginx · Prometheus · GitHub Actions.

## Live demo

**https://dennis027.github.io/password-app/**

| Email | Master password |
|---|---|
| `machariad196@gmail.com` | `AjDNdo<XT)smqj8cY}TierkI` |

- This is a **shared, public demo account**. Everyone uses the same vault, so **never store real passwords in it**.
- New-device approval is turned off for this account, so you can sign in from any browser. Account settings are locked: master password, two-step verification, passkeys, recovery and deletion can't be changed.
- The API runs on a free Render instance. The first sign-in after a quiet period can take up to a minute while it wakes up.
- Brave and Safari block the cross-site cookie between GitHub Pages and the API, so you'll be signed out when you reload. Allow cross-site cookies for the site, or use Chrome or Firefox.

## Screenshots

| Dashboard | Vault |
|---|---|
| ![Dashboard with security score, stat cards and sign-in activity](docs/screenshots/dashboard-light.png) | ![Vault table with filters, search and row actions](docs/screenshots/vault-light.png) |
| **Item details** | **Devices** |
| ![Vault item opened in a slide-over panel](docs/screenshots/vault-item-light.png) | ![Devices table with approve / reject and trust status](docs/screenshots/devices-light.png) |
| **Dark mode** | **Sign in** |
| ![Dashboard in dark mode](docs/screenshots/dashboard-dark.png) | ![Sign-in page](docs/screenshots/login-light.png) |

<p align="center"><img src="docs/screenshots/vault-mobile-dark.png" alt="Vault on a phone in dark mode" width="260"></p>

The screenshots show the local demo data from `seed_demo` (Alice's sample vault), not the live demo account.

## Quick start (Docker only)

```bash
./scripts/init-env.sh                                       # random secrets -> .env (gitignored)
docker compose up -d                                        # full dev stack
docker compose exec backend python manage.py seed_demo      # demo accounts + genuinely encrypted demo data
```
Open **http://localhost:5173**. Demo accounts (printed by the seeder, demo only):

| Account | Password | Notes |
|---|---|---|
| `alice@denpass.local` | `Alice-Demo-Passphrase-2026!` | Premium; 15 items incl. weak/reused ones; owner of "Acme Security" (Business) |
| `bob@denpass.local` | `Bob-Demo-Passphrase-2026!` | Acme manager; has an item shared by Alice |
| `carol@denpass.local` | `Carol-Demo-Passphrase-2026!` | Pending Acme invitation |
| `admin@denpass.local` | `Admin-Demo-Passphrase-2026!` | Platform admin; TOTP secret printed by the seeder |

A new browser is a new device and must be approved. Use the email in **Mailpit (http://localhost:8025)**, or a device that's already signed in.

## What it does

| Area | Highlights |
|---|---|
| **Cryptography** | Argon2id (64 MiB) → HKDF split into an *auth key* (sent) and a *KEK* (never sent). Random account key → vault keys → per-item keys. Every ciphertext is bound to its account/vault/item. Versioned envelopes. Signcrypted sharing. Two implementations (Python reference + TypeScript) cross-verified byte for byte. |
| **Identity** | Email verification, passkeys (WebAuthn), TOTP, recovery codes, recovery key, account reset, step-up re-authentication, lockout that spares trusted devices, anti-enumeration |
| **Zero-trust devices** | Non-extractable device keys sign every login and token refresh; new devices need approval; instant revocation; refresh-token replay detection |
| **Vault** | 11 item types, vaults/folders/tags/favorites/trash, live TOTP codes, password history, encrypted attachments, local search, auto-lock, clipboard clearing, offline read-only mode, import (CSV / Bitwarden / DenPass) and encrypted export |
| **Password security** | CSPRNG generator and EFF passphrases, zxcvbn strength, reuse/age analysis, k-anonymity breach checks, health dashboard |
| **Account takeover detection** | Risk scoring (new device/network/country, impossible travel, failure bursts), session anomaly alerts, brute-force alerts, realtime notifications |
| **Audit** | Hash-chained, trigger-protected, Ed25519-checkpointed audit log; tamper detection verified even against a DB superuser |
| **Sharing** | Item shares, vault shares (view/edit/manage), secure links (key in the URL fragment, optional password, expiry, view limit), emergency access with a waiting period |
| **SaaS** | Family/Business/Enterprise organizations, RBAC, fingerprint-verified onboarding, offboarding with vault key rotation, security policies, org security dashboard, plans/limits, Stripe |
| **Admin console** | Users, sessions, incidents, organizations, API usage, storage, system health, audit-chain verification. **Metadata only.** |

## Tests and security validation

```bash
docker compose --profile test run --rm tests            # 174 backend tests (crypto + API, real Postgres/Redis)
docker compose --profile test run --rm frontend-tests   # TS typecheck + 19 crypto/interop tests
./scripts/security-scan.sh                              # Bandit, pip-audit, npm audit, gitleaks, Trivy
```
The tests act as a malicious server (ciphertext swapping, key substitution, KDF downgrade), an attacker (brute force, token replay, IDOR, SQLi, XSS, CSWSH, phishing-origin passkeys), and a rogue DBA (audit tampering). The testing found real bugs, now fixed; see **[docs/SECURITY_TESTING_REPORT.md](docs/SECURITY_TESTING_REPORT.md)**, including its list of open items.

## Documentation

| | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | System design, data model, decisions, roadmap / what's not built |
| [Cryptography](docs/CRYPTOGRAPHY.md) | Primitives, key hierarchy, wire formats, protocols, trade-offs |
| [Threat model](docs/THREAT_MODEL.md) | Assets, trust boundaries, adversaries, STRIDE mitigations, residual risks |
| [API](docs/API.md) | Endpoint reference (+ live Swagger at `/api/docs`) |
| [Security testing report](docs/SECURITY_TESTING_REPORT.md) | Results, fixed defects, coverage, ASVS mapping, open items |
| [Deployment](docs/DEPLOYMENT.md) | Dev and production, secrets, TLS, backups, monitoring, CI/CD |
| [User guide](docs/USER_GUIDE.md) · [Admin guide](docs/ADMIN_GUIDE.md) | |

## Repository layout

```
backend/
  denpass_crypto/   pure crypto core (no I/O)        denpass_client/  Python reference client + CLI
  config/           settings, ASGI, Celery           core/            auth tokens, rate limits, notifications, WS, logging
  accounts/         registration, login, MFA, recovery    devices/   device keys, approval, risk scoring
  vault/            vaults, items, attachments, grants    sharing/   item/link shares, emergency access
  orgs/             organizations, RBAC, policies, billing    audit/  hash-chained log    adminconsole/
  tests/            crypto + API test suites, frozen vectors
frontend/src/
  lib/crypto/       TypeScript crypto (mirrors denpass_crypto)   lib/  session store, API, device key, health, HIBP
  pages/ components/
deploy/             nginx, backups (age-encrypted), Prometheus alerts
docker-compose.yml  dev · docker-compose.prod.yml  production · .github/workflows/ci.yml
```

## Honest limitations
- **Browser extension / autofill and native apps are not built.** The web app is the only client.
- Like every web-delivered E2EE app, a compromised server could serve malicious JavaScript. The strict CSP reduces this; a signed extension or desktop client would remove it.
- Rollback of ciphertext by a malicious server isn't detected yet (no signed vault manifests).
- No external penetration test or independent cryptography review has been done.
# password-app
