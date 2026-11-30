# DenPass Security Testing Report

**Scope:** backend API (Django/DRF), cryptographic core (Python), web client crypto layer (TypeScript), infrastructure configuration.
**Date:** 2026-11-28. **Method:** automated adversarial tests (run on every change), cross-implementation vectors, a real-browser end-to-end run, static analysis, and dependency scanning.
**Not performed:** external manual penetration testing, fuzzing of the binary formats beyond property tests, or a review by an independent cryptographer. These are listed in §6 as open items, and nothing in this report should be read as a substitute for them.

## 1. Results summary

| Suite | Result | Command |
|---|---|---|
| Backend tests (crypto core + API, real Postgres + Redis) | **155 passed** (142 test functions, parametrized) | `docker compose --profile test run --rm tests` |
| Frontend crypto tests (TypeScript ↔ Python vectors, import/export) | **19 passed** | `docker compose --profile test run --rm frontend-tests` |
| TypeScript typecheck + production build | clean | same / `npm run build` |
| Real-browser E2E (headless Chrome): login → device approval → dashboard → vault → create item → health → devices → generator → org dashboard → secure link → lock/unlock → anonymous link open | passed, **0 console errors** | Playwright harness (not committed; see §5) |
| Bandit SAST | 0 high. 3 medium, all triaged false positives (§4) | `scripts/security-scan.sh` |
| pip-audit (installed backend environment) | **No known vulnerabilities** | |
| npm audit (production dependencies) | **0 vulnerabilities** | |
| Secret pattern scan | 1 match, a placeholder SSH header in the demo seeder with no key material (allowlisted in `.gitleaks.toml`) | |
| gitleaks / Trivy image scans | **Not run locally**: Docker Hub was unreachable during this session. Both are configured in CI (`.github/workflows/ci.yml`) and in `scripts/security-scan.sh`. | |

## 2. Defects found by this testing, now fixed

These are real bugs that the tests caught during development. They are listed because they show the test suite doing its job.

| # | Severity | Defect | How it was caught | Fix |
|---|---|---|---|---|
| 1 | **High** | The guess limit on password-protected links was **never enforced**: the failed-attempt counter was incremented inside a DB transaction that the "wrong password" error then rolled back. | `test_link_password_guessing_is_capped` | The counter is committed before the error response (`sharing/views.py:link_open`). |
| 2 | **High** | Refresh-token reuse detection revoked the session inside a transaction that the subsequent 401 rolled back, so **stolen-token replay did not end the session**. | `test_refresh_rotates_and_detects_reuse` | The revocation is committed outside the failing transaction. |
| 3 | **Medium** | **Secrets in logs**: Celery's task-trace logger printed email bodies containing one-time verification and approval tokens. The redactor only checked top-level keys. | Inspecting test log output | The JSON formatter now redacts every value recursively (including `dpa_`/`dpr_` token patterns), and task-argument logging is disabled. Covered by `test_log_redaction`. |
| 4 | Medium | Account reset generated keys under a **new** account ID while the server kept the old one. Every AEAD context binds the account ID, so a reset account could never unlock. | Design review while writing the reset UI | Added `POST /api/auth/reset/info` and `createAccount(…, existingAccountId)`. The Python test asserts the ID. |
| 5 | Medium | The dashboard **over-claimed security**: "Email not found in breaches ✓" showed even when breach monitoring was disabled, and the MFA recovery-code check "passed" for users without MFA. | Visual review of the E2E screenshots | Checks that can't be evaluated are marked *not monitored / n/a* and excluded from the score. |
| 6 | Low | Account lockout triggered on the 11th failure instead of the 10th. | `test_account_lockout_…` | Off-by-one fixed. |
| 7 | Low (availability) | The breach check hung the health analysis indefinitely when HIBP was unreachable. | Browser E2E | 8-second `AbortSignal.timeout`; the UI reports partial results honestly. |
| 8 | Low (availability) | The React store returned a new array on every read, causing an infinite render loop after login. | Browser E2E (console errors) | The selector cache is keyed on the state version. |
| 9 | Low | The shared-link page showed "missing key" after the reveal step had stripped the key from the URL. | E2E screenshot | The fragment is captured once at mount. |

## 3. Coverage by attack class

| Area | What is tested (test file) |
|---|---|
| **Cryptography** | Official KATs: XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha A.3.1), HKDF (RFC 5869 TC1), TOTP (RFC 6238). Argon2id cross-check between two implementations (argon2-cffi vs libsodium). Single-bit flip of every envelope byte. Version/algorithm downgrade. Context binding (item/vault/account transplant). Low-order X25519 points. Signcryption impostor and recipient-key substitution. Hypothesis property tests. Frozen byte-identical vectors in **both** Python and TypeScript. Python-produced artifacts opened by TypeScript (`test_kdf.py`, `test_aead_envelope.py`, `test_keys.py`, `test_vault_and_sharing.py`, `crypto.test.ts`). |
| **Zero knowledge** | The DB contains no plaintext marker strings after item creation; the registration payload contains no keys or passwords; admin endpoints return no envelopes or wrapped keys (`test_items_crud_and_server_never_sees_plaintext`, `test_registration_payload_contains_no_secrets`, `test_admin_endpoints_never_expose_vault_material`). |
| **Authentication** | Generic errors for unknown email vs bad password; decoy KDF params; anti-enumeration at registration; single-use login challenge; forged device signature; server-side KDF floor at registration. |
| **Brute force / rate limits** | Per-account lockout that spares trusted devices; per-IP login limit; MFA attempt cap; link password cap; recovery rate limits. |
| **MFA** | TOTP replay rejected; single-use recovery codes; WebAuthn registration and assertion using a software FIDO2 authenticator; **phishing origin rejected**; step-up required for MFA changes. |
| **Sessions** | Refresh rotation; reuse detection; device-proof requirement; CSRF header and Origin checks on the cookie endpoint; logout revocation; session anomaly on network change; revoke-all. |
| **Zero-trust devices** | New device blocked until approved; approval from a trusted device or email; rejection; revoked device locked out immediately and its key permanently blocked; risk factors recorded. |
| **IDOR / tenant isolation** | 8 cross-user vault/item operations all return 404; item-ID reuse across vaults blocked; other users' devices are invisible; cross-org dashboard, audit and collections return 404; unconfirmed members see nothing. |
| **RBAC** | Org member cannot invite, change policy, or read the dashboard or audit log (403); read-only vault grant cannot write; last owner cannot be removed or demoted. |
| **Policies and limits** | `require_mfa` blocks org vaults until MFA is enabled; plan limits on items, attachments, members and emergency access. |
| **Injection** | SQL-injection payloads in prelogin and directory are treated as data (ORM parameterization). NoSQL-style objects are rejected by serializers. Malformed JSON returns 400. |
| **XSS** | Stored payloads are returned only as `application/json` with `CSP: default-src 'none'` and `nosniff`. The SPA renders through React (auto-escaped) and contains no `dangerouslySetInnerHTML`. |
| **Headers / Host** | `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, COOP. Host-header injection returns 400. |
| **WebSocket** | Cross-site WebSocket hijacking (foreign Origin) rejected. Token sent in the first message, never in the URL. |
| **Mass assignment** | `is_staff` / `email_verified` cannot be set through the profile endpoint; unknown settings keys are rejected. |
| **Audit integrity** | Hash chain verifies; UPDATE/DELETE blocked by a DB trigger; tampering by a DB superuser (trigger disabled) is **detected**; signed checkpoints verify; secret-like metadata keys are refused. |
| **Recovery** | Recovery-key flow preserves data and rotates the key; the wrong account's recovery key is rejected; account reset wipes data; account-key rotation must cover every vault. |

## 4. Static-analysis triage (Bandit)

| ID | Location | Verdict |
|---|---|---|
| B104 ×2 | `core/net.py` | False positive. `"0.0.0.0"` is an "unknown client IP" sentinel, not a bind address. Annotated `# nosec B104` with the reason. |
| B310 | `accounts/tasks.py` | False positive. `urlopen` is only called with a constant `https://haveibeenpwned.com` URL. Annotated. |
| 14 × Low | various | Mostly `assert` in non-test helpers and `try/except/pass` around best-effort metrics and WebSocket pushes. Reviewed; none are security-relevant. |

## 5. OWASP ASVS 4.0 (Level 2) mapping, selected

| ASVS | Status | Evidence |
|---|---|---|
| V2.1 Password security | ✅ | 12-character minimum; zxcvbn ≥ 3 enforced client-side; Argon2id 64 MiB; no composition rules; paste allowed |
| V2.2 General authenticator | ✅ | Rate limits, lockout, MFA, notifications on new sign-in and MFA changes |
| V2.7/2.8 OTP | ✅ | TOTP ±1 step with replay protection; seeds encrypted at rest |
| V2.9 Cryptographic authenticator | ✅ | WebAuthn, origin- and RP-bound |
| V3 Session management | ✅ | Opaque tokens, hashed at rest; rotation; absolute timeout; revocation; httpOnly SameSite=Strict refresh cookie |
| V4 Access control | ✅ | Central `orgs/access.py`; 404-on-deny; IDOR matrix tests |
| V5 Validation | ✅ | DRF serializers; envelope structural validation; size caps |
| V6 Stored cryptography | ✅ | See CRYPTOGRAPHY.md; no custom primitives; key separation; versioning |
| V7 Logging | ✅ | Structured JSON logs; recursive redaction; tamper-evident audit log |
| V8 Data protection | ✅ | `Cache-Control: no-store`; no plaintext at rest on the server; client auto-lock wipes keys |
| V9 Communications | ✅ (prod config) | TLS 1.2/1.3 only, HSTS preload (nginx). Not exercised in dev. |
| V13 API | ✅ | Bearer auth on JSON; CSRF-hardened cookie endpoint; schema at `/api/schema` |
| V14 Configuration | ✅ | Settings fail closed on missing or weak secrets; non-root, read-only containers; capabilities dropped |

The browser E2E harness ran from a throwaway virtualenv outside the repository, because Playwright's Docker image could not be pulled. Turning it into a committed, containerized E2E job is listed below.

## 6. Open items and residual risk

1. **External penetration test and independent cryptographic review**: not done.
2. **gitleaks and Trivy**: configured in CI, but not run locally in this session because the registry was unreachable.
3. **Committed browser E2E suite** (Playwright in CI): the harness exists but is not yet part of the repository.
4. **Web-delivered E2EE limitation**: a malicious server could serve malicious JavaScript. Mitigated by a strict CSP; fully addressed only by a signed extension or desktop client (THREAT_MODEL.md §5).
5. **Rollback by a malicious server is not detected**: the server keeps revision counters, but clients don't yet verify them against a signed manifest, so an older valid ciphertext could be served (CRYPTOGRAPHY.md §9).
6. **Geo-based risk signals** (new country, impossible travel) activate only when a MaxMind GeoLite2 database is mounted. Without it they are skipped, not simulated.
