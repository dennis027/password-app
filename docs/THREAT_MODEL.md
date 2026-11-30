# DenPass Threat Model

Method: STRIDE per trust boundary, plus explicit adversary capabilities. This is a living document, revisited at the end of every phase. Each mitigation is marked ✅ (implemented and tested), 🔜 (designed; the phase is noted), or ⚠️ (residual risk, accepted and documented).

## 1. Assets

| ID | Asset | Sensitivity |
|---|---|---|
| A1 | Vault plaintext (credentials, notes, cards, files) | Critical |
| A2 | Master password, master key, KEK, account key, vault/item keys, private keys | Critical |
| A3 | Recovery key | Critical |
| A4 | Session tokens, refresh tokens, device keys | High |
| A5 | Account metadata (email, devices, IPs, audit log) | Medium (personal data) |
| A6 | Server pepper, TLS keys, DB credentials, signing keys | High |
| A7 | Integrity of shared public keys (the key directory) | Critical: substitution leads to an A1 breach |

## 2. Trust boundaries

```
 [User] ─▶ [Client: web app / extension / CLI]  ══TB1 (TLS)══▶  [Nginx] ─TB2─▶ [Django API] ─TB3─▶ [PostgreSQL]
                │ plaintext lives ONLY here                                       │         └─TB3─▶ [Redis]
                └─TB5─▶ [OS clipboard / autofill target page]                     └─TB4─▶ [Celery] ─▶ [Email, HIBP range API]
```

* **TB1 client ↔ server:** the main boundary. The server is **untrusted for confidentiality** by design.
* **TB5 client ↔ web pages:** the extension autofill boundary, a classic phishing and clickjacking surface.

## 3. Adversaries

| ID | Adversary | Capabilities | Goal |
|---|---|---|---|
| T1 | Remote attacker | Internet access; credential stuffing; phishing | Account takeover |
| T2 | Database thief | Full DB/backup dump, **no** pepper | Offline cracking |
| T3 | **Malicious or compromised server** | Arbitrary server code; modifies responses | Read vaults (the zero-knowledge claim is tested against this adversary) |
| T4 | Malicious insider / platform admin | Admin UI, logs, DB read access | Read users' secrets |
| T5 | Network attacker | MITM without valid TLS | Intercept or modify traffic |
| T6 | Lost or stolen device | Physical access to an unlocked or locked client | Read vault |
| T7 | Malicious web page | Runs JS next to the extension | Trigger autofill, phish |
| T8 | Supply-chain attacker | Compromised dependency or image | Exfiltrate keys from the client or server |
| T9 | Malicious org member / ex-employee | Legitimate past access | Retain access after offboarding |

## 4. Threats and mitigations

### Cryptographic core (Phase 2)

| Threat | STRIDE | Mitigation | Status |
|---|---|---|---|
| T2 cracks master passwords from the DB | I | Argon2id 64 MiB/t=3; 12-char minimum; HMAC-peppered auth verifier | ✅ / ⚠️ offline guessing against the wrapped key is inherent |
| T3 sends weak KDF params so the next auth_key is cheap to brute-force | T, I | Client-side floor and ceiling on params | ✅ `test_parameter_floor_and_ceiling` |
| T3 learns keys from the login exchange | I | auth_key and KEK are independent HKDF subkeys | ✅ `test_auth_key_and_kek_are_independent` |
| T3 swaps ciphertexts between items, vaults, or accounts | T | Context-bound AAD | ✅ `test_item_swap_between_slots_rejected`, `test_wrapped_key_cannot_be_transplanted…` |
| T3 downgrades the envelope algorithm | T | Authenticated header plus allow-list | ✅ `test_unknown_version_and_alg_rejected` |
| T3 injects its own vault key into a share | S, I | Ed25519 sender signature, verified before decrypting | ✅ `test_shared_key_from_impostor_rejected` |
| T3 substitutes a recipient's public key (MITM on sharing) | S | Fingerprints compared out of band; org-signed key directory; TOFU pinning with change warnings | ✅ fingerprint shown and must be ticked before every share, org confirmation and emergency confirmation / 🔜 TOFU pinning with change warnings |
| T3 serves a mismatched public identity for the user | S | Client checks that the served public keys match its own private keys | ✅ `test_server_substituted_public_identity_detected` |
| T3 rolls back an item to an older version | T | Signed, versioned vault manifest | ⚠️ not implemented: revision counters exist server-side but aren't verified by clients |
| T3 serves malicious client JS (web app only) | E | Strict CSP (`script-src 'self' 'wasm-unsafe-eval'`, no third-party scripts) | ✅ CSP / ⚠️ **inherent to any web-delivered E2EE app** (a signed extension/desktop client would close this; not built) |
| Ciphertext length reveals password length | I | 128-byte padding buckets | ✅ `test_padding_buckets_ciphertext_lengths` |
| Weak RNG | I | OS CSPRNG only; ban on `random` enforced by a test | ✅ |
| Nonce reuse | I | 192-bit random nonces (XChaCha) | ✅ |
| Low-order X25519 points | I | All-zero shared secret rejected | ✅ |
| Account enumeration via prelogin | I | Deterministic decoy KDF params | ✅ `test_prelogin_decoy_params_are_stable…`, `test_registration_does_not_reveal…` |
| Lost master password | D | Recovery key; emergency access | ✅ recovery key, emergency access (`test_emergency_access_full_flow`) |

### Authentication and devices (implemented; see SECURITY_TESTING_REPORT.md §3 for the tests)

| Threat | Mitigation |
|---|---|
| T1 credential stuffing / brute force | Per-account and per-IP rate limits (Redis), progressive delays, temporary lockout that does **not** allow an attacker to lock a victim out permanently, CAPTCHA after N failures |
| T1 phishing | WebAuthn passkeys (origin-bound, phishing-resistant) offered as the primary second factor; TOTP as fallback |
| T1 password reuse elsewhere | MFA required for new devices; master password strength checks plus k-anonymity breach check at registration |
| Session theft | Short-lived access tokens; rotating refresh tokens with reuse detection, which revokes the whole family; device-bound sessions |
| **Zero-trust device access** | Each device holds a non-extractable P-256 key and signs every login and refresh. A new device must pass the master password **and** MFA, **and** be approved from a trusted device (or via a 15-minute email link as a fallback). Until then the server releases no wrapped keys and no ciphertext. A revoked device's key is permanently blocked. ⚠️ The email fallback means someone holding the master password, the second factor **and** the email inbox can approve a device. |
| T6 lost device | Remote revoke deletes the device's sessions and its wrapped keys server-side; the vault auto-locks; account key rotation is offered |
| T9 offboarding | Org vault key rotation when a member is removed; items in affected vaults are re-keyed lazily |

### Audit, admin, and platform (implemented)

| Threat | Mitigation |
|---|---|
| Audit log tampering | Hash-chained entries (`h_n = SHA-256(h_{n-1} ‖ entry)`), hourly Ed25519-signed checkpoints, and a Postgres trigger blocking UPDATE/DELETE. Tampering with the trigger disabled is still detected (`test_tampering_is_detected_even_with_db_superuser`). |
| Secrets in logs | Structured JSON logging with recursive redaction of sensitive keys, token patterns and one-time links; Celery task arguments are never logged (`test_log_redaction`). Audit metadata with secret-looking keys is refused. |
| T4 admin reads vaults | Admin APIs have no access to plaintext, because none exists server-side. Admin endpoints run on a separate role and app, with MFA required and every action audited |
| Tenant isolation failure (IDOR) | Every query scoped by organization/account through a mandatory queryset manager; automated IDOR test matrix |
| T8 supply chain | Pinned dependencies, `pip-audit` / `npm audit`, Trivy image scan, gitleaks, minimal non-root images, SBOM |
| T5 MITM | TLS 1.2+ only, HSTS preload, no mixed content; the E2EE design means even a TLS break exposes ciphertext only |

### Account takeover detection (Phases 5 and 7)
Risk scoring from: a new device, a new ASN or country, impossible travel, a burst of failures, a TOR/VPN exit, an MFA change soon after login, and export soon after login. High scores trigger step-up authentication, a notification on trusted devices, and an admin alert. Signals are computed from metadata only and never from vault contents. Implemented in `devices/risk.py`. Geo signals require a mounted GeoLite2 database and are skipped, not simulated, without one.

### Credential exposure intelligence
Password breach checks use k-anonymity: the client sends only the first 5 hex characters of SHA-1(password) to the HIBP range API, with padding enabled, and compares suffixes locally. Results are stored client-side in the encrypted vault. The server learns only aggregate health counts. Separately, a daily Celery job monitors account **emails** against the HIBP breach API when `HIBP_API_KEY` is configured; otherwise the feature reports itself as "not monitored".

## 5. Accepted residual risks
1. Offline guessing of weak master passwords after a full DB breach (mitigated by Argon2id and the password policy).
2. A malicious server delivering malicious web-app JavaScript. This is a fundamental limit of browser-delivered E2EE. We document it and recommend the extension or desktop client for high-assurance users.
3. Endpoint compromise (malware or a keylogger on an unlocked device) is out of scope for any password manager.
4. Metadata visible to the server: account email, item counts, ciphertext size buckets, timestamps, IP addresses, and share relationships.
