# DenPass Cryptographic Architecture (v1)

Status: **implemented and tested** in two interoperable implementations:

* Python reference: [`backend/denpass_crypto`](../backend/denpass_crypto), used by the server-side verifiers, the CLI, the demo seeder and the API tests.
* TypeScript browser client: [`frontend/src/lib/crypto`](../frontend/src/lib/crypto), built on libsodium.js and @noble/hashes.

Both implementations must reproduce the frozen vectors byte for byte, and the TypeScript client must open artifacts produced by Python (`crypto-v1.json`, `interop-v1.json`). Run all crypto tests with `docker compose --profile test run --rm tests` and `docker compose --profile test run --rm frontend-tests`.

## 1. Principles

1. **No home-made primitives.** Argon2id (argon2-cffi), XChaCha20-Poly1305, X25519 and Ed25519 (libsodium via PyNaCl), and HKDF-SHA256 (pyca/cryptography). The browser client will use libsodium.js, so web and Python clients share one implementation.
2. **The client encrypts; the server stores ciphertext.** Master passwords, the master key, the KEK, the account key, vault keys, item keys, private keys, and recovery keys never reach the server.
3. **Authentication and encryption keys are separate.** The key that proves "I know the password" to the server cannot decrypt anything.
4. **Every ciphertext is bound to its slot.** AEAD associated data includes purpose, account id, vault id, and item id, so a malicious server cannot swap or replay ciphertexts.
5. **Versioned everything.** Envelopes, KDF parameter sets, and HKDF labels all carry a version.
6. **The client enforces the security floor.** Parameters that come back from the server are validated; they are never trusted.

## 2. Primitive choices

| Purpose | Choice | Why | Rejected alternative |
|---|---|---|---|
| Password KDF | Argon2id, m=64 MiB, t=3, p=1 | Memory-hard; RFC 9106; OWASP's first choice | PBKDF2 (not memory-hard, so GPU-friendly) |
| Key separation | HKDF-SHA256 (RFC 5869) | Standard, independent subkeys per `info` label | Reusing one key for several purposes |
| Symmetric AEAD | XChaCha20-Poly1305 (IETF) | 192-bit random nonces are safe across many devices with no counter state; constant-time without AES-NI | AES-256-GCM: 96-bit nonce, so random nonces risk a catastrophic collision at scale |
| Key agreement | X25519 | Fast and misuse-resistant; we reject all-zero shared secrets | RSA-OAEP: larger keys, more pitfalls |
| Signatures | Ed25519 | Deterministic, no RNG needed when signing | ECDSA: an RNG failure leaks the key |
| Randomness | OS CSPRNG via `secrets` | `getrandom(2)` | `random` (banned; a test enforces this) |

**Why p=1:** libsodium's `crypto_pwhash` supports only one lane. Every client must derive identical keys, and a test checks argon2-cffi against libsodium on every run.

## 3. Key hierarchy

```
master password ──NFC──▶ Argon2id(salt₁₆, m, t, p) ──▶ master_key (RAM only)
   master_key ─HKDF-Expand("denpass/v1/auth")─▶ auth_key ─▶ server stores HMAC(pepper, auth_key)
   master_key ─HKDF-Expand("denpass/v1/kek")──▶ kek ─────┐
recovery key (256-bit) ─HKDF("…/recovery/kek")─▶ rkek ───┤ both wrap
                                                         ▼
                                   ACCOUNT KEY (random 256-bit)
                       ┌─────────────────┼──────────────────────┐
                       ▼                 ▼                      ▼
        identity: X25519 + Ed25519   personal vault keys   (Phase 5) device keys
                                         │
                                         ▼
                                  item keys ─▶ item ciphertext (all fields, padded)
   shared/org vault keys: signcrypted to each member's X25519 key, signed by the sender's Ed25519 key
```

* **Changing the master password** re-wraps 32 bytes. Vault data is untouched.
* **Rotating the account key** (after a suspected compromise) generates a new account key, re-wraps the identity and every vault key, and issues a new recovery key. The server must commit this atomically.
* **Per-item keys** let one item be shared or moved without re-encrypting the whole vault.

## 4. Wire formats

**Symmetric envelope** (base64url, no padding):

```
"DP" | version=0x01 | alg=0x01 (XChaCha20-Poly1305) | nonce[24] | ciphertext‖tag[16]
AAD = header[4] ‖ context
```

**Context encoding:** `"denpass.ctx.v1" ‖ u32(n) ‖ (u32(len) ‖ utf8)*`. The encoding is injective, so `("ab","c") ≠ ("a","bc")`.

| Context | Fields |
|---|---|
| `account-key` | account_id, slot (`master` \| `recovery`) |
| `identity` | account_id |
| `vault-key` | account_id, vault_id |
| `vault-key-share` | vault_id, recipient_account_id |
| `item-key` / `item-data` | vault_id, item_id |
| `link-share` | share_id |
| `vault-name` | vault_id |
| `item-key-share` | item_id, recipient_account_id |
| `attachment-key` / `attachment-data` / `attachment-meta` | item_id, attachment_id |
| `emergency-access` | grantor_id, grantee_id |
| `export` | export_id |
| `server-field` | purpose, owner_id (server-side TOTP seed encryption) |

**Signcrypted envelope** (sharing keys between accounts):

```
"DS" | 0x01 | 0x01 | eph_pk[32] | nonce[24] | ct‖tag | sig[64]
key = HKDF(X25519(eph, recipient), salt = eph_pk‖recipient_pk, info="denpass/v1/seal")
AAD = header ‖ eph_pk ‖ recipient_pk ‖ sender_vk ‖ context
sig = Ed25519(sender, AAD ‖ nonce ‖ ct)    (verified before decryption)
```

The signature stops a server from injecting a vault key that it knows. Without the signature, an anonymous sealed box would accept any sender.

Frozen known-answer vectors for all of the above are in [`backend/tests/vectors/crypto-v1.json`](../backend/tests/vectors/crypto-v1.json). Every client implementation must reproduce them.

## 5. Protocols

### Registration (client)
1. Generate `account_id` (UUIDv4), the account key, an identity, and KDF params (random 16-byte salt).
2. Derive `auth_key` and `kek`. Wrap the account key with `kek` and also with the recovery KEK.
3. Upload: account id, KDF params, `auth_key`, both wrapped account keys, the recovery auth key, the public identity, and the wrapped identity.
4. Show the recovery key (`DPRK-XXXXX-…`, 256 bits plus a 16-bit checksum) **once**.

### Login
1. `prelogin(email)` returns the KDF params. Unknown emails get stable decoy params (`HMAC(pepper, email)` salt) to prevent enumeration.
2. The client **validates** the params against the floor (19 MiB / t=2) and the ceiling (1 GiB / t=10), then derives `auth_key` and `kek`.
3. The client sends `auth_key`. The server checks `HMAC(pepper, auth_key)` in constant time, and MFA follows (Phase 3).
4. The server returns the wrapped keys. The client unwraps them locally and checks that the served public identity matches its private keys.

### Recovery
1. The client derives the recovery auth key from the recovery key and presents it. Rate limiting and an email/MFA step happen server-side.
2. The server releases the recovery-wrapped account key. The client unwraps it, sets a new master password, and **issues a new recovery key**, because a used key is treated as spent.
3. **Trade-off:** if a user loses both the master password and the recovery key, the vault is unrecoverable. This is inherent to zero knowledge. Phase 8 adds *emergency access* (a trusted contact's X25519 key holds a sealed copy, released after a waiting period) and organization admin-assisted recovery (opt-in, policy-governed).

### Link shares
The URL is `/s/<id>#<link_secret>`, and browsers never send the fragment to the server. An optional password is combined with Argon2id. The server stores `SHA-256(access_token)` and enforces expiry, view limits, and password-guess limits. It cannot decrypt anything. Expiry and one-time viewing are **policy, not cryptography**: a recipient can always copy what they have already seen.

### Device keys (zero-trust devices)
Each client generates a **non-extractable ECDSA P-256 key** with WebCrypto, stored in IndexedDB; script can sign with it but cannot export it. The server stores the SPKI public key and fingerprint. Signatures are required for:
* **login**: `denpass/v1/device-login|<challenge>|<email>`, where the challenge comes from `prelogin`, is single-use and expires in 5 minutes;
* **every token refresh**: `denpass/v1/device-refresh|<session_id>|<unix_ts>`, with ±120 s skew allowed and each signature accepted once (tracked in Redis).

So a stolen refresh cookie is useless without the device key, and a revoked device's key is permanently refused. Approving a new device is an *authorization* decision enforced by the server, which withholds wrapped keys and all vault ciphertext until approval. It is not a cryptographic key hand-off; the new device still needs the master password to derive the KEK. A passwordless "unlock with another device" flow (sealing the account key to the new device's X25519 key) is a possible extension.

### Item shares, vault shares and emergency access
* **Item share:** the item key is signcrypted to the recipient (`item-key-share` context). Edits that keep the item key stay visible to the recipient; moving or rotating creates a new item key, and the server deletes stale shares.
* **Vault share / org collection:** the vault key is signcrypted to each member (`vault-key-share`). Removing a member flags the vault `rotation_recommended`. Rotation re-encrypts every item under fresh item keys and a fresh vault key, and re-seals to the remaining members atomically (`POST /vaults/<id>/rotate`).
* **Emergency access:** the grantor signcrypts their account key to the grantee (`emergency-access`) only after **confirming the grantee's fingerprint**. The server releases it after the waiting period unless the grantor rejects. Access is read-only in the UI; holding the account key would technically allow more, so this is documented as a trust decision.

### Attachments and exports
* Attachment: a fresh file key, wrapped by the item key. Content and metadata (name, type) are encrypted separately. Maximum 10 MiB.
* Encrypted export: Argon2id(export password, fresh salt) → `export` context envelope, independent of the master password. Plaintext export exists but is labelled as dangerous, audited, and can be disabled by organization policy (client-enforced, and the server refuses to log it).

## 6. Server-side storage of the auth key

`auth_key` is a 256-bit HKDF output, so storing `HMAC-SHA256(pepper, auth_key)` is enough. A second slow hash would add a DoS lever without adding security. The pepper lives outside the database (in the environment or a secret manager).

**Residual risk:** an attacker who obtains the database gets the wrapped account keys and KDF params, so they can guess master passwords offline at one Argon2id evaluation per guess. Every zero-knowledge password manager has this exposure. It is bounded by master password strength (minimum 12 characters, plus a Phase 6 strength meter) and by Argon2id cost.

## 7. Crypto agility
* Envelopes carry (version, alg). Decryption accepts an allow-list only, and the header is authenticated, so it cannot be downgraded.
* KDF params carry `algorithm`. Raising the cost is a password change with new params.
* Migration path: add the new alg id, make clients prefer it when encrypting, and re-encrypt items lazily when they are edited. A background "re-encrypt vault" job runs on unlock.

## 8. Memory hygiene (honest limitation)
Python cannot guarantee that key material is zeroized: `bytes` are immutable and may be copied by the runtime. The Python core is the reference implementation, the server-side verifier, and the CLI. The browser client has the same limitation in JavaScript. Mitigations: short vault timeouts, locking on idle/sleep, never persisting decrypted data to disk, and clearing the clipboard (Phase 4).

## 9. What is deliberately *not* done
* **No server-side search over ciphertext** (no blind indexes or searchable encryption). Even deterministic tokens leak equality and frequency. Clients decrypt and search locally.
* **No rollback protection yet.** A malicious server could serve an *older* valid version of an item. Planned for Phase 4: a per-vault, signed, monotonically versioned manifest (vault revision plus item hashes) that clients check.
* **No post-quantum KEM yet.** The signcryption alg id reserves space for a hybrid X25519+ML-KEM-768 suite.
