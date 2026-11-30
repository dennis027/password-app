"""Account key hierarchy: registration, unlock, password change, recovery, rotation.

::

    master password ─Argon2id─▶ master_key ─┬─HKDF("auth")─▶ auth_key ──▶ server (login proof only)
                                            └─HKDF("kek")──▶ kek ──wraps──┐
                                                                          ▼
    recovery key (256-bit random) ─HKDF("recovery/kek")─▶ rkek ──wraps──▶ ACCOUNT KEY (random 256-bit)
                                                                          │ wraps
                                         ┌────────────────────────────────┼──────────────────┐
                                         ▼                                ▼                  ▼
                              identity (X25519 + Ed25519)          vault key(s)        (future) device keys
                                                                          │ wraps
                                                                          ▼
                                                                    item key(s) ─▶ item ciphertext

The account key is random and independent of the password, which means:

* changing the master password re-wraps 32 bytes, not the whole vault;
* the recovery key can unwrap the same account key without knowing the password;
* rotating the account key (after suspected compromise) re-wraps vault keys only.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import uuid
from dataclasses import dataclass

from . import envelope, rng
from .asymmetric import Identity, PublicIdentity
from .encoding import b64d, b64e, encode_context
from .errors import DecryptionError, InvalidMasterPassword, InvalidRecoveryKey, MalformedInput
from .kdf import (
    INFO_AUTH,
    INFO_KEK,
    INFO_RECOVERY_AUTH,
    INFO_RECOVERY_KEK,
    KdfParams,
    derive_master_key,
    hkdf_expand,
)

ACCOUNT_KEY_BYTES = 32
RECOVERY_SECRET_BYTES = 32
_RECOVERY_CHECKSUM_BYTES = 2
_RECOVERY_PREFIX = "DPRK"


# --------------------------------------------------------------------------- contexts

def ctx_account_key(account_id: str, slot: str) -> bytes:
    return encode_context("account-key", account_id, slot)


def ctx_identity(account_id: str) -> bytes:
    return encode_context("identity", account_id)


# --------------------------------------------------------------------------- data classes

@dataclass(frozen=True)
class LoginSecrets:
    """Derived from the master password on the client. ``kek`` never leaves the device."""

    auth_key: bytes
    kek: bytes


@dataclass
class UnlockedAccount:
    """In-memory state of an unlocked vault. Never serialized in plaintext."""

    account_id: str
    account_key: bytes
    identity: Identity

    @property
    def public(self) -> PublicIdentity:
        return self.identity.public


@dataclass(frozen=True)
class RecoveryMaterial:
    """What the server stores for recovery. The recovery key itself is shown to the user once."""

    wrapped_account_key: str
    auth_key: bytes  # proves possession of the recovery key; the server keeps only a verifier

    def to_dict(self) -> dict:
        return {"wrapped_account_key": self.wrapped_account_key, "auth_key": b64e(self.auth_key)}


@dataclass(frozen=True)
class MasterPasswordMaterial:
    kdf_params: KdfParams
    auth_key: bytes
    wrapped_account_key: str

    def to_dict(self) -> dict:
        return {
            "kdf_params": self.kdf_params.to_dict(),
            "auth_key": b64e(self.auth_key),
            "wrapped_account_key": self.wrapped_account_key,
        }


@dataclass(frozen=True)
class RegistrationPayload:
    """Everything the client uploads at sign-up. None of it lets the server decrypt anything."""

    account_id: str
    master: MasterPasswordMaterial
    recovery: RecoveryMaterial
    public_identity: PublicIdentity
    wrapped_identity: str

    def to_dict(self) -> dict:
        return {
            "account_id": self.account_id,
            "master": self.master.to_dict(),
            "recovery": self.recovery.to_dict(),
            "public_identity": self.public_identity.to_dict(),
            "wrapped_identity": self.wrapped_identity,
        }


# --------------------------------------------------------------------------- master password

def derive_login_secrets(master_password: str, params: KdfParams) -> LoginSecrets:
    master_key = derive_master_key(master_password, params)
    try:
        return LoginSecrets(auth_key=hkdf_expand(master_key, INFO_AUTH), kek=hkdf_expand(master_key, INFO_KEK))
    finally:
        del master_key  # best effort only; see docs/CRYPTOGRAPHY.md "Memory hygiene"


def _master_material(account_id: str, account_key: bytes, master_password: str, **kdf_overrides) -> MasterPasswordMaterial:
    params = KdfParams.generate(**kdf_overrides)
    secrets_ = derive_login_secrets(master_password, params)
    wrapped = envelope.seal(secrets_.kek, account_key, ctx_account_key(account_id, "master"))
    return MasterPasswordMaterial(params, secrets_.auth_key, wrapped)


# --------------------------------------------------------------------------- recovery key

def _recovery_checksum(secret: bytes) -> bytes:
    return hashlib.sha256(b"denpass/v1/recovery-checksum" + secret).digest()[:_RECOVERY_CHECKSUM_BYTES]


def format_recovery_key(secret: bytes) -> str:
    body = base64.b32encode(secret + _recovery_checksum(secret)).decode("ascii").rstrip("=")
    groups = [body[i : i + 5] for i in range(0, len(body), 5)]
    return _RECOVERY_PREFIX + "-" + "-".join(groups)


def parse_recovery_key(text: str) -> bytes:
    """Tolerant of case, spaces, dashes, and 0/O and 1/I confusion; strict on checksum."""
    cleaned = "".join(ch for ch in text.upper() if ch.isalnum())
    if cleaned.startswith(_RECOVERY_PREFIX):
        cleaned = cleaned[len(_RECOVERY_PREFIX) :]
    cleaned = cleaned.replace("0", "O").replace("1", "I")
    try:
        raw = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    except (binascii.Error, ValueError) as exc:
        raise InvalidRecoveryKey("recovery key is not valid") from exc
    if len(raw) != RECOVERY_SECRET_BYTES + _RECOVERY_CHECKSUM_BYTES:
        raise InvalidRecoveryKey("recovery key has the wrong length")
    secret, checksum = raw[:RECOVERY_SECRET_BYTES], raw[RECOVERY_SECRET_BYTES:]
    if not hmac.compare_digest(checksum, _recovery_checksum(secret)):
        raise InvalidRecoveryKey("recovery key checksum mismatch (typo?)")
    return secret


def _recovery_material(account_id: str, account_key: bytes) -> tuple[RecoveryMaterial, str]:
    secret = rng.random_bytes(RECOVERY_SECRET_BYTES)
    rkek = hkdf_expand(secret, INFO_RECOVERY_KEK)
    wrapped = envelope.seal(rkek, account_key, ctx_account_key(account_id, "recovery"))
    material = RecoveryMaterial(wrapped, hkdf_expand(secret, INFO_RECOVERY_AUTH))
    return material, format_recovery_key(secret)


def recovery_auth_key(recovery_key: str) -> bytes:
    """Client step 1 of recovery: prove possession to the server and receive the wrapped key."""
    return hkdf_expand(parse_recovery_key(recovery_key), INFO_RECOVERY_AUTH)


# --------------------------------------------------------------------------- lifecycle

def create_account(master_password: str, *, account_id: str | None = None, **kdf_overrides) -> tuple[RegistrationPayload, UnlockedAccount, str]:
    """Client-side sign-up. Returns (payload for the server, unlocked session, recovery key to show once)."""
    account_id = account_id or str(uuid.uuid4())
    account_key = rng.random_bytes(ACCOUNT_KEY_BYTES)
    identity = Identity.generate()
    master = _master_material(account_id, account_key, master_password, **kdf_overrides)
    recovery, recovery_key = _recovery_material(account_id, account_key)
    wrapped_identity = envelope.seal(account_key, identity.to_secret_bytes(), ctx_identity(account_id))
    payload = RegistrationPayload(account_id, master, recovery, identity.public, wrapped_identity)
    return payload, UnlockedAccount(account_id, account_key, identity), recovery_key


def _unwrap_identity(account_id: str, account_key: bytes, wrapped_identity: str, public: PublicIdentity | None) -> Identity:
    identity = Identity.from_secret_bytes(envelope.open_(account_key, wrapped_identity, ctx_identity(account_id)))
    if public is not None and identity.public != public:
        # The server served a public identity that does not match our private keys.
        raise DecryptionError("public identity mismatch")
    return identity


def unlock(
    account_id: str,
    secrets_: LoginSecrets,
    wrapped_account_key: str,
    wrapped_identity: str,
    expected_public: PublicIdentity | None = None,
) -> UnlockedAccount:
    try:
        account_key = envelope.open_(secrets_.kek, wrapped_account_key, ctx_account_key(account_id, "master"))
    except DecryptionError as exc:
        raise InvalidMasterPassword("master password is incorrect") from exc
    identity = _unwrap_identity(account_id, account_key, wrapped_identity, expected_public)
    return UnlockedAccount(account_id, account_key, identity)


def unlock_with_password(account_id: str, master_password: str, params: KdfParams, wrapped_account_key: str, wrapped_identity: str) -> UnlockedAccount:
    return unlock(account_id, derive_login_secrets(master_password, params), wrapped_account_key, wrapped_identity)


def change_master_password(account: UnlockedAccount, new_password: str, **kdf_overrides) -> MasterPasswordMaterial:
    """Re-wrap the existing account key under a new password. Vault data is untouched.

    Caveat: anyone who already holds the *old* wrapped key plus the old password
    can still unwrap the (unchanged) account key. If compromise is suspected,
    call :func:`rotate_account_key` instead.
    """
    return _master_material(account.account_id, account.account_key, new_password, **kdf_overrides)


@dataclass(frozen=True)
class RecoveryResult:
    account: UnlockedAccount
    master: MasterPasswordMaterial
    recovery: RecoveryMaterial
    new_recovery_key: str


def recover_account(
    account_id: str, recovery_key: str, recovery_wrapped_account_key: str, wrapped_identity: str, new_password: str, **kdf_overrides
) -> RecoveryResult:
    """Unwrap the account key with the recovery key, set a new password, and issue a *new*
    recovery key (a used recovery key is treated as spent)."""
    secret = parse_recovery_key(recovery_key)
    rkek = hkdf_expand(secret, INFO_RECOVERY_KEK)
    try:
        account_key = envelope.open_(rkek, recovery_wrapped_account_key, ctx_account_key(account_id, "recovery"))
    except DecryptionError as exc:
        raise InvalidRecoveryKey("recovery key does not match this account") from exc
    identity = _unwrap_identity(account_id, account_key, wrapped_identity, None)
    master = _master_material(account_id, account_key, new_password, **kdf_overrides)
    recovery, new_key = _recovery_material(account_id, account_key)
    return RecoveryResult(UnlockedAccount(account_id, account_key, identity), master, recovery, new_key)


@dataclass(frozen=True)
class RotationResult:
    account: UnlockedAccount
    master: MasterPasswordMaterial
    recovery: RecoveryMaterial
    new_recovery_key: str
    wrapped_identity: str
    rewrapped_vault_keys: dict[str, str]


def rotate_account_key(account: UnlockedAccount, master_password: str, wrapped_vault_keys: dict[str, str], **kdf_overrides) -> RotationResult:
    """Generate a fresh account key and re-wrap every dependent key.

    The identity key pair is kept (so existing shares stay valid); rotate it
    separately if it is suspected to be exposed. Must be committed atomically
    server-side together with all re-wrapped vault keys.
    """
    from .vault import unwrap_vault_key, wrap_vault_key  # local import avoids a cycle

    vault_keys = {vid: unwrap_vault_key(account, vid, w) for vid, w in wrapped_vault_keys.items()}
    new_key = rng.random_bytes(ACCOUNT_KEY_BYTES)
    new_account = UnlockedAccount(account.account_id, new_key, account.identity)
    master = _master_material(account.account_id, new_key, master_password, **kdf_overrides)
    recovery, recovery_key = _recovery_material(account.account_id, new_key)
    wrapped_identity = envelope.seal(new_key, account.identity.to_secret_bytes(), ctx_identity(account.account_id))
    rewrapped = {vid: wrap_vault_key(new_account, vid, vk) for vid, vk in vault_keys.items()}
    return RotationResult(new_account, master, recovery, recovery_key, wrapped_identity, rewrapped)


def decode_b64_key(text: str, length: int = 32) -> bytes:
    raw = b64d(text)
    if len(raw) != length:
        raise MalformedInput(f"expected {length}-byte key")
    return raw
