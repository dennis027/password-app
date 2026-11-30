"""Exception hierarchy for the DenPass cryptographic core.

Errors are intentionally coarse. Decryption failures never reveal *why* they
failed (wrong key vs. tampered ciphertext vs. wrong context), because that
distinction can become an oracle for an attacker.
"""


class CryptoError(Exception):
    """Base class for every error raised by denpass_crypto."""


class DecryptionError(CryptoError):
    """Authenticated decryption failed (wrong key, tampering, or wrong context)."""


class InvalidMasterPassword(DecryptionError):
    """The master password did not unlock the account key."""


class InvalidRecoveryKey(CryptoError):
    """The recovery key is malformed, has a bad checksum, or failed to unwrap."""


class UnsupportedVersion(CryptoError):
    """An envelope or parameter set uses an unknown or disallowed version/algorithm."""


class WeakParameters(CryptoError):
    """KDF or generator parameters fall below the enforced security floor."""


class SignatureError(CryptoError):
    """A signature did not verify against the expected public key."""


class MalformedInput(CryptoError):
    """Input could not be parsed (bad encoding, truncated envelope, wrong length)."""
