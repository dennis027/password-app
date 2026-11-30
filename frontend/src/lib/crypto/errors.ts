export class CryptoError extends Error {}
export class DecryptionError extends CryptoError {}
export class InvalidMasterPassword extends DecryptionError {}
export class InvalidRecoveryKey extends CryptoError {}
export class UnsupportedVersion extends CryptoError {}
export class WeakParameters extends CryptoError {}
export class SignatureError extends CryptoError {}
export class MalformedInput extends CryptoError {}
