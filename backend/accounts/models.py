import uuid

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models

from denpass_crypto.asymmetric import PublicIdentity


class AccountManager(BaseUserManager):
    def create_user(self, email, **fields):
        account = self.model(email=self.normalize_email(email).lower(), **fields)
        account.set_unusable_password()  # Django passwords are never used; see accounts/auth.py
        account.save(using=self._db)
        return account


class Account(AbstractBaseUser):
    """A user. The server holds only verifiers, public keys, and *wrapped* (encrypted) keys."""

    id = models.UUIDField(primary_key=True, editable=False)  # client-generated; bound into AEAD contexts
    email = models.EmailField(unique=True)
    name = models.CharField(max_length=120, blank=True)
    email_verified = models.BooleanField(default=False)

    kdf_params = models.JSONField()
    auth_verifier = models.BinaryField()
    wrapped_account_key = models.TextField()
    recovery_wrapped_account_key = models.TextField()
    recovery_verifier = models.BinaryField()
    public_encryption_key = models.BinaryField()
    public_verify_key = models.BinaryField()
    wrapped_identity = models.TextField()
    crypto_version = models.PositiveSmallIntegerField(default=1)

    totp_secret_sealed = models.TextField(blank=True)
    totp_enabled = models.BooleanField(default=False)
    totp_last_step = models.BigIntegerField(default=0)

    settings = models.JSONField(default=dict, blank=True)
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)  # platform administrator (metadata only)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    breaches_seen = models.JSONField(default=list, blank=True)

    USERNAME_FIELD = "email"
    EMAIL_FIELD = "email"
    objects = AccountManager()

    @property
    def mfa_enabled(self) -> bool:
        return self.totp_enabled or self.webauthn_credentials.exists()

    def mfa_methods(self) -> list[str]:
        methods = []
        if self.webauthn_credentials.exists():
            methods.append("webauthn")
        if self.totp_enabled:
            methods.append("totp")
        if methods and self.recovery_codes.filter(used_at__isnull=True).exists():
            methods.append("recovery_code")
        return methods

    @property
    def public_identity(self) -> PublicIdentity:
        return PublicIdentity(bytes(self.public_encryption_key), bytes(self.public_verify_key))

    def __str__(self):
        return self.email


class RecoveryCode(models.Model):
    account = models.ForeignKey(Account, on_delete=models.CASCADE, related_name="recovery_codes")
    code_hash = models.BinaryField()
    used_at = models.DateTimeField(null=True, blank=True)


class WebAuthnCredential(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    account = models.ForeignKey(Account, on_delete=models.CASCADE, related_name="webauthn_credentials")
    credential_id = models.BinaryField(unique=True)
    public_key = models.BinaryField()
    sign_count = models.BigIntegerField(default=0)
    transports = models.JSONField(default=list, blank=True)
    name = models.CharField(max_length=80)
    backed_up = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)


class EmailToken(models.Model):
    PURPOSES = [
        ("verify_email", "verify_email"),
        ("approve_device", "approve_device"),
        ("account_reset", "account_reset"),
        ("org_invite", "org_invite"),
        ("emergency_invite", "emergency_invite"),
    ]
    account = models.ForeignKey(Account, null=True, blank=True, on_delete=models.CASCADE)
    purpose = models.CharField(max_length=32, choices=PURPOSES)
    token_hash = models.BinaryField(unique=True)
    data = models.JSONField(default=dict, blank=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class AuthSession(models.Model):
    """One login on one device. Access tokens are short-lived; refresh tokens rotate and are
    reuse-detected; every token is stored only as a SHA-256 hash."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    account = models.ForeignKey(Account, on_delete=models.CASCADE, related_name="sessions")
    device = models.ForeignKey("devices.Device", on_delete=models.CASCADE, related_name="sessions")
    access_hash = models.BinaryField(unique=True)
    access_expires = models.DateTimeField()
    refresh_hash = models.BinaryField(unique=True)
    refresh_expires = models.DateTimeField()
    absolute_expires = models.DateTimeField()
    mfa_verified = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now_add=True)
    ip = models.GenericIPAddressField()
    ip_prefix = models.CharField(max_length=64)
    user_agent = models.CharField(max_length=300, blank=True)
    anomalies = models.JSONField(default=list, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True, db_index=True)
    revoke_reason = models.CharField(max_length=64, blank=True)


class UsedRefreshToken(models.Model):
    token_hash = models.BinaryField(primary_key=True)
    session = models.ForeignKey(AuthSession, on_delete=models.CASCADE)
    used_at = models.DateTimeField(auto_now_add=True)
