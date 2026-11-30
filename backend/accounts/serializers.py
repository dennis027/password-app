from rest_framework import serializers

from core.validators import b64_bytes_field, envelope_field
from denpass_crypto.encoding import b64e
from denpass_crypto.errors import CryptoError
from denpass_crypto.kdf import KdfParams


class KdfParamsField(serializers.JSONField):
    def to_internal_value(self, data):
        data = super().to_internal_value(data)
        try:
            return KdfParams.from_dict(data).to_dict()  # server enforces the same floor as clients
        except (CryptoError, TypeError, AttributeError) as exc:
            raise serializers.ValidationError(str(exc) or "invalid KDF parameters") from exc


class MasterSerializer(serializers.Serializer):
    kdf_params = KdfParamsField()
    auth_key = b64_bytes_field(32)
    wrapped_account_key = envelope_field(1024)


class RecoverySerializer(serializers.Serializer):
    wrapped_account_key = envelope_field(1024)
    auth_key = b64_bytes_field(32)


class PublicIdentitySerializer(serializers.Serializer):
    encryption_key = b64_bytes_field(32)
    verify_key = b64_bytes_field(32)


class VaultBootstrapSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    name_ciphertext = envelope_field(2048)
    wrapped_key = envelope_field(1024)


class RegisterSerializer(serializers.Serializer):
    account_id = serializers.UUIDField()
    email = serializers.EmailField(max_length=254)
    name = serializers.CharField(max_length=120, required=False, allow_blank=True)
    master = MasterSerializer()
    recovery = RecoverySerializer()
    public_identity = PublicIdentitySerializer()
    wrapped_identity = envelope_field(1024)
    personal_vault = VaultBootstrapSerializer()


class DeviceInfoSerializer(serializers.Serializer):
    public_key = serializers.CharField(max_length=300)
    signature = serializers.CharField(max_length=200)
    name = serializers.CharField(max_length=120)
    client_type = serializers.ChoiceField(choices=["web", "extension", "cli", "mobile", "desktop"])
    os = serializers.CharField(max_length=60, required=False, allow_blank=True)
    browser = serializers.CharField(max_length=60, required=False, allow_blank=True)


class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField(max_length=254)
    auth_key = serializers.CharField(max_length=64)
    challenge = serializers.CharField(max_length=64)
    device = DeviceInfoSerializer()


class ResetSerializer(serializers.Serializer):
    token = serializers.CharField(max_length=64)
    mfa_method = serializers.ChoiceField(choices=["totp", "recovery_code"], required=False)
    mfa_code = serializers.CharField(max_length=20, required=False)
    master = MasterSerializer()
    recovery = RecoverySerializer()
    public_identity = PublicIdentitySerializer()
    wrapped_identity = envelope_field(1024)
    personal_vault = VaultBootstrapSerializer()


def account_payload(account) -> dict:
    """What an authenticated, approved device receives to unlock the vault locally."""
    return {
        "account_id": str(account.pk),
        "email": account.email,
        "name": account.name,
        "kdf_params": account.kdf_params,
        "wrapped_account_key": account.wrapped_account_key,
        "wrapped_identity": account.wrapped_identity,
        "public_identity": {
            "encryption_key": b64e(bytes(account.public_encryption_key)),
            "verify_key": b64e(bytes(account.public_verify_key)),
        },
        "fingerprint": account.public_identity.fingerprint(),
        "settings": account.settings,
        "is_staff": account.is_staff,
        "mfa_enabled": account.mfa_enabled,
        "email_verified": account.email_verified,
    }
