"""Server-side structural validation of client ciphertext. The server cannot decrypt,
but it can refuse garbage, oversize blobs, and unknown formats."""

from django.conf import settings
from rest_framework import serializers

from denpass_crypto import asymmetric, envelope
from denpass_crypto.encoding import b64d
from denpass_crypto.errors import CryptoError


def envelope_field(max_chars: int | None = None, sealed: bool = False, **kw):
    return serializers.CharField(max_length=max_chars or settings.MAX_CIPHERTEXT_CHARS,
                                 validators=[validate_sealed if sealed else validate_envelope], **kw)


def validate_envelope(value: str) -> None:
    try:
        envelope.header_of(value)
    except CryptoError as exc:
        raise serializers.ValidationError("not a valid DenPass envelope") from exc


def validate_sealed(value: str) -> None:
    try:
        raw = b64d(value)
    except CryptoError as exc:
        raise serializers.ValidationError("invalid encoding") from exc
    if raw[:4] != asymmetric._SEAL_HEADER or len(raw) < 4 + 32 + 24 + 16 + 64:
        raise serializers.ValidationError("not a valid DenPass sealed envelope")


def b64_bytes_field(length: int, **kw):
    return serializers.CharField(max_length=4 * length, validators=[_len_validator(length)], **kw)


def _len_validator(length: int):
    def check(value: str):
        try:
            if len(b64d(value)) != length:
                raise serializers.ValidationError(f"must decode to {length} bytes")
        except CryptoError as exc:
            raise serializers.ValidationError("invalid base64url") from exc

    return check
