"""Server-side encryption at rest for the few secrets the server must be able to read
(TOTP seeds). Uses the same audited envelope as the client, under a key derived from
DENPASS_FIELD_KEY, which lives outside the database."""

from functools import lru_cache

from django.conf import settings

from denpass_crypto import envelope
from denpass_crypto.encoding import encode_context
from denpass_crypto.kdf import hkdf_expand


@lru_cache(maxsize=1)
def _key() -> bytes:
    return hkdf_expand(settings.DENPASS_FIELD_KEY, b"denpass/v1/server-field")


def seal(purpose: str, owner_id: str, plaintext: bytes) -> str:
    return envelope.seal(_key(), plaintext, encode_context("server-field", purpose, str(owner_id)))


def open_(purpose: str, owner_id: str, value: str) -> bytes:
    return envelope.open_(_key(), value, encode_context("server-field", purpose, str(owner_id)))
