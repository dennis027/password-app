"""Device proof-of-possession message formats (shared by server, Python client, and web client).

Signatures are ECDSA P-256 / SHA-256 by a non-extractable device key."""


def login_message(challenge: str, email: str) -> str:
    return f"denpass/v1/device-login|{challenge}|{email.strip().lower()}"


def refresh_message(session_id: str, ts: int) -> str:
    return f"denpass/v1/device-refresh|{session_id}|{ts}"
