"""Structured JSON logging with a redaction filter.

Defence in depth: application code never logs secrets, but if a dict or
message ever contains a sensitive-looking key it is masked before output."""

import json
import logging
import re
from datetime import datetime, timezone

SENSITIVE = re.compile(
    r"(password|passwd|secret|auth_key|token|wrapped|ciphertext|private|recovery|pepper|authorization|cookie|totp|mfa_code|signature)",
    re.IGNORECASE,
)
_KV = re.compile(r"(?i)\b(password|auth_key|token|secret|recovery_key|authorization|code)\b(\s*[=:]\s*)([^\s'\"&]+)")
_BEARER = re.compile(r"\b(dp[ar]_[A-Za-z0-9_\-]{20,})")


def redact(value):
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if SENSITIVE.search(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return _BEARER.sub("[REDACTED]", _KV.sub(r"\1\2[REDACTED]", value))
    return value


class RedactFilter(logging.Filter):
    def filter(self, record):
        if isinstance(record.args, dict):
            record.args = redact(record.args)
        elif isinstance(record.args, tuple):
            record.args = tuple(redact(a) for a in record.args)
        record.msg = redact(record.msg) if isinstance(record.msg, str) else record.msg
        return True


class JsonFormatter(logging.Formatter):
    RESERVED = set(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}

    def format(self, record):
        payload = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key, val in record.__dict__.items():
            if key not in self.RESERVED and not key.startswith("_"):
                payload[key] = "[REDACTED]" if SENSITIVE.search(key) else redact(val if isinstance(val, (dict, list, tuple, str)) else str(val))
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)
