"""Redis fixed-window rate limiting and temporary lockouts."""

from .errors import ApiError
from .redis_client import r


def hit(key: str, limit: int, window_s: int) -> tuple[bool, int]:
    """Count one event. Returns (allowed, retry_after_seconds)."""
    full = f"rl:{key}"
    pipe = r().pipeline()
    pipe.incr(full)
    pipe.ttl(full)
    count, ttl = pipe.execute()
    if ttl is None or ttl < 0:
        r().expire(full, window_s)
        ttl = window_s
    return count <= limit, max(ttl, 1)


def count(key: str) -> int:
    return int(r().get(f"rl:{key}") or 0)


def reset(key: str) -> None:
    r().delete(f"rl:{key}")


def enforce(key: str, limit: int, window_s: int) -> None:
    allowed, retry = hit(key, limit, window_s)
    if not allowed:
        raise ApiError("rate_limited", "Too many requests. Try again later.", 429, retry_after=retry)


def lock(key: str, seconds: int) -> None:
    r().set(f"lock:{key}", "1", ex=seconds)


def locked_for(key: str) -> int:
    ttl = r().ttl(f"lock:{key}")
    return ttl if ttl and ttl > 0 else 0
