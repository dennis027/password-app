"""Single source of randomness for the whole crypto core.

Everything goes through the OS CSPRNG (``os.urandom`` / ``getrandom(2)``)
via :mod:`secrets`. The ``random`` module is never imported anywhere in
this package; a test enforces that.
"""

from __future__ import annotations

import secrets


def random_bytes(n: int) -> bytes:
    if n <= 0:
        raise ValueError("n must be positive")
    return secrets.token_bytes(n)


def random_below(upper: int) -> int:
    """Uniform integer in [0, upper) with no modulo bias (rejection sampling in secrets)."""
    if upper <= 0:
        raise ValueError("upper must be positive")
    return secrets.randbelow(upper)


def shuffle(items: list) -> None:
    """In-place Fisher-Yates shuffle driven by the CSPRNG."""
    for i in range(len(items) - 1, 0, -1):
        j = random_below(i + 1)
        items[i], items[j] = items[j], items[i]
