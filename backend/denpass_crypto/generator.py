"""Cryptographically secure password and passphrase generation.

* All randomness comes from :mod:`denpass_crypto.rng` (the OS CSPRNG) with
  rejection sampling, so there is no modulo bias.
* Reported ``entropy_bits`` is computed from the *policy* (never from the
  output string). For passwords it is log2 of a lower bound on the size of the
  output space; minimum-count rules make the distribution slightly non-uniform,
  so treat it as an approximation that is accurate to within a few bits for
  normal policies. Strength estimation of user-chosen
  passwords (zxcvbn-style) is a separate concern, handled in Phase 6.
"""

from __future__ import annotations

import math
import string
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

from . import rng
from .errors import WeakParameters

AMBIGUOUS = set("Il1O0o`'\"|")
SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{}~"
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 256
MIN_PASSPHRASE_WORDS = 4
MAX_PASSPHRASE_WORDS = 20
EFF_WORDLIST_SIZE = 7776


@dataclass(frozen=True)
class PasswordPolicy:
    length: int = 20
    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True
    min_lowercase: int = 1
    min_uppercase: int = 1
    min_digits: int = 1
    min_symbols: int = 1
    exclude_ambiguous: bool = False

    def classes(self) -> list[tuple[str, int]]:
        pools = [
            (self.lowercase, string.ascii_lowercase, self.min_lowercase),
            (self.uppercase, string.ascii_uppercase, self.min_uppercase),
            (self.digits, string.digits, self.min_digits),
            (self.symbols, SYMBOLS, self.min_symbols),
        ]
        out = []
        for enabled, chars, minimum in pools:
            if not enabled:
                continue
            if self.exclude_ambiguous:
                chars = "".join(c for c in chars if c not in AMBIGUOUS)
            out.append((chars, max(0, minimum)))
        return out

    def validate(self) -> None:
        if not (MIN_PASSWORD_LENGTH <= self.length <= MAX_PASSWORD_LENGTH):
            raise WeakParameters(f"length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}")
        classes = self.classes()
        if not classes:
            raise WeakParameters("at least one character class must be enabled")
        if sum(m for _, m in classes) > self.length:
            raise WeakParameters("minimum counts exceed password length")


@dataclass(frozen=True)
class Generated:
    value: str
    entropy_bits: float


def _required_entropy_lower_bound(policy: PasswordPolicy) -> float:
    """log2 of the number of distinct passwords the policy can output, bounded from below:
    required characters each contribute log2(|class|) and the remaining characters
    contribute log2(|union|). Ignoring the shuffle makes this a conservative bound."""
    classes = policy.classes()
    union = len(set("".join(c for c, _ in classes)))
    required = sum(m for _, m in classes)
    bits = sum(m * math.log2(len(c)) for c, m in classes)
    return bits + (policy.length - required) * math.log2(union)


def generate_password(policy: PasswordPolicy | None = None) -> Generated:
    policy = policy or PasswordPolicy()
    policy.validate()
    classes = policy.classes()
    union = "".join(sorted(set("".join(c for c, _ in classes))))
    chars: list[str] = []
    for pool, minimum in classes:
        chars.extend(pool[rng.random_below(len(pool))] for _ in range(minimum))
    chars.extend(union[rng.random_below(len(union))] for _ in range(policy.length - len(chars)))
    rng.shuffle(chars)
    return Generated("".join(chars), _required_entropy_lower_bound(policy))


@lru_cache(maxsize=1)
def wordlist() -> tuple[str, ...]:
    text = resources.files("denpass_crypto").joinpath("data/eff_large_wordlist.txt").read_text("utf-8")
    words = tuple(w.strip() for w in text.splitlines() if w.strip())
    if len(words) != EFF_WORDLIST_SIZE or len(set(words)) != EFF_WORDLIST_SIZE:
        raise RuntimeError("EFF wordlist is corrupted")
    return words


def generate_passphrase(words: int = 6, separator: str = "-", capitalize: bool = False, include_number: bool = False) -> Generated:
    if not (MIN_PASSPHRASE_WORDS <= words <= MAX_PASSPHRASE_WORDS):
        raise WeakParameters(f"word count must be between {MIN_PASSPHRASE_WORDS} and {MAX_PASSPHRASE_WORDS}")
    wl = wordlist()
    chosen = [wl[rng.random_below(len(wl))] for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    bits = words * math.log2(len(wl))
    if include_number:
        idx = rng.random_below(words)
        chosen[idx] = chosen[idx] + str(rng.random_below(10))
        bits += math.log2(10) + math.log2(words)
    return Generated(separator.join(chosen), bits)
