"""DenPass cryptographic core.

A small, dependency-audited, independently testable module. It performs no I/O
and has no Django imports, so the same code can back a CLI client, the
server-side verifiers, and the cross-implementation test vectors that the
TypeScript client must reproduce.

Primitives (all from audited libraries, nothing home-made):

* Argon2id              - argon2-cffi (reference implementation)
* XChaCha20-Poly1305    - libsodium via PyNaCl
* X25519 / Ed25519      - libsodium via PyNaCl
* HKDF-SHA256           - pyca/cryptography
* CSPRNG                - OS (getrandom) via ``secrets``
"""

__version__ = "0.2.0"
