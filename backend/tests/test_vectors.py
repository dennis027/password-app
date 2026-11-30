"""Frozen known-answer vectors. If this fails, the wire format changed: that is a
breaking change for every stored vault and every other client implementation."""

import json
import pathlib
import sys

import pytest

from denpass_crypto import envelope

ROOT = pathlib.Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "tests" / "vectors" / "crypto-v1.json").read_text())


def test_current_code_reproduces_frozen_vectors():
    sys.path.insert(0, str(ROOT / "scripts"))
    from gen_vectors import build

    assert build() == VECTORS


def test_frozen_envelope_decrypts():
    e = VECTORS["envelope"]
    pt = envelope.open_(bytes.fromhex(e["key_hex"]), e["envelope_b64url"], bytes.fromhex(e["context_hex"]))
    assert pt.decode() == e["plaintext_utf8"]
