"""A minimal software FIDO2 authenticator (ES256, 'none' attestation) for tests."""

import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from denpass_crypto.encoding import b64e


class SoftAuthenticator:
    def __init__(self, rp_id="localhost", origin="http://localhost:5173"):
        self.rp_id, self.origin = rp_id, origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.counter = 0

    def _cose(self) -> bytes:
        n = self.key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})

    def _client_data(self, typ, challenge_b64, origin=None):
        return json.dumps({"type": typ, "challenge": challenge_b64, "origin": origin or self.origin, "crossOrigin": False}).encode()

    def create(self, options: dict) -> dict:
        cd = self._client_data("webauthn.create", options["challenge"])
        auth_data = (hashlib.sha256(self.rp_id.encode()).digest() + bytes([0x45]) + struct.pack(">I", self.counter)
                     + bytes(16) + struct.pack(">H", len(self.cred_id)) + self.cred_id + self._cose())
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {"id": b64e(self.cred_id), "rawId": b64e(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64e(cd), "attestationObject": b64e(att), "transports": ["internal"]},
                "clientExtensionResults": {}}

    def get(self, options: dict, origin=None) -> dict:
        self.counter += 1
        cd = self._client_data("webauthn.get", options["challenge"], origin)
        auth_data = hashlib.sha256(self.rp_id.encode()).digest() + bytes([0x05]) + struct.pack(">I", self.counter)
        sig = self.key.sign(auth_data + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64e(self.cred_id), "rawId": b64e(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64e(cd), "authenticatorData": b64e(auth_data), "signature": b64e(sig),
                             "userHandle": None}, "clientExtensionResults": {}}
