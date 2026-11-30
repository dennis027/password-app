"""Reference DenPass client (Python).

Performs all cryptography locally with ``denpass_crypto`` and talks to the server only
through the public HTTP API, exactly as the web client does. Used by the API test
suite (so tests exercise the real zero-knowledge protocol), the demo-data seeder, and
the CLI (``python -m denpass_client``).
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from denpass_crypto import keys, sharing, vault
from denpass_crypto.asymmetric import PublicIdentity
from denpass_crypto.encoding import b64d, b64e
from denpass_crypto.kdf import KdfParams


class ApiError(Exception):
    def __init__(self, status: int, body: dict):
        super().__init__(f"{status}: {body}")
        self.status, self.body = status, body
        self.code = (body or {}).get("error")


class Transport:
    def request(self, method: str, path: str, data=None, headers=None) -> tuple[int, dict | list | bytes | None]:
        raise NotImplementedError


class DjangoTransport(Transport):
    """In-process transport over Django's test client (cookies persist like a browser)."""

    def __init__(self, client=None, host="localhost"):
        from rest_framework.test import APIClient

        self.c = client or APIClient(HTTP_HOST=host)
        self.host = host

    def request(self, method, path, data=None, headers=None):
        extra = {f"HTTP_{k.upper().replace('-', '_')}": v for k, v in (headers or {}).items()}
        fn = getattr(self.c, method.lower())
        resp = fn(path, data=json.dumps(data) if data is not None else None, content_type="application/json", **extra)
        ctype = resp.get("Content-Type", "")
        if resp.status_code == 204:
            return 204, None
        if "json" in ctype:
            return resp.status_code, json.loads(resp.content or b"null")
        return resp.status_code, resp.content


class HttpTransport(Transport):
    """Real HTTP transport (stdlib only) with a cookie jar."""

    def __init__(self, base_url: str):
        import http.cookiejar
        import urllib.request

        self.base = base_url.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, method, path, data=None, headers=None):
        import urllib.error
        import urllib.request

        req = urllib.request.Request(self.base + path, method=method.upper(),
                                     data=json.dumps(data).encode() if data is not None else None,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with self.opener.open(req, timeout=30) as resp:
                body = resp.read()
                status = resp.status
                ctype = resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            body, status, ctype = e.read(), e.code, e.headers.get("Content-Type", "")
        if status == 204:
            return status, None
        return status, json.loads(body or b"null") if "json" in ctype else body


@dataclass
class DecryptedItem:
    id: str
    vault_id: str
    revision: int
    data: dict
    deleted: bool
    item_key: bytes
    raw: dict = field(repr=False)


class DenPassClient:
    def __init__(self, transport: Transport, *, device_name="Python client", kdf_overrides: dict | None = None):
        self.t = transport
        self.device_name = device_name
        self.kdf_overrides = kdf_overrides or {}
        self.device_key = ec.generate_private_key(ec.SECP256R1())
        self.access_token: str | None = None
        self.session_id: str | None = None
        self.account: keys.UnlockedAccount | None = None
        self.profile: dict = {}
        self.email: str | None = None
        self.vault_keys: dict[str, bytes] = {}
        self.vaults: dict[str, dict] = {}
        self.items: dict[str, DecryptedItem] = {}
        self.pending: dict = {}

    # ------------------------------------------------------------------ http
    def call(self, method, path, data=None, *, auth=True, headers=None, expect=(200, 201, 202, 204)):
        h = dict(headers or {})
        if auth and self.access_token:
            h["Authorization"] = f"Bearer {self.access_token}"
        status, body = self.t.request(method, path, data, h)
        if status not in expect:
            raise ApiError(status, body if isinstance(body, dict) else {"raw": str(body)[:200]})
        return body

    @property
    def device_public_key(self) -> str:
        return b64e(self.device_key.public_key().public_bytes(serialization.Encoding.DER,
                                                               serialization.PublicFormat.SubjectPublicKeyInfo))

    def _sign(self, message: str) -> str:
        return b64e(self.device_key.sign(message.encode(), ec.ECDSA(hashes.SHA256())))

    # ------------------------------------------------------------------ registration
    def register(self, email: str, password: str, name: str = "") -> str:
        payload, account, recovery_key = keys.create_account(password, **self.kdf_overrides)
        vid = str(uuid.uuid4())
        vk = vault.new_vault_key()
        body = {
            **payload.to_dict(),
            "email": email,
            "name": name,
            "personal_vault": {"id": vid, "name_ciphertext": vault.encrypt_vault_name(vk, vid, "Personal"),
                               "wrapped_key": vault.wrap_vault_key(account, vid, vk)},
        }
        self.call("POST", "/api/auth/register", body, auth=False)
        return recovery_key

    # ------------------------------------------------------------------ login
    def login(self, email: str, password: str) -> str:
        self.email = email.lower()
        pre = self.call("POST", "/api/auth/prelogin", {"email": email}, auth=False)
        params = KdfParams.from_dict(pre["kdf_params"])  # enforces the client-side floor
        self._secrets = keys.derive_login_secrets(password, params)
        self._password = password
        from denpass_crypto.device import login_message

        body = {"email": email, "auth_key": b64e(self._secrets.auth_key), "challenge": pre["challenge"],
                "device": {"public_key": self.device_public_key, "signature": self._sign(login_message(pre["challenge"], email)),
                           "name": self.device_name, "client_type": "cli", "os": "Linux", "browser": "python"}}
        return self._handle_login(self.call("POST", "/api/auth/login", body, auth=False))

    def _handle_login(self, resp: dict) -> str:
        status = resp["status"]
        if status == "mfa_required":
            self.pending = {"mfa_token": resp["mfa_token"], "methods": resp["methods"]}
        elif status == "device_approval_required":
            self.pending = {"pending_token": resp["pending_token"], "device_id": resp["device_id"]}
        elif status == "ok":
            self._finish(resp)
        return status

    def _finish(self, resp: dict) -> None:
        self.access_token, self.session_id = resp["access_token"], resp["session_id"]
        self.device_id = resp["device_id"]
        self.profile = resp["account"]
        a = resp["account"]
        self.account = keys.unlock(a["account_id"], self._secrets, a["wrapped_account_key"], a["wrapped_identity"],
                                   PublicIdentity.from_dict(a["public_identity"]))
        self.pending = {}

    def mfa_totp(self, code: str) -> str:
        return self._handle_login(self.call("POST", "/api/auth/mfa/totp", {"mfa_token": self.pending["mfa_token"], "code": code}, auth=False))

    def mfa_recovery_code(self, code: str) -> str:
        return self._handle_login(self.call("POST", "/api/auth/mfa/recovery-code", {"mfa_token": self.pending["mfa_token"], "code": code}, auth=False))

    def poll_device(self) -> str:
        resp = self.call("POST", "/api/auth/device-status", {"pending_token": self.pending["pending_token"]}, auth=False)
        return "pending" if resp.get("status") == "pending" else self._handle_login(resp)

    def refresh(self) -> None:
        ts = int(time.time())
        from denpass_crypto.device import refresh_message

        resp = self.call("POST", "/api/auth/refresh", {"session_id": self.session_id, "ts": ts,
                                                        "signature": self._sign(refresh_message(self.session_id, ts))},
                         auth=False, headers={"X-DenPass-Client": "1"})
        self.access_token = resp["access_token"]

    def logout(self) -> None:
        self.call("POST", "/api/auth/logout")
        self.access_token = None

    # ------------------------------------------------------------------ vault
    def sync(self) -> None:
        data = self.call("GET", "/api/sync")
        self.vault_keys, self.vaults, self.items = {}, {}, {}
        for v in data["vaults"]:
            g = v["grant"]
            if g["kind"] == "own":
                vk = vault.unwrap_vault_key(self.account, v["id"], g["wrapped_key"])
            else:
                sender = PublicIdentity.from_dict(g["sealed_by"]["public_identity"])
                vk = vault.accept_vault_key(g["wrapped_key"], v["id"], self.account, sender)
            self.vault_keys[v["id"]] = vk
            self.vaults[v["id"]] = {**v, "name": vault.decrypt_vault_name(vk, v["id"], v["name_ciphertext"])}
        for i in data["items"]:
            vk = self.vault_keys[i["vault_id"]]
            enc = vault.EncryptedItem(i["id"], i["wrapped_item_key"], i["ciphertext"])
            ik = vault.unwrap_item_key(vk, i["vault_id"], enc)
            self.items[i["id"]] = DecryptedItem(i["id"], i["vault_id"], i["revision"], vault.decrypt_item(vk, i["vault_id"], enc),
                                                i["deleted_at"] is not None, ik, i)

    def vault_by_name(self, name: str) -> str:
        return next(vid for vid, v in self.vaults.items() if v["name"] == name)

    def save_item(self, vault_id: str, data: dict, item_id: str | None = None) -> str:
        existing = self.items.get(item_id) if item_id else None
        item_id = item_id or str(uuid.uuid4())
        enc = vault.encrypt_item(self.vault_keys[vault_id], vault_id, item_id, data,
                                 item_key=existing.item_key if existing else None)
        resp = self.call("PUT", f"/api/vaults/{vault_id}/items/{item_id}",
                         {"wrapped_item_key": enc.wrapped_item_key, "ciphertext": enc.ciphertext,
                          "base_revision": existing.revision if existing else 0})
        ik = vault.unwrap_item_key(self.vault_keys[vault_id], vault_id, enc)
        self.items[item_id] = DecryptedItem(item_id, vault_id, resp["revision"], data, False, ik, enc.to_dict())
        return item_id

    def create_vault(self, name: str) -> str:
        vid = str(uuid.uuid4())
        vk = vault.new_vault_key()
        self.call("POST", "/api/vaults", {"id": vid, "name_ciphertext": vault.encrypt_vault_name(vk, vid, name),
                                          "wrapped_key": vault.wrap_vault_key(self.account, vid, vk)})
        self.vault_keys[vid] = vk
        self.vaults[vid] = {"id": vid, "name": name}
        return vid

    def lookup(self, email: str) -> dict:
        return self.call("GET", f"/api/directory?email={email}")

    def share_vault(self, vault_id: str, recipient: dict, role="read") -> None:
        sealed = vault.share_vault_key(self.vault_keys[vault_id], vault_id, self.account.identity, recipient["account_id"],
                                       PublicIdentity.from_dict(recipient["public_identity"]))
        self.call("POST", f"/api/vaults/{vault_id}/grants", {"account_id": recipient["account_id"], "wrapped_key": sealed, "role": role})

    def share_item(self, item_id: str, recipient: dict) -> str:
        it = self.items[item_id]
        sealed = vault.share_item_key(it.item_key, item_id, self.account.identity, recipient["account_id"],
                                      PublicIdentity.from_dict(recipient["public_identity"]))
        return self.call("POST", "/api/shares", {"item_id": item_id, "recipient_id": recipient["account_id"],
                                                 "sealed_item_key": sealed})["id"]

    def received_items(self) -> list[dict]:
        out = []
        for s in self.call("GET", "/api/shares/received"):
            sender = PublicIdentity.from_dict(s["sender"]["public_identity"])
            ik = vault.accept_item_key(s["sealed_item_key"], s["item_id"], self.account, sender)
            i = s["item"]
            out.append(vault.decrypt_item_with_key(ik, i["vault_id"], vault.EncryptedItem(i["id"], i["wrapped_item_key"], i["ciphertext"])))
        return out

    def create_link(self, secret: bytes, password: str | None = None, *, max_views=None, hours=24) -> tuple[str, str]:
        link_id = str(uuid.uuid4())
        record, fragment = sharing.create_link_share(link_id, secret, password)
        d = record.to_server_dict()
        self.call("POST", "/api/links", {"id": link_id, "ciphertext": d["ciphertext"], "access_verifier": d["access_verifier"],
                                         "kdf_params": d["kdf_params"], "expires_in_hours": hours, "max_views": max_views})
        return link_id, fragment

    def open_link(self, link_id: str, fragment: str, password: str | None = None) -> bytes:
        meta = self.call("GET", f"/api/links/{link_id}/meta", auth=False)
        params = KdfParams.from_dict(meta["kdf_params"]) if meta["kdf_params"] else None
        token = sharing.access_token(fragment, password, params)
        resp = self.call("POST", f"/api/links/{link_id}/open", {"access_token": b64e(token)}, auth=False)
        return sharing.open_link_share(link_id, resp["ciphertext"], fragment, password, params)

    def auth_key_b64(self) -> str:
        return b64e(self._secrets.auth_key)
