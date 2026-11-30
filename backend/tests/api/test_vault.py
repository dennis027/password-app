import uuid

import pytest
from django.db import connection

from denpass_client.client import ApiError
from denpass_crypto import vault as v
from vault.models import Item, Vault

from .conftest import signup

SECRET = "Tr0ub4dor-unique-plaintext-marker"


def test_items_crud_and_server_never_sees_plaintext(alice):
    vid = next(iter(alice.vaults))
    iid = alice.save_item(vid, {"type": "login", "name": "Bank of Examples", "url": "https://bank.example",
                                "username": "alice", "password": SECRET, "tags": ["finance"]})
    with connection.cursor() as cur:
        for table in ("vault_item", "vault_vault", "vault_vaultgrant", "accounts_account", "audit_auditevent"):
            cur.execute(f"SELECT * FROM {table}")
            dump = repr(cur.fetchall())
            assert SECRET not in dump and "Bank of Examples" not in dump and "bank.example" not in dump, table
    alice.save_item(vid, {**alice.items[iid].data, "password": "changed"}, iid)
    alice.sync()
    assert alice.items[iid].data["password"] == "changed" and alice.items[iid].revision == 2


def test_concurrent_edit_conflict(alice):
    vid = next(iter(alice.vaults))
    iid = alice.save_item(vid, {"type": "note", "name": "n"})
    item = alice.items[iid]
    enc = v.encrypt_item(alice.vault_keys[vid], vid, iid, {"name": "stale"}, item_key=item.item_key)
    with pytest.raises(ApiError) as e:
        alice.call("PUT", f"/api/vaults/{vid}/items/{iid}", {"wrapped_item_key": enc.wrapped_item_key,
                                                              "ciphertext": enc.ciphertext, "base_revision": 0})
    assert e.value.status == 409


def test_trash_restore_and_permanent_delete(alice):
    vid = next(iter(alice.vaults))
    iid = alice.save_item(vid, {"type": "note", "name": "n"})
    alice.call("DELETE", f"/api/vaults/{vid}/items/{iid}")
    alice.sync()
    assert alice.items[iid].deleted
    alice.call("POST", f"/api/vaults/{vid}/items/{iid}/restore")
    alice.call("DELETE", f"/api/vaults/{vid}/items/{iid}?permanent=1")
    assert not Item.objects.filter(pk=iid).exists()


def test_server_rejects_non_envelope_ciphertext(alice):
    vid = next(iter(alice.vaults))
    with pytest.raises(ApiError) as e:
        alice.call("PUT", f"/api/vaults/{vid}/items/{uuid.uuid4()}",
                   {"wrapped_item_key": "plaintext!", "ciphertext": "my password is hunter2", "base_revision": 0})
    assert e.value.status == 400


def test_idor_other_users_vaults_are_invisible(alice, bob):
    a_vid = next(iter(alice.vaults))
    iid = alice.save_item(a_vid, {"type": "login", "password": "x"})
    enc = v.encrypt_item(bob.vault_keys[next(iter(bob.vaults))], a_vid, iid, {"evil": True})
    attempts = [
        ("PUT", f"/api/vaults/{a_vid}/items/{iid}", {"wrapped_item_key": enc.wrapped_item_key, "ciphertext": enc.ciphertext, "base_revision": 1}),
        ("PUT", f"/api/vaults/{a_vid}/items/{uuid.uuid4()}", {"wrapped_item_key": enc.wrapped_item_key, "ciphertext": enc.ciphertext, "base_revision": 0}),
        ("DELETE", f"/api/vaults/{a_vid}/items/{iid}", None),
        ("POST", f"/api/vaults/{a_vid}/items/{iid}/restore", None),
        ("GET", f"/api/vaults/{a_vid}/grants", None),
        ("PATCH", f"/api/vaults/{a_vid}", {"name_ciphertext": enc.ciphertext}),
        ("DELETE", f"/api/vaults/{a_vid}", None),
        ("POST", f"/api/vaults/{a_vid}/rotate", {"name_ciphertext": enc.ciphertext, "items": [], "grants": []}),
    ]
    for method, path, body in attempts:
        with pytest.raises(ApiError) as e:
            bob.call(method, path, body)
        assert e.value.status == 404, (method, path, e.value.status)
    # Bob also cannot overwrite Alice's item by reusing its id in his own vault
    b_vid = next(iter(bob.vaults))
    with pytest.raises(ApiError) as e:
        bob.call("PUT", f"/api/vaults/{b_vid}/items/{iid}", {"wrapped_item_key": enc.wrapped_item_key, "ciphertext": enc.ciphertext, "base_revision": 1})
    assert e.value.status == 404
    bob.sync()
    assert iid not in bob.items


def test_shared_vault_roles(alice, bob):
    vid = alice.create_vault("Family")
    alice.save_item(vid, {"type": "wifi", "name": "Home WiFi", "password": "wifi-pass"})
    alice.share_vault(vid, alice.lookup("bob@example.com"), role="read")
    bob.sync()
    shared = next(i for i in bob.items.values() if i.vault_id == vid)
    assert shared.data["password"] == "wifi-pass"
    with pytest.raises(ApiError) as e:
        bob.save_item(vid, {"type": "note"})
    assert e.value.status == 403
    alice.call("DELETE", f"/api/vaults/{vid}/grants/{bob.account.account_id}")
    assert Vault.objects.get(pk=vid).rotation_recommended
    bob.sync()
    assert vid not in bob.vaults


def test_vault_key_rotation_after_unshare(alice, bob):
    vid = alice.create_vault("Team")
    iid = alice.save_item(vid, {"type": "login", "password": "p1"})
    alice.share_vault(vid, alice.lookup("bob@example.com"), role="write")
    alice.call("DELETE", f"/api/vaults/{vid}/grants/{bob.account.account_id}")
    new_vk = v.new_vault_key()
    alice.sync()
    items = []
    for i in alice.items.values():
        if i.vault_id == vid:
            enc = v.encrypt_item(new_vk, vid, i.id, i.data)
            items.append({"id": i.id, "wrapped_item_key": enc.wrapped_item_key, "ciphertext": enc.ciphertext})
    alice.call("POST", f"/api/vaults/{vid}/rotate", {
        "name_ciphertext": v.encrypt_vault_name(new_vk, vid, "Team"), "items": items,
        "grants": [{"account_id": alice.account.account_id, "wrapped_key": v.wrap_vault_key(alice.account, vid, new_vk), "kind": "own"}]})
    alice.sync()
    assert alice.vault_keys[vid] == new_vk and alice.items[iid].data["password"] == "p1"
    assert not Vault.objects.get(pk=vid).rotation_recommended


def test_free_plan_item_limit(alice, settings):
    from orgs.models import Plan

    Plan.objects.filter(code="free").update(limits={"max_items": 2, "attachment_mb": 0})
    vid = next(iter(alice.vaults))
    alice.save_item(vid, {"n": 1})
    alice.save_item(vid, {"n": 2})
    with pytest.raises(ApiError) as e:
        alice.save_item(vid, {"n": 3})
    assert e.value.status == 402


def test_attachments_need_paid_plan_and_roundtrip(alice):
    vid = next(iter(alice.vaults))
    iid = alice.save_item(vid, {"type": "document", "name": "Passport"})
    aid = str(uuid.uuid4())
    wrapped, meta, blob = v.encrypt_attachment(alice.items[iid].item_key, iid, aid, b"%PDF-1.7 secret scan", {"name": "passport.pdf"})
    from denpass_crypto.encoding import b64e

    body = {"id": aid, "wrapped_key": wrapped, "metadata_ciphertext": meta, "data": b64e(blob)}
    with pytest.raises(ApiError) as e:
        alice.call("POST", f"/api/vaults/{vid}/items/{iid}/attachments", body)
    assert e.value.status == 402
    alice.call("POST", "/api/billing/checkout", {"plan": "premium"})  # BILLING_DEV_MODE in dev/test
    alice.call("POST", f"/api/vaults/{vid}/items/{iid}/attachments", body)
    raw = alice.call("GET", f"/api/vaults/{vid}/items/{iid}/attachments/{aid}")
    m, data = v.decrypt_attachment(alice.items[iid].item_key, iid, aid, wrapped, meta, raw)
    assert data == b"%PDF-1.7 secret scan" and m["name"] == "passport.pdf"


def test_export_is_audited(alice):
    alice.call("POST", "/api/vault-export-event", {"format": "encrypted-json", "count": 3})
    from audit.models import AuditEvent

    assert AuditEvent.objects.filter(event_type="vault.exported").exists()
