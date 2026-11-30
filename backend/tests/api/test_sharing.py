from datetime import timedelta

import pytest
from django.utils import timezone

from denpass_client.client import ApiError
from denpass_crypto import keys
from denpass_crypto import vault as v
from denpass_crypto.asymmetric import PublicIdentity
from sharing.models import EmergencyAccess, LinkShare

from .conftest import signup


def test_item_share_and_revoke(alice, bob):
    vid = next(iter(alice.vaults))
    iid = alice.save_item(vid, {"type": "login", "name": "Netflix", "password": "n3tfl1x"})
    sid = alice.share_item(iid, alice.lookup("bob@example.com"))
    assert bob.received_items()[0]["password"] == "n3tfl1x"
    # edits propagate (item key is reused)
    alice.save_item(vid, {**alice.items[iid].data, "password": "rotated"}, iid)
    assert bob.received_items()[0]["password"] == "rotated"
    alice.call("POST", f"/api/shares/{sid}/revoke")
    assert bob.received_items() == []


def test_server_substituted_recipient_key_is_detectable(alice, bob):
    info = alice.lookup("bob@example.com")
    assert info["fingerprint"] == bob.account.public.fingerprint()


@pytest.mark.parametrize("password", [None, "share-password-123"])
def test_link_share(alice, password):
    link_id, frag = alice.create_link(b"guest wifi: hunter2", password, max_views=2)
    stranger = signup("x@example.com", login=False)
    assert stranger.open_link(link_id, frag, password) == b"guest wifi: hunter2"
    assert frag not in repr(list(LinkShare.objects.values()))


def test_one_time_link_dies_after_view(alice):
    link_id, frag = alice.create_link(b"otp", max_views=1)
    alice.open_link(link_id, frag)
    with pytest.raises(ApiError) as e:
        alice.open_link(link_id, frag)
    assert e.value.status == 404


def test_link_password_guessing_is_capped(alice):
    link_id, frag = alice.create_link(b"x", "right password here")
    for _ in range(10):
        with pytest.raises(ApiError):
            alice.open_link(link_id, frag, "wrong password guess")
    with pytest.raises(ApiError) as e:
        alice.open_link(link_id, frag, "right password here")
    assert e.value.status == 404  # destroyed after 10 failures


def test_expired_link(alice):
    link_id, frag = alice.create_link(b"x")
    LinkShare.objects.filter(pk=link_id).update(expires_at=timezone.now() - timedelta(seconds=1))
    with pytest.raises(ApiError):
        alice.open_link(link_id, frag)


def test_emergency_access_full_flow(alice, bob):
    vid = next(iter(alice.vaults))
    alice.save_item(vid, {"type": "note", "name": "Will", "notes": "safe deposit box 42"})
    with pytest.raises(ApiError) as e:
        alice.call("POST", "/api/emergency", {"email": "bob@example.com", "wait_days": 2})
    assert e.value.status == 402
    alice.call("POST", "/api/billing/checkout", {"plan": "premium"})
    ea = alice.call("POST", "/api/emergency", {"email": "bob@example.com", "wait_days": 2})
    bob.call("POST", f"/api/emergency/{ea['id']}/accept")
    grantee = next(g for g in alice.call("GET", "/api/emergency")["granted"] if g["id"] == ea["id"])["other"]
    sealed = v.seal_emergency_key(alice.account, grantee["account_id"], PublicIdentity.from_dict(grantee["public_identity"]))
    alice.call("POST", f"/api/emergency/{ea['id']}/confirm", {"sealed_account_key": sealed})
    with pytest.raises(ApiError):
        bob.call("GET", f"/api/emergency/{ea['id']}/vault")  # not yet requested/approved
    bob.call("POST", f"/api/emergency/{ea['id']}/request")
    with pytest.raises(ApiError):
        bob.call("GET", f"/api/emergency/{ea['id']}/vault")  # waiting period
    EmergencyAccess.objects.filter(pk=ea["id"]).update(requested_at=timezone.now() - timedelta(days=3))
    data = bob.call("GET", f"/api/emergency/{ea['id']}/vault")
    grantor = PublicIdentity.from_dict(data["grantor"]["public_identity"])
    account_key = v.open_emergency_key(data["sealed_account_key"], data["grantor"]["account_id"], bob.account, grantor)
    grantor_acct = keys.UnlockedAccount(data["grantor"]["account_id"], account_key, None)
    vkeys = {x["id"]: v.unwrap_vault_key(grantor_acct, x["id"], x["wrapped_key"]) for x in data["vaults"]}
    notes = [v.decrypt_item(vkeys[i["vault_id"]], i["vault_id"], v.EncryptedItem(i["id"], i["wrapped_item_key"], i["ciphertext"]))
             for i in data["items"]]
    assert notes[0]["notes"] == "safe deposit box 42"


def test_emergency_grantor_can_reject(alice, bob):
    alice.call("POST", "/api/billing/checkout", {"plan": "premium"})
    ea = alice.call("POST", "/api/emergency", {"email": "bob@example.com", "wait_days": 1})
    bob.call("POST", f"/api/emergency/{ea['id']}/accept")
    other = alice.call("GET", "/api/emergency")["granted"][0]["other"]
    alice.call("POST", f"/api/emergency/{ea['id']}/confirm", {"sealed_account_key": v.seal_emergency_key(
        alice.account, other["account_id"], PublicIdentity.from_dict(other["public_identity"]))})
    bob.call("POST", f"/api/emergency/{ea['id']}/request")
    alice.call("POST", f"/api/emergency/{ea['id']}/reject")
    EmergencyAccess.objects.filter(pk=ea["id"]).update(requested_at=timezone.now() - timedelta(days=30))
    with pytest.raises(ApiError):
        bob.call("GET", f"/api/emergency/{ea['id']}/vault")
