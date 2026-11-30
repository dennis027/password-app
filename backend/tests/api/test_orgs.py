import uuid

import pyotp
import pytest

from denpass_client.client import ApiError
from denpass_crypto import vault as v
from denpass_crypto.asymmetric import PublicIdentity
from vault.models import Vault

from .conftest import signup


def make_org(owner, kind="business", name="Acme"):
    cid = str(uuid.uuid4())
    ck = v.new_vault_key()
    sealed = v.share_vault_key(ck, cid, owner.account.identity, owner.account.account_id, owner.account.public)
    org_id = owner.call("POST", "/api/orgs", {"name": name, "kind": kind, "collection_id": cid,
                                              "collection_name_ciphertext": v.encrypt_vault_name(ck, cid, "Shared"),
                                              "collection_wrapped_key": sealed})["id"]
    if kind != "family":
        owner.call("PATCH", f"/api/orgs/{org_id}", {"policies": {"require_mfa": False}})
    owner.sync()
    return org_id, cid


def onboard(owner, org_id, cid, member, email, role="member"):
    mid = owner.call("POST", f"/api/orgs/{org_id}/invite", {"email": email, "role": role})["id"]
    accepted = member.call("POST", f"/api/orgs/{org_id}/accept")
    detail = owner.call("GET", f"/api/orgs/{org_id}")
    m = next(x for x in detail["members"] if x["id"] == mid)
    assert m["public"]["fingerprint"] == accepted["fingerprint"]  # out-of-band comparison
    pub = PublicIdentity.from_dict(m["public"]["public_identity"])
    sealed = v.share_vault_key(owner.vault_keys[cid], cid, owner.account.identity, m["public"]["account_id"], pub)
    owner.call("POST", f"/api/orgs/{org_id}/members/{mid}/confirm", {"grants": [{"vault_id": cid, "wrapped_key": sealed, "role": "write"}]})
    member.sync()
    return mid


def test_org_onboarding_with_key_exchange(alice, bob):
    org_id, cid = make_org(alice)
    alice.save_item(cid, {"type": "api_key", "name": "Stripe", "secret": "sk_live_x"})
    onboard(alice, org_id, cid, bob, "bob@example.com")
    assert any(i.data.get("secret") == "sk_live_x" for i in bob.items.values())


def test_accepted_but_unconfirmed_member_sees_nothing(alice, bob):
    org_id, cid = make_org(alice)
    alice.call("POST", f"/api/orgs/{org_id}/invite", {"email": "bob@example.com"})
    bob.call("POST", f"/api/orgs/{org_id}/accept")
    bob.sync()
    assert cid not in bob.vaults
    with pytest.raises(ApiError) as e:
        bob.call("GET", f"/api/orgs/{org_id}/dashboard")
    assert e.value.status == 404


def test_rbac_member_cannot_administer(alice, bob):
    org_id, cid = make_org(alice)
    onboard(alice, org_id, cid, bob, "bob@example.com")
    for method, path, body in [("POST", f"/api/orgs/{org_id}/invite", {"email": "c@example.com"}),
                               ("PATCH", f"/api/orgs/{org_id}", {"policies": {"require_mfa": True}}),
                               ("GET", f"/api/orgs/{org_id}/dashboard", None),
                               ("GET", f"/api/orgs/{org_id}/audit", None)]:
        with pytest.raises(ApiError) as e:
            bob.call(method, path, body)
        assert e.value.status == 403


def test_tenant_isolation_between_orgs(alice, bob):
    a_org, a_cid = make_org(alice, name="A Corp")
    b_org, b_cid = make_org(bob, name="B Corp")
    for path in (f"/api/orgs/{a_org}", f"/api/orgs/{a_org}/dashboard", f"/api/orgs/{a_org}/audit"):
        with pytest.raises(ApiError) as e:
            bob.call("GET", path)
        assert e.value.status == 404
    with pytest.raises(ApiError) as e:
        bob.call("POST", f"/api/orgs/{a_org}/collections", {"id": str(uuid.uuid4()), "name_ciphertext": "x", "grants": []})
    assert e.value.status in (400, 404)
    bob.sync()
    assert a_cid not in bob.vaults


def test_require_mfa_policy_blocks_org_vaults(alice, bob):
    org_id, cid = make_org(alice)
    onboard(alice, org_id, cid, bob, "bob@example.com")
    alice.call("PATCH", f"/api/orgs/{org_id}", {"policies": {"require_mfa": True}})
    data = bob.call("GET", "/api/sync")
    blocked = next(x for x in data["vaults"] if x["id"] == cid)
    assert blocked["blocked"] == "org_policy_mfa"
    assert not any(i["vault_id"] == cid for i in data["items"])
    with pytest.raises(ApiError) as e:
        bob.save_item(cid, {"x": 1})
    assert e.value.code == "org_policy_mfa"
    setup = bob.call("POST", "/api/account/mfa/totp/setup", {"auth_key": bob.auth_key_b64()})
    bob.call("POST", "/api/account/mfa/totp/enable", {"code": pyotp.TOTP(setup["secret"]).now()})
    bob.sync()
    assert cid in bob.vaults


def test_offboarding_revokes_access_and_flags_rotation(alice, bob):
    org_id, cid = make_org(alice)
    mid = onboard(alice, org_id, cid, bob, "bob@example.com")
    resp = alice.call("DELETE", f"/api/orgs/{org_id}/members/{mid}")
    assert resp["collections_needing_rotation"] == [cid]
    assert Vault.objects.get(pk=cid).rotation_recommended
    bob.sync()
    assert cid not in bob.vaults


def test_cannot_remove_last_owner(alice):
    org_id, _ = make_org(alice)
    me = next(m for m in alice.call("GET", f"/api/orgs/{org_id}")["members"] if m["role"] == "owner")
    with pytest.raises(ApiError) as e:
        alice.call("DELETE", f"/api/orgs/{org_id}/members/{me['id']}")
    assert e.value.status == 409


def test_family_plan_member_limit(alice):
    org_id, _ = make_org(alice, kind="family")
    for n in range(5):
        alice.call("POST", f"/api/orgs/{org_id}/invite", {"email": f"kid{n}@example.com"})
    with pytest.raises(ApiError) as e:
        alice.call("POST", f"/api/orgs/{org_id}/invite", {"email": "kid9@example.com"})
    assert e.value.status == 402


def test_org_dashboard_and_audit(alice, bob):
    org_id, cid = make_org(alice)
    onboard(alice, org_id, cid, bob, "bob@example.com")
    bob.call("POST", "/api/account/health-report", {"score": 70, "total": 10, "weak": 2, "reused": 1, "breached": 0, "old": 3})
    dash = alice.call("GET", f"/api/orgs/{org_id}/dashboard")
    assert dash["members"]["confirmed"] == 2 and dash["health"]["reporting"] == 1
    events = alice.call("GET", f"/api/orgs/{org_id}/audit")
    assert {"org.created", "org.member_invited", "org.member_confirmed"} <= {e["type"] for e in events}
