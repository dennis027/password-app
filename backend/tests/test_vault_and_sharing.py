import pytest

from denpass_crypto import sharing, vault
from denpass_crypto.asymmetric import Identity, PublicIdentity, open_from, seal_for
from denpass_crypto.encoding import b64d, b64e, encode_context
from denpass_crypto.errors import DecryptionError, MalformedInput, SignatureError

ITEM = {"type": "login", "name": "Bank", "url": "https://bank.example", "username": "alice", "password": "hunter2!"}


def test_item_roundtrip(alice):
    _, account, _ = alice
    vk = vault.new_vault_key()
    wrapped = vault.wrap_vault_key(account, "v1", vk)
    enc = vault.encrypt_item(vault.unwrap_vault_key(account, "v1", wrapped), "v1", "i1", ITEM)
    assert vault.decrypt_item(vk, "v1", enc) == ITEM


def test_no_metadata_leaks_into_ciphertext(alice):
    enc = vault.encrypt_item(vault.new_vault_key(), "v1", "i1", ITEM)
    blob = repr(enc.to_dict())
    for value in ITEM.values():
        assert value not in blob


def test_item_swap_between_slots_rejected():
    vk = vault.new_vault_key()
    a = vault.encrypt_item(vk, "v1", "i1", ITEM)
    b = vault.encrypt_item(vk, "v1", "i2", {**ITEM, "password": "other"})
    with pytest.raises(DecryptionError):  # ciphertext of i1 served as i2
        vault.decrypt_item(vk, "v1", vault.EncryptedItem("i2", b.wrapped_item_key, a.ciphertext))
    with pytest.raises(DecryptionError):  # item-key of i1 served as i2
        vault.decrypt_item(vk, "v1", vault.EncryptedItem("i2", a.wrapped_item_key, b.ciphertext))
    with pytest.raises(DecryptionError):  # same item replayed into another vault
        vault.decrypt_item(vk, "v2", a)


def test_padding_buckets_ciphertext_lengths():
    """Padding to 128-byte blocks means 40 different password lengths collapse into
    at most 2 observable ciphertext sizes (exact length is never revealed)."""
    from denpass_crypto import aead
    from denpass_crypto.encoding import b64d

    vk = vault.new_vault_key()
    sizes = set()
    for n in range(1, 41):
        ct = b64d(vault.encrypt_item(vk, "v", "i", {**ITEM, "password": "a" * n}).ciphertext)
        body = len(ct) - 4 - aead.NONCE_BYTES - aead.TAG_BYTES
        assert body % vault.PAD_BLOCK == 0
        sizes.add(len(ct))
    assert len(sizes) <= 2


def test_edit_reuses_item_key():
    vk = vault.new_vault_key()
    first = vault.encrypt_item(vk, "v", "i", ITEM)
    ik = vault.unwrap_item_key(vk, "v", first)
    edited = vault.encrypt_item(vk, "v", "i", {**ITEM, "password": "new"}, item_key=ik)
    assert vault.unwrap_item_key(vk, "v", edited) == ik
    assert vault.decrypt_item(vk, "v", edited)["password"] == "new"


def test_move_item():
    src, dst = vault.new_vault_key(), vault.new_vault_key()
    moved = vault.move_item(vault.encrypt_item(src, "a", "i", ITEM), src, "a", dst, "b")
    assert vault.decrypt_item(dst, "b", moved) == ITEM


def test_vault_key_sharing_between_accounts(alice, bob):
    _, a, _ = alice
    _, b, _ = bob
    vk = vault.new_vault_key()
    sealed = vault.share_vault_key(vk, "team-1", a.identity, b.account_id, b.public)
    assert vault.accept_vault_key(sealed, "team-1", b, a.public) == vk


def test_shared_key_from_impostor_rejected(alice, bob):
    """The server cannot inject its own vault key while pretending it came from Alice."""
    _, a, _ = alice
    _, b, _ = bob
    mallory = Identity.generate()
    sealed = vault.share_vault_key(vault.new_vault_key(), "team-1", mallory, b.account_id, b.public)
    with pytest.raises(SignatureError):
        vault.accept_vault_key(sealed, "team-1", b, a.public)


def test_shared_key_for_other_recipient_or_vault_rejected(alice, bob):
    _, a, _ = alice
    _, b, _ = bob
    sealed = vault.share_vault_key(vault.new_vault_key(), "team-1", a.identity, b.account_id, b.public)
    with pytest.raises((SignatureError, DecryptionError)):
        vault.accept_vault_key(sealed, "team-2", b, a.public)
    with pytest.raises((SignatureError, DecryptionError)):
        vault.accept_vault_key(sealed, "team-1", a, a.public)


def test_seal_signature_tamper():
    s, r = Identity.generate(), Identity.generate()
    env = bytearray(b64d(seal_for(b"k", r.public, s, b"ctx")))
    env[-1] ^= 1
    with pytest.raises(SignatureError):
        open_from(b64e(bytes(env)), r, s.public, b"ctx")


def test_low_order_public_key_rejected():
    s = Identity.generate()
    bad = PublicIdentity(bytes(32), bytes(s.signing_sk.verify_key))  # all-zero point
    with pytest.raises(DecryptionError):
        seal_for(b"k", bad, s, b"ctx")


def test_fingerprint_format():
    ident = Identity.generate().public
    fp = ident.fingerprint()
    assert len(fp.split()) == 10 and fp == ident.fingerprint()
    assert fp != Identity.generate().public.fingerprint()


@pytest.mark.parametrize("password", [None, "out-of-band share password"])
def test_link_share_roundtrip(password, monkeypatch):
    from denpass_crypto import kdf

    monkeypatch.setattr(kdf, "DEFAULT_MEMORY_KIB", kdf.MIN_MEMORY_KIB)
    record, fragment = sharing.create_link_share("s1", b"wifi: hunter2", password)
    server = record.to_server_dict()
    assert fragment not in repr(server)
    params = kdf.KdfParams.from_dict(server["kdf_params"]) if server["kdf_params"] else None
    token = sharing.access_token(fragment, password, params)
    assert sharing.server_check_access(record.access_verifier, token)
    assert sharing.open_link_share("s1", record.ciphertext, fragment, password, params) == b"wifi: hunter2"


def test_link_share_wrong_password_or_id(monkeypatch):
    from denpass_crypto import kdf

    record, fragment = sharing.create_link_share("s1", b"x", "the right share password")
    params = record.kdf_params
    bad_token = sharing.access_token(fragment, "the wrong share password", params)
    assert not sharing.server_check_access(record.access_verifier, bad_token)
    with pytest.raises(DecryptionError):
        sharing.open_link_share("s1", record.ciphertext, fragment, "the wrong share password", params)
    with pytest.raises(DecryptionError):
        sharing.open_link_share("s2", record.ciphertext, fragment, "the right share password", params)
    with pytest.raises(MalformedInput):
        sharing.open_link_share("s1", record.ciphertext, fragment, "the right share password", None)
