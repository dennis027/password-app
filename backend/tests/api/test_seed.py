from django.core.management import call_command

from accounts.models import Account
from vault.models import Item


def test_seed_demo_creates_encrypted_data(capsys):
    call_command("seed_demo")
    assert Account.objects.filter(email__endswith="@denpass.local").count() == 4
    assert Item.objects.count() >= 15
    out = capsys.readouterr().out
    assert "Alice-Demo-Passphrase-2026!" in out
    # ciphertext only: no demo plaintext anywhere in the items table
    assert not Item.objects.filter(ciphertext__icontains="password123").exists()
    call_command("seed_demo")  # idempotent without --reset
