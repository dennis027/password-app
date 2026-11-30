"""Create demonstration accounts and realistic, *genuinely encrypted* demo data.

Everything goes through the public API via the reference client, so the stored data is
indistinguishable from what the web app produces. Demo credentials are printed once.

    docker compose exec backend python manage.py seed_demo
"""

import uuid

import pyotp
from django.core.management.base import BaseCommand
from django.db import transaction
from rest_framework.test import APIClient

from accounts.models import Account
from denpass_client.client import DenPassClient, DjangoTransport
from denpass_crypto import vault as v
from denpass_crypto.asymmetric import PublicIdentity

DEMO = {
    "admin": ("admin@denpass.local", "Admin-Demo-Passphrase-2026!", "Platform Admin"),
    "alice": ("alice@denpass.local", "Alice-Demo-Passphrase-2026!", "Alice Mwangi"),
    "bob": ("bob@denpass.local", "Bob-Demo-Passphrase-2026!", "Bob Otieno"),
    "carol": ("carol@denpass.local", "Carol-Demo-Passphrase-2026!", "Carol Wanjiru"),
}

ITEMS = [
    {"type": "login", "name": "GitHub", "username": "alice-dev", "password": "gH!9vQ2#mZp7$Lw4", "urls": ["https://github.com"],
     "totp": "JBSWY3DPEHPK3PXP", "tags": ["work", "dev"], "favorite": True},
    {"type": "login", "name": "Example Bank", "username": "alice.m", "password": "password123", "urls": ["https://bank.example"],
     "tags": ["finance"]},
    {"type": "login", "name": "Old Forum", "username": "alice", "password": "password123", "urls": ["https://forum.example"],
     "notes": "Reused password: the health dashboard should flag this."},
    {"type": "login", "name": "Email (Proton)", "username": "alice@proton.example", "password": "correct-horse-battery-staple-42",
     "urls": ["https://mail.proton.me"], "favorite": True},
    {"type": "card", "name": "Visa Debit", "cardholder": "Alice Mwangi", "number": "4111111111111111", "brand": "Visa",
     "exp_month": "08", "exp_year": "2029", "cvv": "123"},
    {"type": "bank", "name": "Savings account", "bank_name": "Example Bank", "account_number": "0123456789", "iban": "GB33BUKB20201555555555",
     "swift": "BUKBGB22", "pin": "4321"},
    {"type": "wifi", "name": "Home Wi-Fi", "ssid": "Mwangi-5G", "password": "Sunset-Laptop-Garden-77", "security": "WPA3"},
    {"type": "ssh", "name": "Prod bastion", "host": "bastion.example.com", "username": "deploy",
     "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n(demo key material)\n-----END OPENSSH PRIVATE KEY-----"},
    {"type": "api_key", "name": "Stripe test key", "service": "Stripe", "key_id": "pk_test_demo", "secret": "sk_test_demo_51Hx"},
    {"type": "license", "name": "JetBrains All Products", "product": "JetBrains", "license_key": "DEMO-ABCD-EFGH-IJKL", "registered_to": "Alice Mwangi"},
    {"type": "identity", "name": "Passport", "first_name": "Alice", "last_name": "Mwangi", "passport": "A1234567", "country": "KE"},
    {"type": "note", "name": "Recovery plan", "notes": "Recovery key is in the fire safe. Emergency contact: Bob."},
]


class Command(BaseCommand):
    help = "Seed demo accounts and encrypted demo data"

    def add_arguments(self, parser):
        parser.add_argument("--reset", action="store_true", help="delete existing demo accounts first")

    def client(self, name):
        return DenPassClient(DjangoTransport(APIClient(HTTP_HOST="localhost", REMOTE_ADDR="127.0.0.1")), device_name=f"Seeder ({name})")

    def signup(self, key):
        email, pw, name = DEMO[key]
        c = self.client(key)
        c.recovery_key = c.register(email, pw, name)
        Account.objects.filter(email=email).update(email_verified=True)
        assert c.login(email, pw) == "ok"
        c.sync()
        return c

    def handle(self, *args, reset=False, **kw):
        emails = [e for e, _, _ in DEMO.values()]
        if Account.objects.filter(email__in=emails).exists():
            if not reset:
                self.stdout.write("Demo accounts already exist (use --reset).")
                return
            from orgs.models import Organization

            Organization.objects.filter(created_by__email__in=emails).delete()
            Account.objects.filter(email__in=emails).delete()

        clients = {k: self.signup(k) for k in DEMO}
        alice, bob, carol, admin = clients["alice"], clients["bob"], clients["carol"], clients["admin"]

        # Admin: staff + TOTP (admin console requires an MFA session)
        Account.objects.filter(email=DEMO["admin"][0]).update(is_staff=True)
        setup = admin.call("POST", "/api/account/mfa/totp/setup", {"auth_key": admin.auth_key_b64()})
        admin.call("POST", "/api/account/mfa/totp/enable", {"code": pyotp.TOTP(setup["secret"]).now()})

        # Alice: premium, personal items, a second vault, a link share
        alice.call("POST", "/api/billing/checkout", {"plan": "premium"})
        personal = alice.vault_by_name("Personal")
        for item in ITEMS:
            alice.save_item(personal, item)
        travel = alice.create_vault("Travel")
        alice.save_item(travel, {"type": "login", "name": "Airline", "username": "alice", "password": "Fly-Away-Home-2026", "urls": ["https://airline.example"]})
        alice.create_link(b"Guest Wi-Fi: Mwangi-Guest / Coffee-Table-Lamp-19", max_views=5, hours=72)

        # Item share Alice -> Bob
        wifi = next(i for i in alice.items.values() if i.data.get("type") == "wifi")
        alice.share_item(wifi.id, alice.lookup(DEMO["bob"][0]))

        # Organization: Acme Security (business) with Bob as member, Carol invited
        cid, ck = str(uuid.uuid4()), v.new_vault_key()
        sealed = v.share_vault_key(ck, cid, alice.account.identity, alice.account.account_id, alice.account.public)
        org = alice.call("POST", "/api/orgs", {"name": "Acme Security", "kind": "business", "collection_id": cid,
                                                "collection_name_ciphertext": v.encrypt_vault_name(ck, cid, "Engineering"),
                                                "collection_wrapped_key": sealed})["id"]
        alice.call("PATCH", f"/api/orgs/{org}", {"policies": {"require_mfa": False, "min_generated_length": 16}})
        alice.sync()
        for it in [{"type": "login", "name": "AWS root", "username": "ops@acme.example", "password": "Acme-AWS-Root-Use-Hardware-Key!", "urls": ["https://aws.amazon.com"]},
                   {"type": "api_key", "name": "PagerDuty", "service": "PagerDuty", "secret": "pd_demo_token"}]:
            alice.save_item(cid, it)
        mid = alice.call("POST", f"/api/orgs/{org}/invite", {"email": DEMO["bob"][0], "role": "manager"})["id"]
        bob.call("POST", f"/api/orgs/{org}/accept")
        m = next(x for x in alice.call("GET", f"/api/orgs/{org}")["members"] if x["id"] == mid)
        alice.call("POST", f"/api/orgs/{org}/members/{mid}/confirm", {"grants": [{"vault_id": cid, "role": "write",
            "wrapped_key": v.share_vault_key(ck, cid, alice.account.identity, m["public"]["account_id"],
                                             PublicIdentity.from_dict(m["public"]["public_identity"]))}]})
        alice.call("POST", f"/api/orgs/{org}/invite", {"email": DEMO["carol"][0], "role": "member"})

        # Bob: a few items; Carol: a weak vault
        bob_v = bob.vault_by_name("Personal")
        bob.save_item(bob_v, {"type": "login", "name": "Twitter/X", "username": "bob", "password": "Bob-Very-Long-Unique-Password-1"})
        carol.save_item(carol.vault_by_name("Personal"), {"type": "login", "name": "Shop", "username": "carol", "password": "qwerty"})

        self.stdout.write(self.style.SUCCESS("\nDemo data created. Accounts (demo only, never use in production):\n"))
        for key, (email, pw, _) in DEMO.items():
            self.stdout.write(f"  {key:6} {email:24} {pw}")
        self.stdout.write(f"\n  admin TOTP secret: {setup['secret']}  (add to an authenticator app; admin console needs MFA)")
        self.stdout.write(f"  alice recovery key: {alice.recovery_key}\n")
        self.stdout.write("New browsers count as new devices: approve them via Mailpit (http://localhost:8025) or a trusted device.")
