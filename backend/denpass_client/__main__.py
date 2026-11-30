"""Minimal DenPass CLI (all decryption local).

    python -m denpass_client --server http://localhost:8000 --email alice@denpass.local ls
    python -m denpass_client ... get GitHub
    python -m denpass_client generate --length 24
"""

import argparse
import getpass
import os
import sys


def main(argv=None):
    ap = argparse.ArgumentParser(prog="denpass")
    ap.add_argument("--server", default=os.environ.get("DENPASS_SERVER", "http://localhost:8000"))
    ap.add_argument("--email", default=os.environ.get("DENPASS_EMAIL"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ls")
    g = sub.add_parser("get")
    g.add_argument("name")
    gen = sub.add_parser("generate")
    gen.add_argument("--length", type=int, default=24)
    gen.add_argument("--passphrase", action="store_true")
    args = ap.parse_args(argv)

    if args.cmd == "generate":
        from denpass_crypto.generator import PasswordPolicy, generate_passphrase, generate_password

        out = generate_passphrase() if args.passphrase else generate_password(PasswordPolicy(length=args.length))
        print(out.value)
        print(f"~{out.entropy_bits:.0f} bits", file=sys.stderr)
        return 0

    from denpass_client.client import DenPassClient, HttpTransport

    c = DenPassClient(HttpTransport(args.server), device_name="denpass CLI")
    status = c.login(args.email, getpass.getpass("Master password: "))
    if status == "mfa_required":
        status = c.mfa_totp(input("Authenticator code: "))
    if status == "device_approval_required":
        print("Approve this device from a trusted device or via email, then press Enter.", file=sys.stderr)
        input()
        status = c.poll_device()
    if status != "ok":
        print(f"login incomplete: {status}", file=sys.stderr)
        return 1
    c.sync()
    if args.cmd == "ls":
        for i in sorted(c.items.values(), key=lambda x: x.data.get("name", "")):
            if not i.deleted:
                print(f"{i.data.get('type', '?'):9} {i.data.get('name', '')}  [{c.vaults[i.vault_id]['name']}]")
    elif args.cmd == "get":
        hit = [i for i in c.items.values() if i.data.get("name", "").lower() == args.name.lower() and not i.deleted]
        if not hit:
            return 1
        for k, val in hit[0].data.items():
            print(f"{k}: {val}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
