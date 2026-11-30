# DenPass User Guide

## The one thing to know
Your **master password** is never sent to DenPass. It derives the keys that decrypt your vault, on your device. We can't reset it. If you lose it, only your **recovery key** (shown once at sign-up) can get you back in.

## Getting started
1. **Create an account.** Choose a long master password (a passphrase of 4 or more random words works well); the strength meter must reach "Strong". Save the recovery key it shows you, offline.
2. **Verify your email** using the link we send.
3. **Sign in.** Key derivation takes about a second on purpose, which makes guessing attacks expensive.

## New devices
Every new browser or computer is a *new device*. After your password (and second factor), it waits for approval:
- approve it from a device you're already signed in on (a banner appears instantly), or
- click the link in the email we send (valid for 15 minutes).

**Devices** shows every device, its sessions, IPs, and sign-in history with risk factors. If a device is lost, **Revoke** it: it's signed out immediately and can never sign in again.

## Your vault
- **Item types:** logins (with a live 2FA code if you add the authenticator key), payment cards, bank accounts, email accounts, identities, secure notes, Wi-Fi, SSH keys, API keys/tokens, software licences, and documents with encrypted file attachments (paid plans).
- Organize with **vaults**, **folders**, **tags** and **favorites**. Deleted items go to **Trash** first.
- **Search** runs locally on decrypted data; nothing you type is sent to the server.
- **Copy** buttons clear the clipboard after 30 seconds (configurable; browsers only allow this while DenPass has focus).
- **Password history** keeps your last 20 passwords per item.
- **Auto-lock:** after inactivity (default 15 minutes) or when you switch tabs (optional). Locking wipes keys from memory; unlock with your master password. If you're offline, you can still unlock and read a cached, encrypted copy.

## Password health
**Password health** finds weak, reused, old, and breached passwords. Breach checks use k-anonymity: only the first 5 characters of a hash leave your device. You can turn breach checks off in Settings.

## Sharing
- **Share an item** with another DenPass user: look them up, **compare fingerprints** with them over a call or chat, then share. Their fingerprint is on their *Security* page.
- **Share a vault** the same way, choosing view, edit, or manage access.
- **Secure links** for anyone: the key is in the part of the link after `#`, which never reaches our server. Add a password (send it separately), an expiry, and a view limit.
- **Emergency access:** name a trusted contact. They can request read-only access; if you don't reject it within the waiting period, they get it.

Revoking a share stops future access but can't erase what the other person already saw. Change the secret if that matters.

## Two-step verification
In **Security**: add a **passkey/security key** (best: it can't be phished) and/or an **authenticator app**. Save the 10 recovery codes it gives you.

## Lost your master password?
- **Have your recovery key?** Use *Forgot master password?* on the sign-in page. Your data is preserved, and you get a new recovery key.
- **No recovery key?** *Reset account* deletes all vault data and starts over. There is no other way, by design.

## Import / export
**Settings → Import** accepts DenPass encrypted exports, Bitwarden JSON (unencrypted), and CSV from most password managers and browsers. **Export** defaults to an encrypted file protected by an export password of your choice. Plaintext export is possible but dangerous, and your organization may disable it.
