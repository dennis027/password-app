# DenPass Administrator Guide

There are two kinds of administrator, and **neither can read vault contents**. There is no plaintext on the server to read.

## Organization administrators (owners, admins, managers)

| Role | Can |
|---|---|
| Owner | Everything, including deleting the organization and managing owners |
| Admin | Invite, confirm and remove members; change roles (except owner); set policies; view the dashboard and audit log; delete collections |
| Manager | Create collections; see members |
| Member | Use collections they've been granted |

### Onboarding a member
1. **Members → Invite** with their email and a role.
2. They sign in (or register with that email) and **accept** under *Organizations*.
3. You **confirm** them. Compare the fingerprint shown with the one on *their* Security page, over a channel you trust. Confirming signcrypts the keys of the collections you manage to them. This check is what stops a compromised server from slipping in its own key.

### Offboarding
**Remove** the member. Their grants are deleted at once, and every collection they could open is flagged **"rotate key"**, because they knew its key. Open the collection and choose **Rotate now**: your browser re-encrypts all items under fresh keys and re-shares them to the remaining members, in one atomic operation. Items with attachments must have those removed first.

### Policies (Business and Enterprise)
- **Require two-step verification**: members without MFA can't open organization collections; the dashboard lists them.
- **Disable export**: hides export in members' clients and refuses to log exports. This is client-enforced; a modified client could still export data the member can decrypt.
- **Minimum generated password length** and **maximum vault timeout**.

### Security dashboard and audit
Shows MFA adoption, members' aggregate password health (counts only), failed and high-risk sign-ins, and collections needing rotation. The audit log covers organization events; Enterprise can export it as CSV.

## Platform administrators (`is_staff`)
The **Admin console** requires a session that completed two-step verification. It shows:
- **Overview**: users, sessions, devices, authentication failures, lockouts, high-risk sign-ins, storage, subscriptions, API request rates, and Postgres/Redis/Celery health.
- **Users**: search; disable or enable; end all sessions. Each action needs your master password and is audited.
- **Security incidents**: every warning and critical audit event (brute force, token replay, suspicious logins, account recoveries and resets…).
- **Audit integrity**: recomputes the hash chain and verifies the signed checkpoints. A failure means someone edited the database directly. Treat it as an incident.

### Incident response notes
- **Suspected account takeover:** disable the user (which ends sessions), then contact them through a verified channel. Ask them to rotate keys (*Security → Rotate encryption keys*) once they're back in.
- **Suspected server compromise:** vault data stays encrypted, but the attacker could serve malicious JavaScript. Rebuild from known-good images, rotate `DJANGO_SECRET_KEY`, `DENPASS_FIELD_KEY` and `DENPASS_AUDIT_SIGNING_SEED`, verify the audit chain, and advise users with weak master passwords to change them.
