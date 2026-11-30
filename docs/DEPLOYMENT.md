# Deployment Guide

## Development (everything in Docker)

```bash
./scripts/init-env.sh                # writes .env with fresh random secrets (gitignored, chmod 600)
docker compose up -d                 # db, redis, mailpit, backend (auto-migrates), worker, beat, frontend
docker compose exec backend python manage.py seed_demo     # demo accounts + encrypted demo data
```

| URL | What |
|---|---|
| http://localhost:5173 | Web app (Vite; proxies `/api` and `/ws` to the backend) |
| http://localhost:5173/api/docs | Swagger UI |
| http://localhost:8025 | Mailpit: verification, device-approval and alert emails |

Tests: `docker compose --profile test run --rm tests` (backend, real Postgres and Redis) and `docker compose --profile test run --rm frontend-tests`.
Security scanners: `./scripts/security-scan.sh` (Bandit, pip-audit, npm audit, gitleaks, Trivy; all in containers).

> WebAuthn requires a secure context. `http://localhost` qualifies, while plain-HTTP LAN IPs do not, so use TLS for anything that isn't localhost.

## Production

### 1. Secrets
Create `.env.prod` from `.env.example`. Generate each secret with `head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '='`. The app **refuses to start** if a secret is missing or too short.

| Secret | Purpose | Rotation impact |
|---|---|---|
| `DJANGO_SECRET_KEY` | Django internals | Low |
| `DENPASS_PEPPER` | HMAC key for login and recovery verifiers, decoy salts | **Rotating it invalidates every login verifier**; plan a re-enrolment or a dual-pepper migration |
| `DENPASS_FIELD_KEY` | Encrypts TOTP seeds at rest | Requires re-encrypting the seeds |
| `DENPASS_AUDIT_SIGNING_SEED` | Signs audit checkpoints | Old checkpoints stop verifying; archive the old public key |
| `BACKUP_AGE_RECIPIENT` | age **public** key for backups | Keep the private key offline |

Keep these in a secret manager (Docker/Swarm secrets, Vault, or your cloud's KMS-backed store). Never put them in Git. CI runs gitleaks to catch mistakes.

### 2. TLS
Put `fullchain.pem` and `privkey.pem` in `deploy/certs/` (for example from Let's Encrypt). `scripts/dev-certs.sh` creates a self-signed pair for local trials. nginx allows TLS 1.2/1.3 only, sends HSTS with preload, and applies a strict CSP.

### 3. Start
```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
```
The services are `migrate` (one-shot), `backend` (gunicorn + uvicorn workers, ASGI for WebSockets), `worker`, `beat`, `web` (nginx + built SPA), `backup`, and `prometheus` (bound to 127.0.0.1). All app containers run **read-only, as non-root, with all capabilities dropped and no-new-privileges**. Postgres and Redis sit on an internal-only network.

### 4. Post-deploy checklist
- [ ] `curl https://your-host/api/health` → `{"status":"ok"}`
- [ ] `docker compose -f docker-compose.prod.yml exec backend python manage.py check --deploy` → no issues
- [ ] Set `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGINS` / `DENPASS_PUBLIC_ORIGIN` to the real hostname (passkeys are bound to it)
- [ ] `TRUSTED_PROXY_COUNT=1` (exactly one proxy, nginx), so client IPs used for rate limiting can't be spoofed
- [ ] Create the first platform admin: register normally, then `python manage.py shell -c "from accounts.models import Account; Account.objects.filter(email='you@x').update(is_staff=True)"`, enable MFA, and sign in again
- [ ] Test a backup restore (below)
- [ ] Optional: `HIBP_API_KEY` (email breach monitoring), Stripe keys and price IDs, `GEOIP_PATH` (mount GeoLite2-City.mmdb)

### Backups and restore
The `backup` service writes `pg_dump | gzip | age -r $BACKUP_AGE_RECIPIENT` every 24 hours to the `backups` volume and keeps 14 copies. Copy them off-host. To restore:
```bash
age -d -i backup-key.txt denpass-<ts>.sql.gz.age | gunzip | docker compose -f docker-compose.prod.yml exec -T db psql -U denpass denpass
```
The database holds only ciphertext, but a backup still enables offline guessing of weak master passwords (THREAT_MODEL.md §5), so treat backups as sensitive.

### Monitoring and alerting
- Structured JSON logs on stdout from every service, with recursive redaction. Ship them with your log driver.
- Prometheus scrapes `backend:8000/metrics`. Alert rules are in `deploy/monitoring/alerts.yml` (backend down, 5xx rate, login-failure spike, p95 latency). Wire them to Alertmanager or your on-call tool.
- Application-level security monitoring is in the admin console (incidents, lockouts, high-risk sign-ins, audit-chain verification).

### CI/CD
`.github/workflows/ci.yml` runs backend tests against Postgres and Redis, a migration drift check, Bandit, pip-audit, the frontend typecheck/tests/build, npm audit, gitleaks, a prod image build, and Trivy. Deployments should require a green pipeline.

### Not verified in this environment
The production stack's configuration was validated (`docker compose config`, `manage.py check --deploy`). The nginx config syntax and a full TLS run were **not** exercised here, because container registries were unreachable while it was built. Run `nginx -t` in the `web` container on first deploy.
