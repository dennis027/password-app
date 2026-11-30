#!/usr/bin/env sh
# Run the CI security scanners locally, all in containers. Results go to reports/.
set -u
cd "$(dirname "$0")/.."
mkdir -p reports
echo "== bandit (SAST)"; docker run --rm -v "$PWD/backend:/src:ro" -w /src python:3.13-slim-bookworm sh -c \
  "pip -q install bandit >/dev/null 2>&1 && bandit -q -r denpass_crypto accounts core devices vault sharing orgs audit adminconsole -ll -f txt" | tee reports/bandit.txt
echo "== pip-audit (Python deps)"; docker run --rm -v "$PWD/backend:/src:ro" -w /src python:3.13-slim-bookworm sh -c \
  "pip -q install pip-audit >/dev/null 2>&1 && pip-audit -r requirements.txt" 2>&1 | tee reports/pip-audit.txt
echo "== npm audit (JS deps)"; docker run --rm -v "$PWD/frontend:/src:ro" -w /src node:22-alpine npm audit --omit=dev 2>&1 | tee reports/npm-audit.txt
echo "== gitleaks (secrets)"; docker run --rm -v "$PWD:/repo:ro" zricethezav/gitleaks:v8.28.0 dir /repo --no-banner --redact 2>&1 | tee reports/gitleaks.txt
echo "== trivy (images)"; for img in backend frontend; do
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.65.0 image --quiet --severity HIGH,CRITICAL --ignore-unfixed "denpass-$img" 2>&1 | tee "reports/trivy-$img.txt"; done
