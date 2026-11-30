#!/usr/bin/env sh
# Self-signed certificate for trying the production stack locally (browsers will warn). Use a real CA in production.
set -eu
cd "$(dirname "$0")/.."
mkdir -p deploy/certs
docker run --rm -v "$PWD/deploy/certs:/c" -u "$(id -u):$(id -g)" alpine/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -nodes -days 30 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -keyout /c/privkey.pem -out /c/fullchain.pem
echo "wrote deploy/certs/{fullchain,privkey}.pem"
