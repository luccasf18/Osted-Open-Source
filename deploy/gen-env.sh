#!/bin/sh
# Generates deploy/.env with fresh random secrets (Linux/macOS).
set -eu
cd "$(dirname "$0")"
if [ -e .env ]; then
  echo ".env already exists. Delete it yourself if you really want new secrets." >&2
  exit 1
fi
b64() { head -c "$1" /dev/urandom | base64 | tr -d '\n'; }
hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
umask 077
cat > .env <<EOF
OSTED_DOMAIN=osted.example.com
OSTED_PUBLIC_API_URL=http://localhost:8080
OSTED_LIVEKIT_PUBLIC_URL=ws://localhost:7880
OSTED_LIVEKIT_NODE_IP=127.0.0.1
OSTED_TRUST_PROXY=0

OSTED_DB_OWNER_PASSWORD=$(hex 24)
OSTED_DB_APP_PASSWORD=$(hex 24)
OSTED_REDIS_PASSWORD=$(hex 24)

OSTED_JWT_SEED=$(b64 32)
OSTED_PASSWORD_PEPPER=$(b64 32)
OSTED_IP_HASH_KEY=$(b64 32)

OSTED_LIVEKIT_API_KEY=osted$(hex 6)
OSTED_LIVEKIT_API_SECRET=$(hex 32)
EOF
echo "Created .env. Keep it out of git and back it up somewhere safe (the pepper cannot be recovered)."
