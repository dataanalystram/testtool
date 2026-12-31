#!/usr/bin/env bash
# Generates local-only secrets for the full-stack compose profile (idempotent; never commit them):
#   deployment/compose/.env              role passwords (appended if missing)
#   deployment/compose/.secrets/binding-key     hex tenant-binding key (32 random bytes)
#   deployment/compose/.secrets/userlist.txt    PgBouncer auth file for axiom_app
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
touch .env
add() { grep -q "^$1=" .env || echo "$1=$(openssl rand -hex 24)" >> .env; }
add AXIOM_PG_ADMIN_PASSWORD
add AXIOM_KC_ADMIN_PASSWORD
add AXIOM_PG_APP_PASSWORD
add AXIOM_PG_MIGRATOR_PASSWORD
add AXIOM_PG_RELAY_PASSWORD
add AXIOM_PG_PROVISIONER_PASSWORD
mkdir -p .secrets
[ -s .secrets/binding-key ] || openssl rand -hex 32 > .secrets/binding-key
app_pw="$(grep '^AXIOM_PG_APP_PASSWORD=' .env | cut -d= -f2-)"
printf '"axiom_app" "%s"\n' "$app_pw" > .secrets/userlist.txt
# Containers run as non-root users that do not own these host files (local only).
chmod 0644 .secrets/binding-key .secrets/userlist.txt
echo "full-stack secrets ready (deployment/compose/.env, deployment/compose/.secrets/)"
