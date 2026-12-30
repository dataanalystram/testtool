#!/usr/bin/env bash
# Wait until each named container answers its readiness URL on loopback (max ~180 s each).
set -euo pipefail
url_for() {
  case "$1" in
    keycloak) echo "http://127.0.0.1:8080/realms/axiom/.well-known/openid-configuration" ;;
    floci-aws) echo "http://127.0.0.1:4566/_floci/health" ;;
    floci-gcp) echo "http://127.0.0.1:4588/_floci/health" ;;
    floci-az) echo "http://127.0.0.1:4577/_floci/health" ;;
    *) echo "unknown container $1" >&2; return 1 ;;
  esac
}
for name in "$@"; do
  url=$(url_for "$name")
  ok=0
  for _ in $(seq 1 90); do
    if curl -fsS "$url" >/dev/null 2>&1; then ok=1; break; fi
    sleep 2
  done
  if [ "$ok" = 1 ]; then echo "$name ready"; else echo "$name NOT ready"; docker logs "$name" 2>&1 | tail -80; exit 1; fi
done
