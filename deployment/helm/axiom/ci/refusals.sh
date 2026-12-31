#!/usr/bin/env bash
# Each render below must FAIL: the chart refuses unsafe or incomplete values.
set -uo pipefail
C="$(cd "$(dirname "$0")/.." && pwd)"
base=(-n axiom -f "$C/ci/test-values.yaml")
fails=0
refuse() { # name, extra args...
  local name=$1; shift
  if helm template t "$C" "${base[@]}" "$@" >/dev/null 2>/tmp/refusal.txt; then
    echo "FAIL $name (rendered but must be refused)"; fails=$((fails + 1))
  else
    echo "PASS $name: $(sed -n 's/.*execution error at ([^)]*): //p' /tmp/refusal.txt | head -1 | cut -c1-140)"
  fi
}
if helm template t "$C" -n axiom >/dev/null 2>&1; then echo "FAIL defaults-render (required values missing)"; fails=$((fails + 1)); else echo "PASS defaults-refused"; fi
refuse local-profile --set profile=local-core
refuse byoc-full-telemetry --set profile=byoc-gcp --set isolation=byoc --set config.telemetryMode=full
refuse byoc-profile-pooled-isolation --set profile=byoc-aws
refuse byoc-isolation-non-byoc-profile --set isolation=byoc
refuse silo-without-tenant --set isolation=silo
refuse image-tag-not-digest --set image.server.digest=latest
refuse http-issuer --set config.oidcIssuer=http://id.example.com/realms/axiom
refuse ingress-without-tls --set ingress.tlsSecretName=
refuse bad-deployment-id --set deploymentId=Bad.Id
refuse outbox-without-queue --set worker.outbox.queue=
echo "chart refusals: $fails failed"
exit $(( fails > 0 ))
