#!/usr/bin/env bash
# Each render below must FAIL with the expected message: the chart refuses unsafe or incomplete
# values, and a render that fails for any OTHER reason (a template bug) does not count as a pass.
set -uo pipefail
C="$(cd "$(dirname "$0")/.." && pwd)"
base=(-n axiom -f "$C/ci/test-values.yaml")
fails=0
out="$(mktemp)"
refuse() { # name, expected message substring, extra args...
  local name=$1 expected=$2; shift 2
  if helm template t "$C" "${base[@]}" "$@" >/dev/null 2>"$out"; then
    echo "FAIL $name (rendered but must be refused)"; fails=$((fails + 1))
  elif grep -qF -- "$expected" "$out"; then
    echo "PASS $name: $expected"
  else
    echo "FAIL $name (refused for another reason; expected '$expected', got: $(head -c 300 "$out" | tr '\n' ' '))"; fails=$((fails + 1))
  fi
}
if helm template t "$C" -n axiom >/dev/null 2>"$out"; then
  echo "FAIL defaults-render (required values missing)"; fails=$((fails + 1))
elif grep -qF "deploymentId is required" "$out"; then
  echo "PASS defaults-refused: deploymentId is required"
else
  echo "FAIL defaults-refused (unexpected message: $(head -c 300 "$out" | tr '\n' ' '))"; fails=$((fails + 1))
fi
refuse local-profile "local-* profiles are for docker compose only" --set profile=local-core
refuse byoc-full-telemetry "BYOC deployments allow only restricted or off telemetry" --set profile=byoc-gcp --set isolation=byoc --set config.telemetryMode=full
refuse byoc-profile-pooled-isolation "isolation byoc is required for, and only for, byoc-* profiles" --set profile=byoc-aws
refuse byoc-isolation-non-byoc-profile "isolation byoc is required for, and only for, byoc-* profiles" --set isolation=byoc
refuse silo-without-tenant "siloTenant (UUID) is required when isolation=silo" --set isolation=silo
refuse image-tag-not-digest "image.server.digest must be sha256:<64 hex>" --set image.server.digest=latest
refuse http-issuer "config.oidcIssuer must be https" --set config.oidcIssuer=http://id.example.com/realms/axiom
refuse ingress-without-tls "ingress.tlsSecretName is required: TLS is mandatory" --set ingress.tlsSecretName=
refuse bad-deployment-id "deploymentId must be lowercase [a-z0-9_-]{1,63}" --set deploymentId=Bad.Id
refuse outbox-without-queue "worker.outbox.queue is required when the outbox relay is enabled" --set worker.outbox.queue=
refuse trust-every-proxy "config.trustedProxyCidrs must not contain a /0 network" --set "config.trustedProxyCidrs=10.0.0.0/8\,0.0.0.0/0"
refuse unknown-forwarded-header "config.forwardedHeader must be x-forwarded-for or forwarded" --set config.forwardedHeader=x-real-ip
refuse bad-metadata-switch "networkPolicy.gkeMetadataServer must be auto, on or off" --set networkPolicy.gkeMetadataServer=maybe
rm -f "$out"
echo "chart refusals: $fails failed"
exit $(( fails > 0 ))
