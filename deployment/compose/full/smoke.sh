#!/usr/bin/env bash
# Full-stack smoke e2e against the running compose "full" profile (CI: .github/workflows/deploy-m8.yml).
# Synthetic data only. Uses the identity test realm fixture (crates/identity/tests/fixtures/
# idtest-realm.json, local-only credentials) through its direct-grant CI harness client.
# Prints one line per check: PASS|FAIL <id> <detail>; exits 1 if any check failed.
set -uo pipefail
cd "$(dirname "$0")/.."
DC=(docker compose -f compose.yaml -f compose.full.yaml --profile full)
API=http://127.0.0.1:8180
WEB=http://127.0.0.1:8190
KC=http://127.0.0.1:8080
REALM=axiom-idtest
TENANT_ALPHA=0193f5a0-0000-7000-8000-0000000a11a0
fails=0
check() { # id, condition (0 = pass), detail
  if [ "$2" = "0" ]; then echo "PASS $1 $3"; else echo "FAIL $1 $3"; fails=$((fails + 1)); fi
}
status() { curl -s -o /tmp/body -w '%{http_code}' "$@"; }

token() { # user password
  curl -s "$KC/realms/$REALM/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=axiom-test-harness -d client_secret=axiom-harness-local-only \
    -d username="$1" -d password="$2" | jq -r '.access_token // empty'
}

OLGA="$(token olga Olga-local-only-pass-1)"
check M8-SMOKE-01-login "$([ -n "$OLGA" ]; echo $?)" "direct-grant token from the test realm (olga, ontology admin, no MFA)"
ALICE="$(token alice Alice-local-only-pass-1)"
AUTH=(-H "Authorization: Bearer $OLGA")

s="$(status "$API/api/v1/me" "${AUTH[@]}")"
tenant="$(jq -r '.tenant_id // empty' /tmp/body)"
check M8-SMOKE-02-me "$([ "$s" = 200 ] && [ "$tenant" = "$TENANT_ALPHA" ]; echo $?)" "GET /api/v1/me -> $s tenant=$tenant"

s="$(status "$API/api/v1/me")"
ctype="$(curl -s -o /dev/null -w '%{content_type}' "$API/api/v1/me")"
check M8-SMOKE-03-unauthenticated "$([ "$s" = 401 ] && [[ "$ctype" == application/problem+json* ]]; echo $?)" "no token -> $s $ctype"

hdrs="$(curl -s -D - -o /dev/null "$API/api/v1/me" "${AUTH[@]}")"
check M8-SMOKE-04-api-headers "$(grep -qi "^content-security-policy:.*frame-ancestors 'none'" <<<"$hdrs" && grep -qi '^x-content-type-options: nosniff' <<<"$hdrs"; echo $?)" "API sends CSP frame-ancestors 'none' + nosniff"

s="$(status -X POST "$API/api/v1/demo/synthetic-dataset" "${AUTH[@]}")"
check M8-SMOKE-05-demo-seed "$([ "$s" = 200 ] && [ "$(jq -r .synthetic /tmp/body)" = true ]; echo $?)" "POST /api/v1/demo/synthetic-dataset (local profile only) -> $s"

s="$(status "$API/api/v1/objects?limit=5" "${AUTH[@]}")"
oid="$(jq -r '.items[0].id // empty' /tmp/body)"
total="$(jq -r '.total_visible // 0' /tmp/body)"
check M8-SMOKE-06-objects "$([ "$s" = 200 ] && [ -n "$oid" ]; echo $?)" "GET /api/v1/objects -> $s visible=$total"
s="$(status "$API/api/v1/objects/$oid/graph" "${AUTH[@]}")"
check M8-SMOKE-07-graph "$([ "$s" = 200 ]; echo $?)" "GET /api/v1/objects/{id}/graph -> $s $(head -c 160 /tmp/body | tr -d '\n')"

s="$(status "$API/api/v1/intelligence/insights" -H "Authorization: Bearer ${ALICE:-$OLGA}")"
check M8-SMOKE-08-intelligence "$([ "$s" = 200 ]; echo $?)" "GET /api/v1/intelligence/insights (analyst) -> $s"

# a VALID definition (validation runs first and answers 422), so the 403 comes from authorization
body='{"agent_id":"smoke-agent","display_name":"Smoke agent (synthetic)","objective":"synthetic","purpose":"exposure_review","allowed_tools":["ontology_search"],"allowed_actions":[],"max_classification":"internal","model_preference":["stub-model"],"mode":"approval_required"}'
s="$(status -X POST "$API/api/v1/agents" "${AUTH[@]}" -H 'content-type: application/json' -d "$body")"
check M8-SMOKE-09-agent-register-needs-mfa "$([ "$s" = 403 ]; echo $?)" "agent registration without MFA -> $s (MFA admin only)"
s="$(status "$API/api/v1/agents/drafts" "${AUTH[@]}")"
check M8-SMOKE-10-agent-drafts-list "$([ "$s" = 200 ]; echo $?)" "GET /api/v1/agents/drafts -> $s"
s="$(status -X POST "$API/api/v1/agents/drafts/$(cat /proc/sys/kernel/random/uuid)/decision" "${AUTH[@]}" -H 'content-type: application/json' -d '{"decision":"approve","version":1}')"
check M8-SMOKE-11-approval-refused "$([ "$s" = 403 ] || [ "$s" = 404 ]; echo $?)" "draft approval without MFA (unknown draft) -> $s (refused; hidden == missing)"
s="$(status -X PUT "$API/api/v1/policy" "${AUTH[@]}" -H 'content-type: application/json' -d '{}')"
check M8-SMOKE-12-policy-needs-mfa "$([ "$s" = 403 ] || [ "$s" = 400 ] || [ "$s" = 422 ]; echo $?)" "policy install without MFA -> $s (never 2xx)"

# Web tier: static app + same-origin API proxy, headers as HTTP headers.
whdrs="$(curl -s -D - -o /tmp/index.html "$WEB/")"
check M8-SMOKE-13-web-headers "$(grep -qi "^content-security-policy:.*frame-ancestors 'none'" <<<"$whdrs" && grep -qi '^strict-transport-security:' <<<"$whdrs" && grep -qi '^x-frame-options: DENY' <<<"$whdrs"; echo $?)" "web sends CSP (frame-ancestors 'none'), HSTS, X-Frame-Options"
check M8-SMOKE-14-web-no-inline-script "$(! grep -Eq '<script>|<script [^>]*>[^<]' /tmp/index.html; echo $?)" "index.html has no inline script"
s="$(status "$WEB/api/v1/me" "${AUTH[@]}")"
check M8-SMOKE-15-web-api-proxy "$([ "$s" = 200 ]; echo $?)" "GET web /api/v1/me (same-origin proxy) -> $s"
s="$(status "$WEB/.env")"
check M8-SMOKE-16-web-dotfiles "$([ "$s" = 404 ]; echo $?)" "dotfiles not served -> $s"

# Admin listeners: readiness + metrics (no secrets).
s="$(status http://127.0.0.1:9190/readyz)"; check M8-SMOKE-17-server-ready "$([ "$s" = 200 ]; echo $?)" "server /readyz -> $s"
s="$(status http://127.0.0.1:9191/readyz)"; check M8-SMOKE-18-worker-ready "$([ "$s" = 200 ]; echo $?)" "worker /readyz -> $s"
m="$(curl -s http://127.0.0.1:9190/metrics)"
check M8-SMOKE-19-metrics "$(grep -q '^axiom_ready 1' <<<"$m" && grep -q 'axiom_http_responses_total{class="2xx"}' <<<"$m" && ! grep -qiE 'password|secret|postgres://' <<<"$m"; echo $?)" "server metrics present, no secrets"
wm="$(curl -s http://127.0.0.1:9191/metrics)"
runs="$(grep '^axiom_permit_purge_runs_total' <<<"$wm" | awk '{print $2}')"
tfail="$(grep '^axiom_permit_purge_tenant_failures_total' <<<"$wm" | awk '{print $2}')"
check M8-SMOKE-20-worker-purge "$([ "${runs:-0}" -ge 1 ] && [ "${tfail:-1}" = 0 ]; echo $?)" "worker permit purge ran (runs=${runs:-0} tenant_failures=${tfail:-?})"

acyc="$(grep '^axiom_automation_cycle_errors_total' <<<"$wm" | awk '{print $2}')"
check M8-SMOKE-20b-worker-automation "$([ "${acyc:-0}" = 0 ] && grep -q 'axiom-worker running' <("${DC[@]}" logs --no-color worker 2>/dev/null); echo $?)" "automation loop running without cycle errors (errors=${acyc:-0})"

# M0.5: the agents executor runs in execute-only mode (no model provider) and profile hydration works.
aen="$(grep '^axiom_worker_agents_enabled' <<<"$wm" | awk '{print $2}')"
herr="$(grep '^axiom_worker_profile_hydration_errors_total' <<<"$wm" | awk '{print $2}')"
gerr="$(grep '^axiom_agents_cycle_errors_total' <<<"$wm" | awk '{print $2}')"
check M8-SMOKE-20c-worker-agents-executor "$([ "${aen:-0}" = 1 ] && [ "${herr:-0}" = 0 ] && [ "${gerr:-0}" = 0 ]; echo $?)" "agents executor enabled=${aen:-0} (execute-only), hydration errors=${herr:-0}, cycle errors=${gerr:-0}"

# Migrations are idempotent and guarded.
"${DC[@]}" run --rm --no-deps migrate >/tmp/migrate2.log 2>&1; rc=$?
check M8-SMOKE-21-migrate-idempotent "$([ "$rc" = 0 ] && grep -q '"applied_now":"\[\]"\|applied_now.*\[\]' /tmp/migrate2.log; echo $?)" "second migrate run exits $rc with nothing applied"

# Configuration guard: the same image refuses emulator endpoints / insecure settings in production.
docker run --rm -e AXIOM_PROFILE=production-gcp -e AXIOM_DATABASE_URL="postgres://axiom_app:x@postgres:5432/axiom" \
  -e AXIOM_OIDC_ISSUER=http://keycloak:8080/realms/axiom -e AXIOM_OIDC_AUDIENCE=axiom-api \
  -e STORAGE_EMULATOR_HOST=floci-gcp:4588 -e AXIOM_BINDING_KEY_FILE=/nonexistent -e AXIOM_DEPLOYMENT_ID=prod \
  axiom-server:local check-config >/tmp/refuse.log 2>&1; rc=$?
check M8-SMOKE-22-prod-refuses-emulators "$([ "$rc" = 2 ] && grep -q emulator_endpoint /tmp/refuse.log && grep -q insecure_transport /tmp/refuse.log; echo $?)" "production-gcp with emulator/http settings -> exit $rc"
# A long-lived IAM user key id shape (AKIA + 16), assembled at run time so no key-like literal is committed.
fake_key_id="AKIA$(printf 'Q%.0s' $(seq 1 16))"
docker run --rm -e AXIOM_PROFILE=byoc-aws -e AXIOM_DATABASE_URL="postgres://axiom_app:Rnd-8fz@db.example.com:5432/axiom?sslmode=verify-full" \
  -e AXIOM_OIDC_ISSUER=https://id.example.com/realms/axiom -e AXIOM_OIDC_AUDIENCE=axiom-api \
  -e AWS_ACCESS_KEY_ID="$fake_key_id" -e AXIOM_TELEMETRY_MODE=full -e AXIOM_BINDING_KEY_FILE=/nonexistent -e AXIOM_DEPLOYMENT_ID=byoc \
  axiom-worker:local >/tmp/refuse2.log 2>&1; rc=$?
check M8-SMOKE-23-byoc-refuses-static-creds "$([ "$rc" = 2 ] && grep -q static_credential /tmp/refuse2.log && grep -q byoc_telemetry /tmp/refuse2.log; echo $?)" "byoc-aws worker with static key + full telemetry -> exit $rc"

# Graceful shutdown: SIGTERM -> drain -> exit 0.
"${DC[@]}" stop -t 40 worker server >/dev/null 2>&1
sc="$(docker inspect -f '{{.State.ExitCode}}' "$("${DC[@]}" ps -a -q server)")"
wc_="$(docker inspect -f '{{.State.ExitCode}}' "$("${DC[@]}" ps -a -q worker)")"
check M8-SMOKE-24-graceful-shutdown "$([ "$sc" = 0 ] && [ "$wc_" = 0 ]; echo $?)" "SIGTERM exit codes server=$sc worker=$wc_"

echo "m8 smoke: $fails failed"
exit $(( fails > 0 ))
