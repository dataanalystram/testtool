#!/usr/bin/env bash
# OpenTofu apply -> verify through the emulator API -> destroy -> verify gone, AGAINST EMULATORS
# ONLY (tests/tofu-emulators/<cloud>). Usage: tofu_emulators.sh gcp|aws|azure
# Every endpoint below is loopback; the fixtures also refuse non-loopback endpoints themselves.
set -euo pipefail
cloud=$1
dir="tests/tofu-emulators/$cloud"
summary=${GITHUB_STEP_SUMMARY:-/dev/stdout}
pass=0; fail=0
check() { # name, command...
  local name=$1; shift
  if "$@" >/dev/null 2>&1; then echo "PASS $name"; pass=$((pass+1)); echo "| $cloud | $name | pass |" >> "$summary"
  else echo "FAIL $name"; fail=$((fail+1)); echo "| $cloud | $name | **fail** |" >> "$summary"; fi
}
http_is() { # expected_code url [curl args...]
  local want=$1 url=$2; shift 2
  [ "$(curl -s -o /dev/null -w '%{http_code}' "$@" "$url")" = "$want" ]
}

echo "| cloud | check | result |" >> "$summary"; echo "|---|---|---|" >> "$summary"
tofu -chdir="$dir" init -input=false -backend=false
tofu -chdir="$dir" validate
check "tofu-apply" tofu -chdir="$dir" apply -auto-approve -input=false
tofu -chdir="$dir" output -json tenants > "/tmp/tofu-$cloud.json" || echo '{}' > "/tmp/tofu-$cloud.json"
cat "/tmp/tofu-$cloud.json"
jqr() { jq -r "$1" "/tmp/tofu-$cloud.json"; }

case "$cloud" in
  gcp)
    ep=http://127.0.0.1:4588
    for t in tenant-a tenant-b; do
      proj="axiom-ci-$t"
      check "$t-bucket-exists" http_is 200 "$ep/storage/v1/b/$(jqr ".\"$t\".bucket")"
      check "$t-secret-exists" http_is 200 "$ep/v1/$(jqr ".\"$t\".secret")"
      check "$t-topic-exists" http_is 200 "$ep/v1/$(jqr ".\"$t\".topic")"
      check "$t-kms-key-exists" http_is 200 "$ep/v1/$(jqr ".\"$t\".kms_key")"
    done
    # BYOC: tenant A's secret id does not exist in tenant B's project.
    sid=$(jqr '."tenant-a".secret' | awk -F/ '{print $4}')
    check "byoc-secret-not-in-other-project" http_is 404 "$ep/v1/projects/axiom-ci-tenant-b/secrets/$sid"
    ;;
  aws)
    export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=eu-west-1 AWS_EC2_METADATA_DISABLED=true
    a="aws --endpoint-url http://127.0.0.1:4566"
    for t in tenant-a tenant-b; do
      check "$t-bucket-exists" $a s3api head-bucket --bucket "$(jqr ".\"$t\".bucket")"
      check "$t-bucket-versioning-enabled" bash -c "$a s3api get-bucket-versioning --bucket $(jqr ".\"$t\".bucket") | grep -q Enabled"
      check "$t-bucket-kms-encryption" bash -c "$a s3api get-bucket-encryption --bucket $(jqr ".\"$t\".bucket") | grep -q aws:kms"
      check "$t-kms-rotation-enabled" bash -c "$a kms get-key-rotation-status --key-id $(jqr ".\"$t\".kms_key_arn") | grep -q true"
      check "$t-queue-exists" $a sqs get-queue-attributes --queue-url "$(jqr ".\"$t\".queue")" --attribute-names KmsMasterKeyId
      check "$t-secret-exists" $a secretsmanager describe-secret --secret-id "$(jqr ".\"$t\".secret")"
    done
    ;;
  azure)
    sub=00000000-0000-0000-0000-000000000001
    arm="https://localhost:4577/subscriptions/$sub"
    for t in tenanta tenantb; do
      check "$t-resource-group-exists" http_is 200 "$arm/resourceGroups/rg-axiom-$t?api-version=2021-04-01" -H "Authorization: Bearer emulator"
      check "$t-storage-account-exists" http_is 200 "$arm/resourceGroups/rg-axiom-$t/providers/Microsoft.Storage/storageAccounts/$(jqr ".\"$t\".storage_account")?api-version=2023-05-01" -H "Authorization: Bearer emulator"
      check "$t-key-vault-exists" http_is 200 "$arm/resourceGroups/rg-axiom-$t/providers/Microsoft.KeyVault/vaults/$(jqr ".\"$t\".key_vault")?api-version=2023-07-01" -H "Authorization: Bearer emulator"
    done
    # BYOC: tenant A's vault is not in tenant B's resource group.
    check "byoc-vault-not-in-other-rg" http_is 404 "$arm/resourceGroups/rg-axiom-tenantb/providers/Microsoft.KeyVault/vaults/$(jqr '."tenanta".key_vault')?api-version=2023-07-01" -H "Authorization: Bearer emulator"
    ;;
esac

check "tofu-destroy" tofu -chdir="$dir" destroy -auto-approve -input=false
check "state-empty-after-destroy" bash -c "[ -z \"\$(tofu -chdir=$dir state list 2>/dev/null)\" ]"
echo "" >> "$summary"; echo "**$cloud: $pass passed, $fail failed**" >> "$summary"
[ "$fail" -eq 0 ]
