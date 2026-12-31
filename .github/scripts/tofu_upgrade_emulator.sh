#!/usr/bin/env bash
# Deploy + upgrade procedure on Floci AWS (EMULATOR ONLY; docs/BYOC_DEPLOY_UPGRADE.md):
#   apply v1 -> write tenant data -> migrate (data step between releases) -> plan v2 (must contain
#   no delete/replace) -> apply v2 -> verify data intact, key unchanged, v2 feature present ->
#   destroy -> state empty. Every check is required; nothing is skipped.
set -euo pipefail
dir=tests/tofu-emulators/aws-upgrade
summary=${GITHUB_STEP_SUMMARY:-/dev/stdout}
evidence=${AXIOM_EVIDENCE_DIR:-evidence-out}/tofu-upgrade.jsonl
mkdir -p "$(dirname "$evidence")"
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=eu-west-1 AWS_EC2_METADATA_DISABLED=true
a="aws --endpoint-url http://127.0.0.1:4566"
pass=0; fail=0
check() { # id, command...
  local id=$1; shift
  local status=fail
  if "$@" >/dev/null 2>&1; then status=pass; pass=$((pass+1)); else fail=$((fail+1)); fi
  echo "$status $id"
  echo "| aws-upgrade | $id | $status |" >> "$summary"
  printf '{"suite":"cloud-tofu-upgrade","test_id":"%s","provider":"aws-floci","target":"emulator","status":"%s"}\n' "$id" "$status" >> "$evidence"
}
out() { tofu -chdir="$dir" output -json tenant | jq -r ".$1"; }

echo "| cloud | check | result |" >> "$summary"; echo "|---|---|---|" >> "$summary"
tofu -chdir="$dir" init -input=false -backend=false
tofu -chdir="$dir" validate
check UPG-01-apply-v1 tofu -chdir="$dir" apply -auto-approve -input=false -var release=v1
bucket=$(out bucket); key_v1=$(out kms_key_arn); queue=$(out queue)
printf '{"record":1,"customer":"synthetic","total":1234}' > /tmp/rec1.json
check UPG-02-write-tenant-data $a s3api put-object --bucket "$bucket" --key tenants/tenant-up/records/1.json --body /tmp/rec1.json
check UPG-03-enqueue-event $a sqs send-message --queue-url "$queue" --message-body '{"event":"record.stored","ref":1}'
# Migrate: the data step that runs between releases (here: copy records into the v2 layout).
check UPG-04-migrate-data $a s3api copy-object --bucket "$bucket" --copy-source "$bucket/tenants/tenant-up/records/1.json" --key tenants/tenant-up/v2/records/1.json
tofu -chdir="$dir" plan -input=false -var release=v2 -out=v2.tfplan
tofu -chdir="$dir" show -json v2.tfplan > /tmp/v2-plan.json
jq -r '[.resource_changes[] | select(.change.actions | index("delete")) | .address] | join(",")' /tmp/v2-plan.json > /tmp/v2-deletes.txt
echo "v2 plan deletes/replaces: [$(cat /tmp/v2-deletes.txt)]"
check UPG-05-v2-plan-deletes-nothing test ! -s /tmp/v2-deletes.txt -o "$(tr -d '\n' < /tmp/v2-deletes.txt)" = ""
check UPG-06-apply-v2 tofu -chdir="$dir" apply -auto-approve -input=false v2.tfplan
$a s3api get-object --bucket "$bucket" --key tenants/tenant-up/records/1.json /tmp/rec1.back >/dev/null 2>&1 || true
$a s3api get-object --bucket "$bucket" --key tenants/tenant-up/v2/records/1.json /tmp/rec1.v2 >/dev/null 2>&1 || true
check UPG-07-original-data-intact cmp -s /tmp/rec1.json /tmp/rec1.back
check UPG-08-migrated-data-intact cmp -s /tmp/rec1.json /tmp/rec1.v2
check UPG-09-same-bucket-and-key test "$(out bucket)" = "$bucket" -a "$(out kms_key_arn)" = "$key_v1"
check UPG-10-queued-event-survives bash -c "$a sqs receive-message --queue-url '$queue' --wait-time-seconds 2 | grep -q record.stored"
check UPG-11-v2-dead-letter-queue-present $a sqs get-queue-attributes --queue-url "$(out dlq)" --attribute-names QueueArn
check UPG-12-versioning-still-enabled bash -c "$a s3api get-bucket-versioning --bucket '$bucket' | grep -q Enabled"
# Teardown: remove every object version so the versioned bucket can be destroyed.
$a s3api list-object-versions --bucket "$bucket" --output json \
  | jq '{Objects: ([.Versions[]?, .DeleteMarkers[]?] | map({Key, VersionId})), Quiet: true}' > /tmp/del.json
if [ "$(jq '.Objects | length' /tmp/del.json)" -gt 0 ]; then $a s3api delete-objects --bucket "$bucket" --delete file:///tmp/del.json >/dev/null; fi
check UPG-13-destroy tofu -chdir="$dir" destroy -auto-approve -input=false -var release=v2
check UPG-14-state-empty bash -c "[ -z \"\$(tofu -chdir=$dir state list 2>/dev/null)\" ]"
echo "" >> "$summary"; echo "**aws-upgrade: $pass passed, $fail failed, 0 skipped**" >> "$summary"
[ "$fail" -eq 0 ]
