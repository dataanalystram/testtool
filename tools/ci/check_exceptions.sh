#!/usr/bin/env bash
# Fails the build when a time-boxed security exception outlives its review date.
# Format of each entry: <advisory id> <last valid day, YYYY-MM-DD> <tracking ref>
set -euo pipefail
today="$(date -u +%F)"
status=0
while read -r id until ref; do
  [[ -z "${id}" || "${id}" == \#* ]] && continue
  if grep -q "${id}" .cargo/audit.toml deny.toml 2>/dev/null; then
    if [[ "${today}" > "${until}" ]]; then
      echo "::error::security exception ${id} (${ref}) expired on ${until}; resolve it or record a new formal review"
      status=1
    else
      echo "::warning::security exception ${id} (${ref}) active until ${until}"
    fi
  else
    echo "exception ${id} no longer present (resolved)"
  fi
done <<'LIST'
# chrono declared unmaintained; migration tracked as OI-3 (docs/BUILD_ROADMAP.md)
RUSTSEC-2026-0543 2027-02-28 OI-3
LIST
# Any ignore in audit.toml / deny.toml that is not listed above is itself a failure.
for id in $(grep -ohE 'RUSTSEC-[0-9]{4}-[0-9]{4}' .cargo/audit.toml deny.toml | sort -u); do
  if ! grep -q "^${id} " "$0"; then
    echo "::error::advisory ignore ${id} has no time-boxed entry in tools/ci/check_exceptions.sh"
    status=1
  fi
done
exit "${status}"
