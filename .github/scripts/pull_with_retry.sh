#!/usr/bin/env bash
# Pull digest-pinned container images with retry and exponential backoff.
#
# Docker Hub intermittently answers anonymous pulls with "unauthorized: authentication
# required" / 429 / 5xx. Pre-pulling here means the later `docker run "$IMAGE"` finds the image
# locally and never touches the registry. Digests stay pinned: an image reference without
# "@sha256:" is refused, so this wrapper cannot be used to float a tag.
#
#   pull_with_retry.sh IMAGE [IMAGE...]           docker pull each image
#   pull_with_retry.sh --compose -- ARGS...       docker compose ARGS... pull (same retry)
#
# Env: PULL_ATTEMPTS (default 5), PULL_BACKOFF_SECONDS (first wait, default 10; doubles).
set -euo pipefail
attempts="${PULL_ATTEMPTS:-5}"
first_wait="${PULL_BACKOFF_SECONDS:-10}"

retry() {
  local n=1 wait="$first_wait"
  while true; do
    if "$@"; then return 0; fi
    if [ "$n" -ge "$attempts" ]; then
      echo "::error::'$*' failed after $n attempts"
      return 1
    fi
    echo "::warning::'$*' failed (attempt $n/$attempts); retrying in ${wait}s"
    sleep "$wait"
    n=$((n + 1)); wait=$((wait * 2))
  done
}

if [ "${1:-}" = "--compose" ]; then
  shift
  [ "${1:-}" = "--" ] && shift
  retry docker compose "$@" pull --quiet
  exit 0
fi

[ "$#" -gt 0 ] || { echo "usage: $0 IMAGE@sha256:DIGEST [...]" >&2; exit 2; }
for image in "$@"; do
  case "$image" in
    *@sha256:????????????????????????????????????????????????????????????????) ;;
    *) echo "::error::refusing unpinned image reference '$image' (needs @sha256:<64 hex>)"; exit 2 ;;
  esac
  if docker image inspect "$image" >/dev/null 2>&1; then
    echo "present: $image"; continue
  fi
  retry docker pull --quiet "$image"
done
