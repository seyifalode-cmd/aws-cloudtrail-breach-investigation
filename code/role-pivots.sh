#!/usr/bin/env bash
# Step 8 — Follow one role across every address (the exact pivots from the walkthrough).
# Usage: code/role-pivots.sh [LOG_DIR] [ROLE_FRAGMENT ...]   e.g. code/role-pivots.sh ~/flaws2-logs level1 level3
set -euo pipefail

LOG_DIR="${1:-$HOME/flaws2-logs}"; shift || true
[ "$#" -gt 0 ] || set -- level1 level3

for role in "$@"; do
  printf '\n==== Role "%s": time, address, action, tool ====\n' "$role"
  find "$LOG_DIR" -name "*.json" -exec cat {} + \
    | jq -r --arg r "$role" '.Records[] | select((.userIdentity.arn // "") | contains($r))
        | [.eventTime, .sourceIPAddress, .eventName, .userAgent] | @tsv' | sort

  printf '\n==== Role "%s": time, address, access key, action ====\n' "$role"
  find "$LOG_DIR" -name "*.json" -exec cat {} + \
    | jq -r --arg r "$role" '.Records[] | select((.userIdentity.arn // "") | contains($r))
        | [.eventTime, .sourceIPAddress, .userIdentity.accessKeyId, .eventName] | @tsv' | sort
done
