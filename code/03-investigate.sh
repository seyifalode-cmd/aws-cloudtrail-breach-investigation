#!/usr/bin/env bash
# Steps 3–8 — Run the full CloudTrail investigation against a folder of unzipped *.json logs.
#
# Usage: code/03-investigate.sh [LOG_DIR] [SUSPECT_IP]
#   LOG_DIR     defaults to ~/flaws2-logs
#   SUSPECT_IP  defaults to the busiest non-AWS-service address found in Step 5
#
# Read-only: it only reads local files and writes timeline.txt into the current directory.
set -euo pipefail

LOG_DIR="${1:-$HOME/flaws2-logs}"
[ -d "$LOG_DIR" ] || { echo "Log folder not found: $LOG_DIR" >&2; exit 1; }

# Stream every record from every log file, one JSON object per line.
records() {
  find "$LOG_DIR" -name "*.json" -exec cat {} + | jq -c '.Records[]'
}

section() { printf '\n==== %s ====\n' "$1"; }

section "Step 3: first raw event"
records | head -1 | jq .

section "Step 4: timeline (eventTime, sourceIP, identity, eventName, errorCode)"
records \
  | jq -r '[.eventTime, .sourceIPAddress, .userIdentity.arn, .eventName, .errorCode] | @tsv' \
  | sort > timeline.txt
echo "Saved $(wc -l < timeline.txt | tr -d ' ') events to timeline.txt"

section "Step 5: events per source address"
records | jq -r '.sourceIPAddress' | sort | uniq -c | sort -rn

section "Step 5: events per action"
records | jq -r '.eventName' | sort | uniq -c | sort -rn

section "Step 6: failed events only"
records \
  | jq -r 'select(.errorCode != null) | [.eventTime, .sourceIPAddress, .eventName, .errorCode] | @tsv' \
  | sort

# Busiest address that is an IP, not an AWS service name like lambda.amazonaws.com.
SUSPECT_IP="${2:-$(records | jq -r '.sourceIPAddress' \
  | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort | uniq -c | sort -rn \
  | awk 'NR==1{print $2}')}"

section "Step 7: everything from $SUSPECT_IP (time, identity, action, tool)"
records \
  | jq -r --arg ip "$SUSPECT_IP" \
      'select(.sourceIPAddress == $ip) | [.eventTime, .userIdentity.arn, .eventName, .userAgent] | @tsv' \
  | sort

section "Step 8: identities used from $SUSPECT_IP"
records \
  | jq -r --arg ip "$SUSPECT_IP" 'select(.sourceIPAddress == $ip and .userIdentity.arn != null) | .userIdentity.arn' \
  | sort -u

section "Step 8: the same access key seen from more than one address (stolen-key signal)"
records \
  | jq -r 'select(.userIdentity.accessKeyId != null) | [.userIdentity.accessKeyId, .sourceIPAddress, .userAgent] | @tsv' \
  | sort -u \
  | awk -F'\t' '{ips[$1]=ips[$1] "\n    " $2 "  (" $3 ")"; n[$1]++}
                END {for (k in n) if (n[k] > 1) printf "%s used from:%s\n", k, ips[k]}'
