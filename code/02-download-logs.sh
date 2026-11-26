#!/usr/bin/env bash
# Steps 2–3 — Verify the training profile and download the flaws2.cloud CloudTrail logs.
#
# Before running: get the public Defender-track keys from http://flaws2.cloud and run
#   aws configure --profile security
# Access Key ID starts with AKIA (~20 chars); the Secret is ~40 chars; region us-east-1; output json.
set -euo pipefail

PROFILE="${PROFILE:-security}"
DEST="${1:-$HOME/flaws2-logs}"

echo "== Who am I? =="
aws sts get-caller-identity --profile "$PROFILE"

mkdir -p "$DEST"
echo "== Syncing s3://flaws2-logs to $DEST =="
aws s3 sync s3://flaws2-logs "$DEST" --profile "$PROFILE"

echo "== Files downloaded =="
find "$DEST" -type f | wc -l

# CloudTrail delivers gzip-compressed JSON. -f overwrites if re-run.
find "$DEST" -name "*.gz" -exec gunzip -f {} \;
find "$DEST" -name "*.json" | head -3
