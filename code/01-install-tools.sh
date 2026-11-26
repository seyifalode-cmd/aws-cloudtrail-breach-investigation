#!/usr/bin/env bash
# Step 1 — Install the AWS CLI and jq with Homebrew (macOS), then confirm versions.
set -euo pipefail

if ! command -v brew >/dev/null 2>&1; then
  echo "Homebrew is not installed. Install it from https://brew.sh first." >&2
  exit 1
fi

brew install awscli jq
aws --version
jq --version
