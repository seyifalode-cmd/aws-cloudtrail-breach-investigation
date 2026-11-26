#!/usr/bin/env bash
# Offline repository checks. Needs bash, jq and python3 (standard library only).
# Runs every investigation script against a small SYNTHETIC fixture and checks the findings,
# then verifies the source PDF hash and every local Markdown link. No AWS access is used.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FIX="$ROOT/validation/fixtures"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
pass=0; fail=0
ok()   { echo "PASS  $1"; pass=$((pass+1)); }
bad()  { echo "FAIL  $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

command -v jq >/dev/null || { echo "jq is required (brew install jq)"; exit 1; }

# 1. Scripts parse
for s in "$ROOT"/code/*.sh "$ROOT"/validation/*.sh; do
  check "bash syntax: ${s#$ROOT/}" "bash -n '$s'"
done

# 2. Investigation script on the fixture
( cd "$WORK" && timeout 60 "$ROOT/code/03-investigate.sh" "$FIX" > out.txt 2>&1 ) \
  && ok "03-investigate.sh runs" || bad "03-investigate.sh runs"
OUT="$WORK/out.txt"
check "timeline.txt has 9 events"           "[ \"\$(wc -l < '$WORK/timeline.txt' | tr -d ' ')\" = 9 ]"
check "timeline is sorted oldest first"     "sort -c '$WORK/timeline.txt'"
check "busiest address counted (7 events)"  "grep -Eq '^ +7 203\\.0\\.113\\.50$' '$OUT'"
check "suspect IP auto-selected"            "grep -q 'Step 7: everything from 203.0.113.50' '$OUT'"
check "AccessDenied failure listed"         "grep -q 'CreateLogStream	AccessDenied' '$OUT'"
check "NoSuchKey failure listed"            "grep -q 'GetObject	NoSuchKey' '$OUT'"
check "two roles used from suspect IP"      "[ \"\$(grep -c 'assumed-role/' <(sed -n '/Step 8: identities/,/Step 8: the same/p' '$OUT'))\" = 2 ]"
check "stolen key flagged across 2 places"  "grep -q 'ASIAFIXTUREKEY00001 used from' '$OUT'"
check "level3-style key not flagged"        "! grep -q 'ASIAFIXTUREKEY00003 used from' '$OUT'"

# 3. Role pivot
PIV="$("$ROOT/code/role-pivots.sh" "$FIX" webapp)"
check "role pivot shows the same key from service and CLI" \
  "[ \"\$(grep -c 'ASIAFIXTUREKEY00001' <<<\"\$PIV\")\" = 3 ]"

# 4. jq detection (mirror of the XQL rule)
DET="$(find "$FIX" -name '*.json' -exec cat {} + | jq -r -f "$ROOT/code/detection.jq")"
check "detection fires on service role + aws-cli (2 events)" "[ \"\$(grep -c . <<<\"\$DET\")\" = 2 ]"
check "detection ignores the legitimate Lambda call"         "! grep -q awslambda-worker <<<\"\$DET\""
check "detection ignores the non-service role"               "! grep -q 'role/helper' <<<\"\$DET\""

# 5. Source PDF unchanged
python3 - "$ROOT" <<'PY' && ok "source PDF matches manifest" || bad "source PDF matches manifest"
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
for name, meta in json.loads((root / "evidence/source-manifest.json").read_text()).items():
    data = (root / "docs" / name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == meta["sha256"] and len(data) == meta["bytes"], name
PY

# 6. Local Markdown links resolve
python3 - "$ROOT" <<'PY' && ok "all local Markdown links resolve" || bad "all local Markdown links resolve"
import pathlib, re, sys
root = pathlib.Path(sys.argv[1]); missing = []
for md in root.rglob("*.md"):
    for target in re.findall(r"\]\(([^)#\s]+)", md.read_text()):
        if not re.match(r"[a-z]+:", target) and not (md.parent / target).exists():
            missing.append(f"{md.relative_to(root)} -> {target}")
print(*missing, sep="\n") if missing else None
sys.exit(1 if missing else 0)
PY

echo; echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
