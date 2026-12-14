#!/usr/bin/env bash
# Tests for scripts/verify-deployment.py --check-only against the live explorers, using
# tampered copies of a real address file (no stubs). Needs network access.
# Run: scripts/test-verify-deployment.sh [chainId]   (default 84532)
set -euo pipefail

cd "$(dirname "$0")/.."
chain="${1:-84532}"
source_file="deployments/${chain}.json"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

failures=0

# tamper <name> <python expression on d["contracts"] as c>: write a modified copy.
tamper() {
    local name="$1" edit="$2"
    python3 - "$source_file" "$work/${name}.json" "$edit" <<'EOF'
import json
import sys

src, dst, edit = sys.argv[1:]
d = json.loads(open(src).read())
c = d["contracts"]
v = c["proofTypeVerifiers"]
exec(edit)
open(dst, "w").write(json.dumps(d, indent=2))
EOF
}

# expect <name> <want exit: 0|fail> <pattern>...: one check-only run; every pattern
# must appear in its output.
expect() {
    local name="$1" want="$2" file out rc=0 pattern
    shift 2
    file="$work/${name}.json"
    [[ "$name" == "untouched" ]] && file="$source_file"
    out="$(python3 scripts/verify-deployment.py "$chain" --check-only --deployment "$file" 2>&1)" || rc=$?
    if [[ "$want" == "0" && "$rc" -ne 0 ]] || [[ "$want" == "fail" && "$rc" -eq 0 ]]; then
        printf 'FAIL %s: exit %s, want %s\n%s\n' "$name" "$rc" "$want" "$out"
        failures=$((failures + 1))
        return
    fi
    for pattern in "$@"; do
        if grep -qF -- "$pattern" <<<"$out"; then
            printf 'ok   %s (exit %s): %s\n' "$name" "$rc" "$pattern"
        else
            printf 'FAIL %s: output lacks %q\n%s\n' "$name" "$pattern" "$out"
            failures=$((failures + 1))
        fi
    done
}

# The reviewer's file: router set to the registry, COMPLIANCE and PATTERN swapped, and
# the SettlementRegistry key deleted. Before the fix: "all 29 contracts verified".
tamper reviewer '
c["ERC8262Verifier"] = c["SettlementRegistry"]
v["COMPLIANCE"], v["PATTERN"] = v["PATTERN"], v["COMPLIANCE"]
del c["SettlementRegistry"]
'
expect reviewer fail "no contracts.SettlementRegistry"

# The same swaps with the key kept, so the explorer identity checks are what fail.
tamper swapped '
c["ERC8262Verifier"] = c["SettlementRegistry"]
v["COMPLIANCE"], v["PATTERN"] = v["PATTERN"], v["COMPLIANCE"]
'
expect swapped fail \
    "appears twice: ERC8262Verifier and SettlementRegistry" \
    "src/SettlementRegistry.sol:SettlementRegistry" \
    "src/generated/pattern_verifier.sol:PatternVerifier" \
    "src/generated/compliance_verifier.sol:ComplianceVerifier"

# An explicit zero address is a deliberate "not deployed": skipped, and the count drops.
tamper zero_registry 'c["SettlementRegistry"] = "0x" + "00" * 20'
expect zero_registry 0 "all 29 contracts verified"

# A verifier address replaced by another verified contract of a different name.
tamper wrong_contract 'v["ATTESTATION"] = c["ERC8262Oracle"]'
expect wrong_contract fail "src/ERC8262Oracle.sol:ERC8262Oracle"

expect untouched 0 "all 30 contracts verified"

if [[ "$failures" -gt 0 ]]; then
    printf '%d failure(s)\n' "$failures"
    exit 1
fi
printf 'all verify-deployment tests passed\n'
