#!/usr/bin/env bash
# Tests for scripts/verify-deployment.py --check-only against the live explorers, using
# tampered copies of a real address file (no stubs). Needs network access.
# Run: scripts/test-verify-deployment.sh [chainId]   (default 84532)
set -euo pipefail

cd "$(dirname "$0")/.."
chain="${1:-84532}"
source_file="deployments/${chain}.json"
work="$(mktemp -d)"
build="$work/build"
cleanup() {
    git worktree remove --force "$build" >/dev/null 2>&1 || true
    rm -r "$work"
}
trap cleanup EXIT

# One build of the deployed commit, shared by every case (--root).
commit="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["gitCommit"])' "$source_file")"
git worktree add --detach "$build" "$commit" >/dev/null
git -C "$build" submodule update --init --recursive >/dev/null
# Quiet: forge prints its lint notes for every file; show the log only on failure.
if ! (cd "$build" && "${FORGE:-forge}" build --skip test script >"$work/build.log" 2>&1); then
    cat "$work/build.log"
    exit 1
fi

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
    out="$(python3 scripts/verify-deployment.py "$chain" --check-only --root "$build" --deployment "$file" 2>&1)" || rc=$?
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

# Every recorded deploy has a registry: a zero address must not drop it with a green result.
tamper zero_registry 'c["SettlementRegistry"] = "0x" + "00" * 20'
expect zero_registry fail "contracts.SettlementRegistry is the zero address"

# The v3 router is verified as src/ERC8262Verifier.sol:ERC8262Verifier and has the v4
# router's runtime, so name, path and build all match; only the wiring tells them apart.
tamper v3_router 'c["ERC8262Verifier"] = "0x00c098BF41A6772a9F86D90c739015041E95AEeC"'
expect v3_router fail \
    "wiring: ERC8262Oracle.verifier()" \
    "wiring: router 0x00c098BF41A6772a9F86D90c739015041E95AEeC getVerifier(1) (COMPLIANCE)"

# Another gitCommit than the one built: refused before anything is compared.
tamper old_build 'd["gitCommit"] = "ec32095ce69579208a7862f791b95ad1c34ad95a"'
expect old_build fail "does not build gitCommit ec32095ce69579208a7862f791b95ad1c34ad95a"

# An empty or short gitCommit would make `git show <commit>:` read the index.
tamper empty_commit 'd["gitCommit"] = ""'
expect empty_commit fail "gitCommit must be a full 40-hex commit sha, got ''"
tamper short_commit 'd["gitCommit"] = d["gitCommit"][:7]'
expect short_commit fail "gitCommit must be a full 40-hex commit sha"

# The v3 Oracle is verified as src/ERC8262Oracle.sol:ERC8262Oracle but is another build:
# its runtime, masked at the local build's immutables, misses the manifest keccak.
tamper v3_oracle 'c["ERC8262Oracle"] = "0x1407215092f588e64fE67Fa9a3a067419fa3DD8D"'
expect v3_oracle fail "build: ERC8262Oracle 0x1407215092f588e64fE67Fa9a3a067419fa3DD8D: runtime keccak"

# A Timelock the router and Oracle were never handed to.
tamper wrong_timelock 'c["Timelock"] = "0x00c098BF41A6772a9F86D90c739015041E95AEeC"'
expect wrong_timelock fail \
    "ownership: Timelock 0x00c098BF41A6772a9F86D90c739015041E95AEeC is neither ERC8262Verifier.owner() nor pendingOwner()" \
    "ownership: Timelock 0x00c098BF41A6772a9F86D90c739015041E95AEeC is neither ERC8262Oracle.owner() nor pendingOwner()"

# An owner the contracts do not have.
tamper wrong_owner 'd["roles"]["owner"] = d["roles"]["guardian"]'
expect wrong_owner fail "ownership: ERC8262Verifier.owner() is"

# A verifier address replaced by another verified contract of a different name.
tamper wrong_contract 'v["ATTESTATION"] = c["ERC8262Oracle"]'
expect wrong_contract fail "src/ERC8262Oracle.sol:ERC8262Oracle"

expect untouched 0 "all 30 contracts verified"

if [[ "$failures" -gt 0 ]]; then
    printf '%d failure(s)\n' "$failures"
    exit 1
fi
printf 'all verify-deployment tests passed\n'
