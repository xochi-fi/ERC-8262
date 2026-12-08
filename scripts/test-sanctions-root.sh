#!/usr/bin/env bash
# End-to-end test of scripts/sanctions-root.sh against stub cast, node and curl (no
# chain, keystore or bb.js). Each case runs the real script in a throwaway copy of the
# repo layout it needs, with the Oracle's 0x06 root set and attestations as files.
#
# Run: scripts/test-sanctions-root.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

DEMO=0x0d1b56b510c3b32334215fde2853b6163a2cd07876cad25bc8df65a665244192
OLD=0x1111111111111111111111111111111111111111111111111111111111111111
NEW=0x2222222222222222222222222222222222222222222222222222222222222222
STAYED=0x000000000000000000000000000000000000aAaA
ADDED=0x000000000000000000000000000000000000bBbB
PH6=0x6666666666666666666666666666666666666666666666666666666666666666
PH1=0x1010101010101010101010101010101010101010101010101010101010101010

# --- stubs -------------------------------------------------------------------
# $STUB_STATE/live/<root>: 0x06 roots the Oracle accepts; $STUB_STATE/registered: every
# root ever registered (what MerkleRootRegistered logs return); $STUB_STATE/invalid/<hash>:
# invalidated attestations. $STUB_FAIL picks one failure per case; every call is logged.
mkdir -p "$WORK/bin"

cat >"$WORK/bin/cast" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'cast %s\n' "$*" >>"$STUB_LOG"
fail() { [[ "${STUB_FAIL:-}" == "$1" ]]; }
word() { printf '%064x' "$1"; }
case "$1" in
    chain-id) echo 84532 ;;
    block-number) echo 68796700 ;;
    to-dec) printf '%d\n' "$((16#${2#0x}))" ;;
    wallet) echo 0x000000000000000000000000000000000000c0DE ;;
    logs)
        printf '['
        sep=
        while read -r r; do
            printf '%s{"topics":["0x50675dc035db0901bd0a16745c1f1c6330932e9011796440bef000aed3698679","0x%s","%s"]}' \
                "$sep" "$(word 6)" "$r"
            sep=,
        done <"$STUB_STATE/registered"
        echo ']' ;;
    call)
        case "$3" in
            'REGISTRAR_ROLE()(bytes32)' | 'GUARDIAN_ROLE()(bytes32)') echo "0x$(word 1)" ;;
            'hasRole(bytes32,address)(bool)') fail no_role && echo false || echo true ;;
            'isValidMerkleRoot(uint8,bytes32)(bool)')
                fail rpc_valid && { echo 'Error: HTTP error 502' >&2; exit 1; }
                [[ -f "$STUB_STATE/live/$5" ]] && echo true || echo false ;;
            'getAttestationHistory(address,uint8)')
                if [[ "${4,,}" == "${STUB_ADDED,,}" && "$5" == 0 ]]; then
                    echo "0x$(word 32)$(word 2)${STUB_PH6#0x}${STUB_PH1#0x}"
                else
                    echo "0x$(word 32)$(word 0)"
                fi ;;
            'getHistoricalProof(bytes32)')
                pt=1
                [[ "$4" == "$STUB_PH6" ]] && pt=6
                printf '0x%s%s%s' "$(word 1)" "$(word 0)" "$(word "$pt")"
                for _ in 4 5 6 7 8 9 10; do word 1; done
                echo ;;
            'isAttestationValid(bytes32)(bool)')
                [[ -f "$STUB_STATE/invalid/$4" ]] && echo false || echo true ;;
            *) echo "stub cast: unexpected call $3" >&2; exit 99 ;;
        esac ;;
    send)
        status=0x1
        case "$3" in
            'registerMerkleRoot(uint8,bytes32)')
                if fail register_revert; then status=0x0; else
                    touch "$STUB_STATE/live/$5"
                    echo "$5" >>"$STUB_STATE/registered"
                fi ;;
            'revokeMerkleRoot(uint8,bytes32)') fail stuck_revoke || rm "$STUB_STATE/live/$5" ;;
            'invalidateAttestation(bytes32)') touch "$STUB_STATE/invalid/$4" ;;
            *) echo "stub cast: unexpected send $3" >&2; exit 99 ;;
        esac
        printf '{"transactionHash":"0x%064x","status":"%s"}\n' "$(wc -l <"$STUB_LOG")" "$status" ;;
    *) echo "stub cast: unexpected $*" >&2; exit 99 ;;
esac
STUB

# node scripts/sanctions-tree.ts root <list>: the recorded root, as the real rebuild prints it.
cat >"$WORK/bin/node" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'node %s\n' "$*" >>"$STUB_LOG"
[[ "$1 $2" == "scripts/sanctions-tree.ts root" ]] || { echo "stub node: unexpected $*" >&2; exit 99; }
[[ "${STUB_FAIL:-}" == rebuild_fails ]] && { echo 'sanctions-tree: rebuilt root differs' >&2; exit 1; }
jq -r .root "$3"
STUB

# curl <published url>: the repo copy of the file, or something else when unpublished.
cat >"$WORK/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'curl %s\n' "$*" >>"$STUB_LOG"
[[ "${STUB_FAIL:-}" == unpublished ]] && { echo '404: Not Found'; exit 0; }
url="${@: -1}"
cat "${url#https://published.invalid/}"
STUB
chmod +x "$WORK/bin/cast" "$WORK/bin/node" "$WORK/bin/curl"

# --- harness -----------------------------------------------------------------
failures=0
case_no=0

# run_case <name> <failure or ""> <live roots, space-separated> <want: ok|fail>
#          <expected output regex> <check> <script args...>
# <check> is a bash condition evaluated afterwards with $dir, $out and $log set.
run_case() {
    local name="$1" failure="$2" live="$3" want="$4" pattern="$5" check="$6"
    shift 6
    case_no=$((case_no + 1))
    local dir="$WORK/case-$case_no" r
    mkdir -p "$dir/repo/scripts" "$dir/repo/deployments/config" "$dir/state/live" "$dir/state/invalid"
    cp "$REPO/scripts/sanctions-root.sh" "$dir/repo/scripts/"
    cp "$REPO/deployments/84532.json" "$dir/repo/deployments/"
    cp "$REPO/deployments/config/sanctions-demo-testnet.json" "$dir/repo/deployments/config/"
    printf '%s\n' "${SEED_REG:-[]}" >"$dir/repo/deployments/config/sanctions-registrations.json"
    jq -n --arg r "$OLD" --arg a "$STAYED" \
        '{root: $r, source: {downloadedAt: "2026-12-07T10:00:00Z", publishDate: "12/07/2026", sha256: "aa"}, addresses: [$a]}' \
        >"$dir/repo/deployments/config/sanctions-ofac-sdn-2026-12-07-aaaaaaaa.json"
    jq -n --arg r "$NEW" --arg a "$STAYED" --arg b "$ADDED" \
        '{root: $r, source: {downloadedAt: "2026-12-08T10:00:00Z", publishDate: "12/08/2026", sha256: "bb"}, addresses: [$a, $b]}' \
        >"$dir/repo/deployments/config/sanctions-ofac-sdn-2026-12-08-bbbbbbbb.json"
    : >"$dir/state/registered" && : >"$dir/keystore" && : >"$dir/password" && : >"$dir/log"
    for r in $live; do
        touch "$dir/state/live/$r"
        echo "$r" >>"$dir/state/registered"
    done

    local out rc=0
    out="$(
        cd "$dir/repo"
        PATH="$WORK/bin:$PATH" STUB_LOG="$dir/log" STUB_STATE="$dir/state" STUB_FAIL="$failure" \
            STUB_ADDED="$ADDED" STUB_PH6="$PH6" STUB_PH1="$PH1" LOG_CHUNK=50 PUBLISHED_BASE=https://published.invalid/ \
            REGISTRAR_KEYSTORE="$dir/keystore" REGISTRAR_PASSWORD_FILE="$dir/password" \
            GUARDIAN_KEYSTORE="$dir/keystore" GUARDIAN_PASSWORD_FILE="$dir/password" \
            "$dir/repo/scripts/sanctions-root.sh" "$@" 2>&1
    )" || rc=$?
    local log
    log="$(cat "$dir/log")"

    local problems=()
    [[ "$want" == ok && $rc -ne 0 ]] && problems+=("exit $rc, want 0")
    [[ "$want" == fail && $rc -eq 0 ]] && problems+=("exit 0, want non-zero")
    grep -qE "$pattern" <<<"$out" || problems+=("output does not match /$pattern/")
    eval "$check" || problems+=("check failed: $check")

    if ((${#problems[@]} == 0)); then
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s: %s\n----\n%s\n----\n' "$name" "${problems[*]}" "$out"
        failures=$((failures + 1))
    fi
}

NEW_LIST=deployments/config/sanctions-ofac-sdn-2026-12-08-bbbbbbbb.json
OLD_LIST=deployments/config/sanctions-ofac-sdn-2026-12-07-aaaaaaaa.json
REG=deployments/config/sanctions-registrations.json
sends() { grep -c '^cast send' <<<"$log" || true; }
only_live() { [[ "$(ls "$dir/state/live")" == "$1" ]]; }

run_case "latest picks the newest download" "" "" ok "^$NEW_LIST\$" 'true' latest

run_case "first rotation registers, checks, then revokes the demo root" "" "$DEMO" ok "only live root: $NEW" \
    'only_live $NEW && [[ $(grep -n "^cast send" <<<"$log" | grep -o "registerMerkleRoot\|revokeMerkleRoot" | tr "\n" " ") == "registerMerkleRoot revokeMerkleRoot " ]] &&
     [[ $(jq -c ".[0] | [.chainId, .root, .list, .live, (.revoked | map(.root)), (.registerTx | test(\"^0x\"))]" "$dir/repo/$REG") == "[84532,\"$NEW\",\"$NEW_LIST\",[\"$NEW\"],[\"$DEMO\"],true]" ]]' \
    rotate http://rpc.invalid "$NEW_LIST"

run_case "rotation revokes every other live root" "" "$DEMO $OLD" ok "only live root: $NEW" \
    'only_live $NEW && [[ $(sends) == 3 ]]' rotate http://rpc.invalid "$NEW_LIST"

run_case "already the only live root: sends nothing" "" "$NEW" ok "nothing to send" \
    '[[ $(sends) == 0 ]] && [[ $(jq length "$dir/repo/$REG") == 0 ]]' rotate http://rpc.invalid "$NEW_LIST"

run_case "half-finished run: revokes without registering again" "" "$OLD $NEW" ok "only live root: $NEW" \
    'only_live $NEW && [[ $(sends) == 1 ]] && grep -q "revokeMerkleRoot" <<<"$log"' rotate http://rpc.invalid "$NEW_LIST"

run_case "failed registration revokes nothing" register_revert "$DEMO" fail "registerMerkleRoot\\(uint8,bytes32\\) reverted" \
    'only_live $DEMO && ! grep -q revokeMerkleRoot <<<"$log"' rotate http://rpc.invalid "$NEW_LIST"

run_case "unpublished list: no transaction" unpublished "$DEMO" fail "is not published" \
    '[[ $(sends) == 0 ]]' rotate http://rpc.invalid "$NEW_LIST"

run_case "list that does not rebuild: no transaction" rebuild_fails "$DEMO" fail "does not rebuild" \
    '[[ $(sends) == 0 ]]' rotate http://rpc.invalid "$NEW_LIST"

run_case "RPC failure reading roots: no transaction" rpc_valid "$DEMO" fail "." \
    '[[ $(sends) == 0 ]]' rotate http://rpc.invalid "$NEW_LIST"

run_case "keystore without REGISTRAR_ROLE: no transaction" no_role "$DEMO" fail "does not hold REGISTRAR_ROLE" \
    '[[ $(sends) == 0 ]]' rotate http://rpc.invalid "$NEW_LIST"

run_case "revoked root still live: fails" stuck_revoke "$DEMO" fail "still live" \
    '[[ $(jq length "$dir/repo/$REG") == 0 ]]' rotate http://rpc.invalid "$NEW_LIST"

# OLD rotated in, then NEW: invalidate compares NEW's list with OLD's.
ROTATED="$(jq -cn --arg o "$OLD" --arg ol "$OLD_LIST" --arg n "$NEW" --arg nl "$NEW_LIST" \
    '[{chainId: 84532, root: $o, list: $ol, block: 68796650, live: [$o]},
      {chainId: 84532, root: $n, list: $nl, block: 68796660, live: [$n]}]')"

SEED_REG="$ROTATED" run_case "check lists the newly listed address's live 0x06 attestation" "" "$NEW" ok \
    "1 newly listed since $OLD_LIST" \
    '[[ $(sends) == 0 ]] && grep -q "proofHash $PH6" <<<"$out" && ! grep -q "$PH1" <<<"$out"' \
    invalidate http://rpc.invalid "$NEW_LIST" --check

SEED_REG="$ROTATED" run_case "GUARDIAN invalidates only the 0x06 attestation" "" "$NEW" ok "^1 live 0x06 attestation" \
    '[[ $(sends) == 1 ]] && [[ -f "$dir/state/invalid/$PH6" && ! -f "$dir/state/invalid/$PH1" ]]' \
    invalidate http://rpc.invalid "$NEW_LIST"

run_case "first rotation: every address is new against the demo list" "" "$NEW" ok \
    "2 newly listed since deployments/config/sanctions-demo-testnet.json" \
    '[[ $(sends) == 1 ]] && [[ -f "$dir/state/invalid/$PH6" ]]' \
    invalidate http://rpc.invalid "$NEW_LIST"

run_case "invalidate refuses while another root is live" "" "$NEW $OLD" fail "rotate first" \
    '[[ $(sends) == 0 ]]' invalidate http://rpc.invalid "$NEW_LIST"

if ((failures > 0)); then
    printf '%d of %d case(s) failed\n' "$failures" "$case_no"
    exit 1
fi
printf 'all %d cases passed\n' "$case_no"
