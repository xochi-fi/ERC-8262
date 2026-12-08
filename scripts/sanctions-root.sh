#!/usr/bin/env bash
# Rotate the NON_MEMBERSHIP (0x06) sanctions root on a v4 Oracle, fail closed.
# See docs/DEPLOYMENT.md "v4: OFAC sanctions root" for the daily procedure.
#
# Usage:
#   scripts/sanctions-root.sh latest
#       print the newest committed list (deployments/config/sanctions-ofac-sdn-*.json,
#       by source.downloadedAt)
#   scripts/sanctions-root.sh live <rpc>
#       print every 0x06 root the Oracle accepts now
#   scripts/sanctions-root.sh rotate <rpc> <list.json>
#       REGISTRAR: make the list's root the only live 0x06 root (register it, check it is
#       live, then revoke every other live root), and append the result to
#       deployments/config/sanctions-registrations.json
#   scripts/sanctions-root.sh invalidate <rpc> <list.json> [--check]
#       GUARDIAN: invalidate every live 0x06 attestation of an address that <list.json>
#       adds to the list rotated out before it (the last other root recorded for this
#       chain in sanctions-registrations.json, else the demo list); --check lists them
#       and sends nothing. Idempotent, so it can run after every rotate.
#
#   <rpc>  foundry.toml alias (base_sepolia, sepolia) or URL
#
# Env (addresses and paths only; no key material):
#   REGISTRAR_KEYSTORE, REGISTRAR_PASSWORD_FILE   rotate
#   GUARDIAN_KEYSTORE, GUARDIAN_PASSWORD_FILE     invalidate (not with --check)
#   PUBLISHED_BASE   where clients fetch lists; rotate refuses a list not served there
#                    byte for byte (default https://raw.githubusercontent.com/xochi-fi/ERC-8262/main/)
#   LOG_CHUNK        eth_getLogs block range per request (default 2000)
#   NODE             node binary, 23.6+ (default node)
set -euo pipefail
# Command substitutions fail the script too (a failed RPC read must never read as "no").
shopt -s inherit_errexit

die() {
    printf 'sanctions-root: %s\n' "$*" >&2
    exit 1
}

require_env() {
    local name
    for name in "$@"; do
        [[ -n "${!name:-}" ]] || die "$name is not set"
    done
}

lower() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"
NODE="${NODE:-node}"
LOG_CHUNK="${LOG_CHUNK:-2000}"
PUBLISHED_BASE="${PUBLISHED_BASE:-https://raw.githubusercontent.com/xochi-fi/ERC-8262/main/}"
REGISTRATIONS=deployments/config/sanctions-registrations.json
NON_MEMBERSHIP=6
BYTES32='^0x[0-9a-f]{64}$'

# chain_setup <rpc>: set chain_id, oracle and deploy_block for a v4 chain.
chain_setup() {
    chain_id="$(cast chain-id --rpc-url "$1")"
    case "$chain_id" in
        84532) deploy_block=68796619 ;;
        11155111) deploy_block=12291406 ;;
        *) die "chain $chain_id is not a v4 testnet" ;;
    esac
    oracle="$(jq -r '.contracts.ERC8262Oracle' "deployments/$chain_id.json")"
    [[ "$oracle" =~ ^0x[0-9a-fA-F]{40}$ ]] || die "no Oracle in deployments/$chain_id.json"
}

# bool_call <sig> <args...>: a bool view of the Oracle; dies unless it reads true or false.
# Assign it (v="$(bool_call ...)") so that a failure stops the script.
bool_call() {
    local v
    v="$(cast call "$oracle" "$@" --rpc-url "$rpc")"
    [[ "$v" == true || "$v" == false ]] || die "cast call $1 returned '$v'"
    printf '%s\n' "$v"
}

is_valid_root() {
    bool_call 'isValidMerkleRoot(uint8,bytes32)(bool)' "$NON_MEMBERSHIP" "$1"
}

# live_roots [root...]: every 0x06 root the Oracle accepts now, one per line, sorted.
# The candidates are the given roots, the roots live at the last recorded rotation on
# this chain and every root registered since (MerkleRootRegistered logs, the last chunk
# up to "latest"); each is then read from the Oracle.
live_roots() {
    local from candidates head to r valid
    from="$(jq -r --argjson c "$chain_id" '[.[] | select(.chainId == $c)] | last | .block // empty' "$REGISTRATIONS")"
    candidates="$(jq -r --argjson c "$chain_id" '[.[] | select(.chainId == $c)] | last | .live // [] | .[]' "$REGISTRATIONS")"
    candidates+=$'\n'"$(printf '%s\n' "$@")"
    from="${from:-$deploy_block}"
    head="$(cast block-number --rpc-url "$rpc")"
    while ((from <= head)); do
        to=$((from + LOG_CHUNK - 1))
        ((to >= head)) && to=latest
        candidates+=$'\n'"$(cast logs --from-block "$from" --to-block "$to" --address "$oracle" \
            'MerkleRootRegistered(uint8 indexed,bytes32 indexed)' "$NON_MEMBERSHIP" --rpc-url "$rpc" --json |
            jq -r '.[].topics[2]')"
        [[ "$to" == latest ]] && break
        from=$((to + 1))
    done
    for r in $(printf '%s\n' "$candidates" | tr '[:upper:]' '[:lower:]' | grep -E "$BYTES32" | sort -u); do
        valid="$(is_valid_root "$r")"
        [[ "$valid" == true ]] && printf '%s\n' "$r"
    done
    return 0
}

# send <keystore> <password file> <sig> <args...>: broadcast, print the tx hash, fail
# unless the receipt has status 1.
send() {
    local keystore="$1" password="$2" receipt
    shift 2
    receipt="$(cast send "$oracle" "$@" --keystore "$keystore" --password-file "$password" \
        --rpc-url "$rpc" --json)" || die "cast send $1 failed"
    [[ "$(jq -r .status <<<"$receipt")" == 0x1 ]] || die "$1 reverted: $(jq -r .transactionHash <<<"$receipt")"
    jq -r .transactionHash <<<"$receipt"
}

# require_role <role getter> <keystore> <password file>
require_role() {
    local who role
    who="$(cast wallet address --keystore "$2" --password-file "$3")"
    role="$(cast call "$oracle" "$1()(bytes32)" --rpc-url "$rpc")"
    [[ "$(cast call "$oracle" 'hasRole(bytes32,address)(bool)' "$role" "$who" --rpc-url "$rpc")" == true ]] ||
        die "$who does not hold $1 on $chain_id"
}

# list_root <list.json>: rebuild the list's root (checks its shape too) and print it.
list_root() {
    local root
    root="$("$NODE" scripts/sanctions-tree.ts root "$1")" || die "$1 does not rebuild"
    [[ "$root" =~ $BYTES32 && "$root" == "$(jq -r .root "$1")" ]] || die "$1 rebuilds to '$root', not its recorded root"
    printf '%s\n' "$root"
}

cmd_latest() {
    local f best="" best_at="" at
    for f in deployments/config/sanctions-ofac-sdn-*.json; do
        [[ -f "$f" ]] || continue
        at="$(jq -r .source.downloadedAt "$f")"
        [[ -z "$best" || "$at" > "$best_at" ]] && best="$f" best_at="$at"
    done
    [[ -n "$best" ]] || die "no committed list"
    printf '%s\n' "$best"
}

cmd_rotate() {
    local list="$1" root live stale r tx register_tx=null revoked='[]' after
    require_env REGISTRAR_KEYSTORE REGISTRAR_PASSWORD_FILE
    [[ -f "$list" ]] || die "no $list"
    list="$(realpath --relative-to="$REPO_ROOT" "$list")"
    root="$(list_root "$list")"
    # Clients build witnesses only from the published file: never leave a root live
    # that nobody else can prove against.
    curl -fsS --max-time 60 "$PUBLISHED_BASE$list" | cmp -s - "$list" ||
        die "$list is not published at $PUBLISHED_BASE$list (merge it first)"
    require_role REGISTRAR_ROLE "$REGISTRAR_KEYSTORE" "$REGISTRAR_PASSWORD_FILE"

    live="$(live_roots "$root")"
    printf 'chain %s oracle %s\nroot %s (%s)\nlive before: %s\n' "$chain_id" "$oracle" "$root" "$list" "${live//$'\n'/ }"
    if [[ "$live" == "$root" ]]; then
        printf 'already the only live root; nothing to send\n'
        return 0
    fi
    if ! grep -qx "$root" <<<"$live"; then
        register_tx="$(send "$REGISTRAR_KEYSTORE" "$REGISTRAR_PASSWORD_FILE" \
            'registerMerkleRoot(uint8,bytes32)' "$NON_MEMBERSHIP" "$root")"
        printf 'registered: %s\n' "$register_tx"
        [[ "$(is_valid_root "$root")" == true ]] || die "registered in $register_tx but $root is not live; nothing revoked"
        register_tx="\"$register_tx\""
    fi
    stale="$(grep -vx "$root" <<<"$live" || true)"
    for r in $stale; do
        tx="$(send "$REGISTRAR_KEYSTORE" "$REGISTRAR_PASSWORD_FILE" 'revokeMerkleRoot(uint8,bytes32)' "$NON_MEMBERSHIP" "$r")"
        printf 'revoked %s: %s\n' "$r" "$tx"
        [[ "$(is_valid_root "$r")" == false ]] || die "revoked $r in $tx but it is still live"
        revoked="$(jq -c --arg r "$r" --arg tx "$tx" '. + [{root: $r, tx: $tx}]' <<<"$revoked")"
    done
    after="$(live_roots "$root")"
    [[ "$after" == "$root" ]] || die "live after rotation: ${after//$'\n'/ } (expected only $root)"

    jq --argjson c "$chain_id" --arg o "$oracle" --arg root "$root" --arg list "$list" \
        --arg date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson block "$(cast block-number --rpc-url "$rpc")" \
        --argjson reg "$register_tx" --argjson revoked "$revoked" \
        --slurpfile l "$list" \
        '. + [{date: $date, chainId: $c, oracle: $o, root: $root, list: $list,
               publishDate: $l[0].source.publishDate, sha256: $l[0].source.sha256,
               registerTx: $reg, revoked: $revoked, block: $block, live: [$root]}]' \
        "$REGISTRATIONS" >"$REGISTRATIONS.tmp"
    mv "$REGISTRATIONS.tmp" "$REGISTRATIONS"
    printf 'only live root: %s (recorded in %s)\n' "$root" "$REGISTRATIONS"
}

# word <hex> <i>: the i-th 32-byte word of ABI-encoded return data.
word() {
    printf '0x%s\n' "${1:2+64*$2:64}"
}

cmd_invalidate() {
    local list="$1" check="$2" prev root live added a j hist n i ph att pt valid found=0 tx
    [[ "$check" == true ]] || require_env GUARDIAN_KEYSTORE GUARDIAN_PASSWORD_FILE
    root="$(list_root "$list")"
    live="$(live_roots "$root")"
    [[ "$live" == "$root" ]] || die "$list's root is not the only live root (${live//$'\n'/ }); rotate first"
    [[ "$check" == true ]] || require_role GUARDIAN_ROLE "$GUARDIAN_KEYSTORE" "$GUARDIAN_PASSWORD_FILE"
    prev="$(jq -r --argjson c "$chain_id" --arg r "$root" \
        '[.[] | select(.chainId == $c and .root != $r)] | last | .list // empty' "$REGISTRATIONS")"
    prev="${prev:-deployments/config/sanctions-demo-testnet.json}"
    # The demo list (the first rotation's previous list) records leaves, not addresses.
    added="$(jq -rn --slurpfile p "$prev" --slurpfile l "$list" \
        '($l[0].addresses | map(ascii_downcase)) - ($p[0].addresses // [$p[0].leaves[1:-1][].value] | map(ascii_downcase)) | .[]')"
    printf 'chain %s: %s newly listed since %s\n' "$chain_id" "$(grep -c . <<<"$added" || true)" "$prev"
    for a in $added; do
        for j in 0 1 2 3 4; do
            hist="$(cast call "$oracle" 'getAttestationHistory(address,uint8)' "$a" "$j" --rpc-url "$rpc")"
            [[ "$hist" =~ ^0x([0-9a-f]{64})+$ ]] || die "getAttestationHistory($a, $j) returned '$hist'"
            n="$(cast to-dec "$(word "$hist" 1)")"
            for ((i = 0; i < n; i++)); do
                ph="$(word "$hist" $((2 + i)))"
                att="$(cast call "$oracle" 'getHistoricalProof(bytes32)' "$ph" --rpc-url "$rpc")"
                [[ "$att" =~ ^0x[0-9a-f]{640}$ ]] || die "getHistoricalProof($ph) returned '$att'"
                # ComplianceAttestation: subject, jurisdictionId, proofType, ...
                pt="$(cast to-dec "$(word "$att" 2)")"
                [[ "$pt" == "$NON_MEMBERSHIP" ]] || continue
                valid="$(bool_call 'isAttestationValid(bytes32)(bool)' "$ph")"
                [[ "$valid" == true ]] || continue
                found=$((found + 1))
                if [[ "$check" == true ]]; then
                    printf 'live 0x06 attestation: %s jurisdiction %s proofHash %s\n' "$a" "$j" "$ph"
                    continue
                fi
                tx="$(send "$GUARDIAN_KEYSTORE" "$GUARDIAN_PASSWORD_FILE" 'invalidateAttestation(bytes32)' "$ph")"
                valid="$(bool_call 'isAttestationValid(bytes32)(bool)' "$ph")"
                [[ "$valid" == false ]] ||
                    die "invalidated $ph in $tx but it is still valid"
                printf 'invalidated %s jurisdiction %s proofHash %s: %s\n' "$a" "$j" "$ph" "$tx"
            done
        done
    done
    printf '%s live 0x06 attestation(s) of newly listed addresses%s\n' "$found" "$([[ "$check" == true ]] && echo ' (check only)')"
}

case "${1:-}" in
    latest)
        [[ $# -eq 1 ]] || die "usage: $0 latest"
        cmd_latest
        ;;
    live)
        [[ $# -eq 2 ]] || die "usage: $0 live <rpc>"
        rpc="$2"
        chain_setup "$rpc"
        live_roots
        ;;
    rotate)
        [[ $# -eq 3 ]] || die "usage: $0 rotate <rpc> <list.json>"
        rpc="$2"
        chain_setup "$rpc"
        cmd_rotate "$3"
        ;;
    invalidate)
        [[ $# -eq 3 || ($# -eq 4 && "${4:-}" == --check) ]] || die "usage: $0 invalidate <rpc> <list.json> [--check]"
        rpc="$2"
        chain_setup "$rpc"
        cmd_invalidate "$3" "$([[ "${4:-}" == --check ]] && echo true || echo false)"
        ;;
    *) die "usage: $0 latest | live <rpc> | rotate <rpc> <list.json> | invalidate <rpc> <list.json> [--check]" ;;
esac
