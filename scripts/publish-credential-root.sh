#!/usr/bin/env bash
# Publish one provider credential root, signed by the provider's signing daemon
# (@xochi/provider, HSM-backed DigestSigner) and broadcast by the provider's publisher.
# Wraps the three PublishCredentialRoot.s.sol steps of docs/DEPLOYMENT.md, step 4,
# with pre- and post-checks. See docs/DEPLOYMENT.md "Credential roots".
#
# Usage: scripts/publish-credential-root.sh <rpc> [--check]
#   <rpc>    foundry.toml alias (base_sepolia, sepolia) or URL
#   --check  stop after the daemon has signed and the signature verified; no broadcast
#
# Env (addresses and paths only; no key material):
#   PROVIDER_ID                  provider whose root this is
#   CREDENTIAL_ROOT              bytes32 root (BN254 field element), never published before
#   CREDENTIAL_CID               where the tree lives (test issuer: credential-tree.ts "cid")
#   PROVIDER_<id>_PUBLISHER      publisher EOA (as in .env)
#   PUBLISHER_KEYSTORE           Foundry keystore of that publisher
#   PUBLISHER_PASSWORD_FILE      its password file
#   SIGNER_DAEMON_URL            daemon pinned to this chain and Oracle, e.g. http://127.0.0.1:8561
#   SIGNER_ROOT_API_KEY_FILE     file holding the daemon's SIGNER_CREDENTIAL_ROOT_API_KEY
#   CREDENTIAL_VALIDITY_SECONDS  optional signing window length, default 1800
#                                (must stay under the daemon's SIGNER_CREDENTIAL_ROOT_MAX_VALIDITY_SECONDS)
#   FORGE                        optional forge binary
set -euo pipefail

die() {
    printf 'publish-credential-root: %s\n' "$*" >&2
    exit 1
}

require_env() {
    local name
    for name in "$@"; do
        [[ -n "${!name:-}" ]] || die "$name is not set"
    done
}

# curl_auth_config <key file>: print a curl config line carrying the bearer key
# from <key file> (one trailing newline ignored), for `curl --config -`.
curl_auth_config() {
    local key
    key="$(tr -d '\n' <"$1")" || return 1
    [[ -n "$key" && "$key" != *[[:space:]\"\\]* ]] || {
        printf 'curl_auth_config: %s is empty or holds whitespace, quotes or backslashes\n' "$1" >&2
        return 1
    }
    printf 'header = "Authorization: Bearer %s"\n' "$key"
}

lower() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

[[ $# -ge 1 ]] || die "usage: $0 <rpc> [--check]"
rpc="$1"
check_only=false
[[ "${2:-}" == "--check" ]] && check_only=true

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"
# shellcheck source=scripts/lib/cast-uint.sh
source scripts/lib/cast-uint.sh
FORGE="${FORGE:-forge}"

require_env PROVIDER_ID CREDENTIAL_ROOT CREDENTIAL_CID PUBLISHER_KEYSTORE PUBLISHER_PASSWORD_FILE \
    SIGNER_DAEMON_URL SIGNER_ROOT_API_KEY_FILE
publisher_var="PROVIDER_${PROVIDER_ID}_PUBLISHER"
require_env "$publisher_var"
publisher="${!publisher_var}"
[[ -r "$SIGNER_ROOT_API_KEY_FILE" ]] || die "cannot read SIGNER_ROOT_API_KEY_FILE"
curl_auth_config "$SIGNER_ROOT_API_KEY_FILE" >/dev/null || die "SIGNER_ROOT_API_KEY_FILE does not hold a usable bearer key"

chain_id="$(cast chain-id --rpc-url "$rpc")"
case "$chain_id" in
    84532) gas_args=() ;;
    # Glamsterdam (EIP-8037) on Sepolia; forge 1.5.1 simulates pre-fork gas (docs/DEPLOYMENT.md).
    11155111) gas_args=(--gas-estimate-multiplier 800) ;;
    *) die "chain $chain_id is not a testnet this script publishes to" ;;
esac
address_file="deployments/${chain_id}.json"
[[ -f "$address_file" ]] || die "no $address_file"
oracle="$(jq -r '.contracts.ERC8262Oracle' "$address_file")"

# Pre-checks against the live Oracle.
keystore_addr="$(cast wallet address --keystore "$PUBLISHER_KEYSTORE" --password-file "$PUBLISHER_PASSWORD_FILE")"
[[ "$(lower "$keystore_addr")" == "$(lower "$publisher")" ]] || die "keystore is $keystore_addr, not $publisher"
onchain_publisher="$(cast call "$oracle" 'getProviderPublisher(uint256)(address)' "$PROVIDER_ID" --rpc-url "$rpc")"
[[ "$(lower "$onchain_publisher")" == "$(lower "$publisher")" ]] ||
    die "provider $PROVIDER_ID publisher on-chain is $onchain_publisher"
onchain_signer="$(cast call "$oracle" 'getCredentialSigner(uint256)(address)' "$PROVIDER_ID" --rpc-url "$rpc")"
if cast call "$oracle" 'getCredentialRoot(bytes32)' "$CREDENTIAL_ROOT" --rpc-url "$rpc" >/dev/null 2>&1; then
    die "root $CREDENTIAL_ROOT was already published on $chain_id (the Oracle refuses a repeat; use a new epoch)"
fi
curl -fsS "$SIGNER_DAEMON_URL/healthz" >/dev/null || die "signing daemon at $SIGNER_DAEMON_URL is not healthy"

# Step a: digest and request body (no broadcast). The window starts a minute back so
# a chain clock slightly behind the local one still falls inside it.
now="$(date +%s)"
CREDENTIAL_NOT_BEFORE=$((now - 60))
CREDENTIAL_NOT_AFTER=$((now + ${CREDENTIAL_VALIDITY_SECONDS:-1800}))
export CREDENTIAL_NOT_BEFORE CREDENTIAL_NOT_AFTER
unset CREDENTIAL_SIGNATURE CREDENTIAL_SIGNER_DEV_KEY
request="$("$FORGE" script script/PublishCredentialRoot.s.sol --rpc-url "$rpc" 2>&1)" ||
    die "PublishCredentialRoot (request step) failed: $request"
digest="$(printf '%s\n' "$request" | awk '/CredentialRootPublication digest:/ {print $3}')"
body="$(printf '%s\n' "$request" | grep -A1 'POST /sign-credential-root body:' | tail -1 | sed 's/^ *//')"
[[ -n "$digest" && -n "$body" ]] || die "could not read the digest or request body"

# Step b: the daemon signs (each digest at most once; a repeat is 409 REPLAY_REFUSED).
# The bearer key goes to curl as a config file on stdin, never on its command line
# (where any local user could read it from the process list).
response="$(curl_auth_config "$SIGNER_ROOT_API_KEY_FILE" |
    curl -fsS --config - -X POST "$SIGNER_DAEMON_URL/sign-credential-root" \
        -H 'Content-Type: application/json' -d "$body")" || die "daemon refused to sign"
[[ "$(jq -r .digest <<<"$response")" == "$digest" ]] || die "daemon signed a different digest"
[[ "$(lower "$(jq -r .signer <<<"$response")")" == "$(lower "$onchain_signer")" ]] ||
    die "daemon key is $(jq -r .signer <<<"$response"), on-chain credential signer is $onchain_signer"
CREDENTIAL_SIGNATURE="$(jq -r .signature <<<"$response")"
export CREDENTIAL_SIGNATURE
printf 'chain %s oracle %s provider %s\nroot %s\ncid %s\ndigest %s signed by %s\n' \
    "$chain_id" "$oracle" "$PROVIDER_ID" "$CREDENTIAL_ROOT" "$CREDENTIAL_CID" "$digest" "$onchain_signer"

if [[ "$check_only" == true ]]; then
    printf 'check only: daemon signed the expected digest with the registered signer key; nothing broadcast (this digest is now spent in the daemon ledger)\n'
    exit 0
fi

# Step c: the script re-verifies the signature against the registered signer, then broadcasts.
"$FORGE" script script/PublishCredentialRoot.s.sol --rpc-url "$rpc" \
    --keystore "$PUBLISHER_KEYSTORE" --password-file "$PUBLISHER_PASSWORD_FILE" \
    --sender "$publisher" --broadcast --slow "${gas_args[@]}" >/dev/null ||
    die "broadcast failed; see broadcast/PublishCredentialRoot.s.sol/$chain_id/run-latest.json"

run="broadcast/PublishCredentialRoot.s.sol/$chain_id/run-latest.json"
tx="$(jq -r '.receipts[-1].transactionHash // empty' "$run" 2>/dev/null || true)"
[[ "$tx" =~ ^0x[0-9a-fA-F]{64}$ ]] ||
    die "broadcast reported success but $run has no transaction hash; check the publisher's latest transaction"
# Print the hash first: everything below is a read, and a failed read must not hide it.
printf 'tx %s\n' "$tx"

after_broadcast() {
    die "published in $tx, but $1; the root may already be live: check isValidCredentialRoot($CREDENTIAL_ROOT) on $chain_id"
}
valid="$(cast call "$oracle" 'isValidCredentialRoot(bytes32)(bool)' "$CREDENTIAL_ROOT" --rpc-url "$rpc")" ||
    after_broadcast "reading isValidCredentialRoot failed (RPC)"
[[ "$valid" == true ]] || die "published in $tx but isValidCredentialRoot is $valid"
# CredentialRootInfo is (providerId, registeredAt, revoked); registeredAt is the second word.
info="$(cast call "$oracle" 'getCredentialRoot(bytes32)' "$CREDENTIAL_ROOT" --rpc-url "$rpc")" ||
    after_broadcast "reading getCredentialRoot failed (RPC)"
[[ "$info" =~ ^0x[0-9a-fA-F]{192}$ ]] || after_broadcast "getCredentialRoot returned an unexpected value"
registered="$(cast to-dec "0x${info:66:64}")" || after_broadcast "decoding registeredAt failed"
ttl_raw="$(cast call "$oracle" 'CREDENTIAL_ROOT_TTL()(uint256)' --rpc-url "$rpc")" ||
    after_broadcast "reading CREDENTIAL_ROOT_TTL failed (RPC)"
ttl="$(cast_uint "$ttl_raw")" || after_broadcast "CREDENTIAL_ROOT_TTL is not a uint: $ttl_raw"
registered="$(cast_uint "$registered")" || after_broadcast "registeredAt is not a uint"
expires=$((registered + ttl))
printf 'isValidCredentialRoot true; expires %s (unix %s)\n' \
    "$(date -u -r "$expires" '+%Y-%m-%d %H:%M UTC' 2>/dev/null || date -u -d "@$expires" '+%Y-%m-%d %H:%M UTC')" \
    "$expires"
