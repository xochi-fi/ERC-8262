#!/usr/bin/env bash
# End-to-end test of scripts/publish-credential-root.sh against stub cast, forge
# and curl (no chain, daemon or keystore). Each case runs the real script in a
# throwaway copy of the repo layout it needs, so the stub broadcast never touches
# the committed broadcast/ files.
#
# Run: scripts/test-publish-credential-root.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PUBLISHER=0x295549B486Ace7ca2DA74CAFc03A0D25245da9D3
SIGNER=0x2d14898c63FddD059632B709A6ffeCdBD3f23D1f
ROOT=0x08c8a40c9ba83e70d08143d8d5e8284025e16551ca971bc164ff142b7cdb3bf6
DIGEST=0x71fb1ce626da53f8cd7d5780d58beddf9d9127425c7f8dab91fcab0bffcd168e
TX=0x209bced0ca75a139c480e20d6e3e3f92c73f4847277aeafa1361173cd9867b66
BEARER=test-root-bearer-key-0123456789abcdef
REGISTERED=1796514800
TTL=172800

# --- stubs -------------------------------------------------------------------
# Behaviour is chosen by $STUB_FAIL (one failure name per case); every stub call
# is appended to $STUB_LOG with its full argv.
mkdir -p "$WORK/bin"

cat >"$WORK/bin/cast" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'cast %s\n' "$*" >>"$STUB_LOG"
fail() { [[ "${STUB_FAIL:-}" == "$1" ]]; }
case "$1" in
    chain-id) printf '%s\n' "${STUB_CHAIN_ID:-84532}" ;;
    wallet) fail keystore_mismatch && echo 0x000000000000000000000000000000000000dEaD || echo "$STUB_PUBLISHER" ;;
    to-dec) printf '%d\n' "$((16#${2#0x}))" ;;
    call)
        sig="$3"
        case "$sig" in
            'getProviderPublisher(uint256)(address)')
                fail publisher_mismatch && echo 0x000000000000000000000000000000000000bEEF || echo "$STUB_PUBLISHER" ;;
            'getCredentialSigner(uint256)(address)') echo "$STUB_SIGNER" ;;
            'getCredentialRoot(bytes32)')
                if [[ -f "$STUB_STATE/broadcast" ]] || fail already_published; then
                    fail rpc_info && exit 1
                    printf '0x%064x%064x%064x\n' 1 "$STUB_REGISTERED" 0
                else
                    echo 'Error: execution reverted: UnknownCredentialRoot' >&2
                    exit 1
                fi ;;
            'isValidCredentialRoot(bytes32)(bool)')
                fail rpc_valid && { echo 'Error: HTTP error 502' >&2; exit 1; }
                fail not_valid && echo false || echo true ;;
            'CREDENTIAL_ROOT_TTL()(uint256)')
                fail rpc_ttl && exit 1
                echo '172800 [1.728e5]' ;;
            *) echo "stub cast: unexpected call $sig" >&2; exit 99 ;;
        esac ;;
    *) echo "stub cast: unexpected $*" >&2; exit 99 ;;
esac
STUB

cat >"$WORK/bin/forge" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'forge %s\n' "$*" >>"$STUB_LOG"
if [[ " $* " == *" --broadcast "* ]]; then
    [[ "${STUB_FAIL:-}" == broadcast ]] && exit 1
    chain="$(cast chain-id)"
    mkdir -p "broadcast/PublishCredentialRoot.s.sol/$chain"
    if [[ "${STUB_FAIL:-}" == no_tx_hash ]]; then
        echo '{"receipts":[]}' >"broadcast/PublishCredentialRoot.s.sol/$chain/run-latest.json"
    else
        printf '{"receipts":[{"transactionHash":"%s"}]}\n' "$STUB_TX" \
            >"broadcast/PublishCredentialRoot.s.sol/$chain/run-latest.json"
    fi
    touch "$STUB_STATE/broadcast"
    exit 0
fi
[[ "${STUB_FAIL:-}" == request ]] && { echo 'Error: script failed' ; exit 1; }
cat <<OUT
== Logs ==
  CredentialRootPublication digest: $STUB_DIGEST
  POST /sign-credential-root body:
  {"chainId":84532,"root":"$STUB_ROOT"}
OUT
STUB

cat >"$WORK/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'curl %s\n' "$*" >>"$STUB_LOG"
if [[ " $* " == *" --config - "* ]]; then
    cat >"$STUB_STATE/curl-config"
fi
case "$*" in
    */healthz*) [[ "${STUB_FAIL:-}" == unhealthy ]] && exit 22; exit 0 ;;
    */sign-credential-root*)
        [[ "${STUB_FAIL:-}" == sign_refused ]] && exit 22
        grep -qx "header = \"Authorization: Bearer $STUB_BEARER\"" "$STUB_STATE/curl-config" || exit 22
        digest="$STUB_DIGEST"; signer="$STUB_SIGNER"
        [[ "${STUB_FAIL:-}" == digest_mismatch ]] && digest=0x00000000000000000000000000000000000000000000000000000000000000ff
        [[ "${STUB_FAIL:-}" == signer_mismatch ]] && signer=0x000000000000000000000000000000000000c0de
        printf '{"digest":"%s","signer":"%s","signature":"0x%0130d"}\n' "$digest" "$signer" 0 ;;
    *) echo "stub curl: unexpected $*" >&2; exit 99 ;;
esac
STUB
chmod +x "$WORK/bin/cast" "$WORK/bin/forge" "$WORK/bin/curl"

# --- harness -----------------------------------------------------------------
failures=0
case_no=0

# run_case <name> <failure or ""> <want: ok|fail> <expected output regex> [script args...]
run_case() {
    local name="$1" failure="$2" want="$3" pattern="$4"
    shift 4
    case_no=$((case_no + 1))
    local dir="$WORK/case-$case_no"
    mkdir -p "$dir/repo/scripts/lib" "$dir/repo/deployments" "$dir/state"
    cp "$REPO/scripts/publish-credential-root.sh" "$dir/repo/scripts/"
    cp "$REPO/scripts/lib/cast-uint.sh" "$dir/repo/scripts/lib/"
    cp "$REPO/deployments/84532.json" "$REPO/deployments/11155111.json" "$dir/repo/deployments/"
    printf '%s\n' "$BEARER" >"$dir/bearer"
    : >"$dir/keystore" && : >"$dir/password"

    local out rc=0
    out="$(
        PATH="$WORK/bin:$PATH" STUB_LOG="$dir/log" STUB_STATE="$dir/state" STUB_FAIL="$failure" \
            STUB_CHAIN_ID="${STUB_CHAIN_ID:-84532}" STUB_PUBLISHER="$PUBLISHER" STUB_SIGNER="$SIGNER" \
            STUB_ROOT="$ROOT" STUB_DIGEST="$DIGEST" STUB_TX="$TX" STUB_BEARER="$BEARER" \
            STUB_REGISTERED="$REGISTERED" \
            PROVIDER_ID=1 PROVIDER_1_PUBLISHER="$PUBLISHER" CREDENTIAL_ROOT="$ROOT" \
            CREDENTIAL_CID=test-cid PUBLISHER_KEYSTORE="$dir/keystore" \
            PUBLISHER_PASSWORD_FILE="$dir/password" SIGNER_DAEMON_URL=http://127.0.0.1:8548 \
            SIGNER_ROOT_API_KEY_FILE="$dir/bearer" \
            "$dir/repo/scripts/publish-credential-root.sh" "${@:-http://rpc.invalid}" 2>&1
    )" || rc=$?

    local problems=()
    [[ "$want" == ok && $rc -ne 0 ]] && problems+=("exit $rc, want 0")
    [[ "$want" == fail && $rc -eq 0 ]] && problems+=("exit 0, want non-zero")
    grep -qE "$pattern" <<<"$out" || problems+=("output does not match /$pattern/")
    # The bearer key must never appear on any stub's command line.
    if grep -qF "$BEARER" "$dir/log"; then
        problems+=("bearer key on a command line")
    fi
    # Only cases that reach the broadcast may broadcast.
    if [[ "$failure" =~ ^(keystore_mismatch|publisher_mismatch|already_published|unhealthy|request|sign_refused|digest_mismatch|signer_mismatch|bad_chain)$ || " $* " == *" --check "* ]] &&
        grep -q -- '--broadcast' "$dir/log"; then
        problems+=("broadcast although it should have stopped earlier")
    fi

    if ((${#problems[@]} == 0)); then
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s: %s\n----\n%s\n----\n' "$name" "${problems[*]}" "$out"
        failures=$((failures + 1))
    fi
}

TXRE="${TX}"
run_case success "" ok "^tx ${TXRE}\$"
run_case "success prints expiry from annotated TTL" "" ok "expires .* \\(unix $((REGISTERED + TTL))\\)\$"
run_case "check mode stops before broadcast" "" ok "check only: daemon signed" http://rpc.invalid --check
run_case "keystore is not the publisher" keystore_mismatch fail "keystore is 0x000000000000000000000000000000000000dEaD"
run_case "on-chain publisher differs" publisher_mismatch fail "publisher on-chain is 0x000000000000000000000000000000000000bEEF"
run_case "root already published" already_published fail "was already published"
run_case "daemon unhealthy" unhealthy fail "is not healthy"
run_case "request step fails" request fail "request step\\) failed"
run_case "daemon refuses to sign" sign_refused fail "daemon refused to sign"
run_case "daemon signs another digest" digest_mismatch fail "daemon signed a different digest"
run_case "daemon key is not the on-chain signer" signer_mismatch fail "on-chain credential signer is $SIGNER"
run_case "broadcast fails" broadcast fail "broadcast failed"
run_case "broadcast leaves no tx hash" no_tx_hash fail "has no transaction hash"
run_case "RPC fails reading validity after broadcast" rpc_valid fail "published in $TX, but reading isValidCredentialRoot failed"
run_case "root not valid after broadcast" not_valid fail "published in $TX but isValidCredentialRoot is false"
run_case "RPC fails reading the root after broadcast" rpc_info fail "published in $TX, but reading getCredentialRoot failed"
run_case "RPC fails reading the TTL after broadcast" rpc_ttl fail "published in $TX, but reading CREDENTIAL_ROOT_TTL failed"
# Every post-broadcast failure still printed the hash first.
run_case "tx hash printed before a post-broadcast failure" rpc_valid fail "^tx ${TXRE}\$"
STUB_CHAIN_ID=1 run_case "refuses a chain that is not a testnet" bad_chain fail "chain 1 is not a testnet"

if ((failures > 0)); then
    printf '%d of %d case(s) failed\n' "$failures" "$case_no"
    exit 1
fi
printf 'all %d cases passed\n' "$case_no"
