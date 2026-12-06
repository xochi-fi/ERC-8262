#!/usr/bin/env bash
# Tests for scripts/lib/cast-uint.sh (no chain needed). Run: scripts/test-cast-uint.sh
set -euo pipefail

cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/cast-uint.sh
source scripts/lib/cast-uint.sh

failures=0

expect_ok() {
    local input="$1" want="$2" got
    if got="$(cast_uint "$input" 2>/dev/null)" && [[ "$got" == "$want" ]]; then
        printf 'ok   %q -> %s\n' "$input" "$got"
    else
        printf 'FAIL %q: want %s, got %q\n' "$input" "$want" "${got:-<error>}"
        failures=$((failures + 1))
    fi
}

expect_error() {
    local input="$1"
    if cast_uint "$input" >/dev/null 2>&1; then
        printf 'FAIL %q: want an error\n' "$input"
        failures=$((failures + 1))
    else
        printf 'ok   %q -> error\n' "$input"
    fi
}

# cast 1.5.1, `cast call <oracle> 'CREDENTIAL_ROOT_TTL()(uint256)'` on erc8262-testnet-v1.
expect_ok '172800 [1.728e5]' 172800
expect_ok '172800' 172800
expect_ok '0' 0
expect_ok '1796686887 [1.796e9]' 1796686887
expect_ok '115792089237316195423570985008687907853269984665640564039457584007913129639935 [1.157e77]' \
    115792089237316195423570985008687907853269984665640564039457584007913129639935
expect_error ''
expect_error '[1.728e5]'
expect_error '0x2a300'
expect_error 'true'
expect_error '-1'

# publish-credential-root.sh must not do arithmetic on raw cast uint output: every
# call that decodes a uint return value (`...)(uint<N>)'`) goes through cast_uint.
if grep -nE "cast call [^)]*\\)\\(uint[0-9]*\\)'" scripts/publish-credential-root.sh | grep -v cast_uint; then
    printf 'FAIL publish-credential-root.sh reads a uint from cast without cast_uint\n'
    failures=$((failures + 1))
else
    printf 'ok   publish-credential-root.sh reads uints through cast_uint\n'
fi

((failures == 0)) || {
    printf '%d failure(s)\n' "$failures"
    exit 1
}
printf 'all passed\n'
