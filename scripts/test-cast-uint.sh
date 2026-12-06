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
# Leading zeros: bash arithmetic would read "010" as octal 8 and fail on "09".
expect_error '010'
expect_error '09 [9]'
expect_error '00'

# unwrapped_uint_reads <file>: print every `cast call` whose return spec decodes a
# uint (`...)(uint256)'`, `...)(uint256,bool)'`, ...) and whose result does not
# reach cast_uint, either inline or through the variable it is assigned to.
# Backslash-continued lines are joined first, so a call split over lines counts.
unwrapped_uint_reads() {
    local joined line var
    joined="$(sed -e ':a' -e '/\\$/N; s/\\\n[[:space:]]*/ /; ta' "$1")"
    while IFS= read -r line; do
        [[ "$line" == *cast_uint* ]] && continue
        var="$(sed -nE 's/^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)="\$\(cast call.*/\1/p' <<<"$line")"
        if [[ -n "$var" ]] && grep -qE "cast_uint \"\\\$$var\"" <<<"$joined"; then
            continue
        fi
        printf '%s\n' "$line"
    done < <(grep -E "cast call .*\)\([^)']*uint[0-9]*[^)']*\)'" <<<"$joined" || true)
}

expect_guard() {
    local name="$1" want="$2" fixture found
    fixture="$(mktemp)"
    cat >"$fixture"
    found="$(unwrapped_uint_reads "$fixture")"
    rm -f "$fixture"
    if [[ ("$want" == flag && -n "$found") || ("$want" == clean && -z "$found") ]]; then
        printf 'ok   guard %s -> %s\n' "$name" "$want"
    else
        printf 'FAIL guard %s: want %s, found %q\n' "$name" "$want" "$found"
        failures=$((failures + 1))
    fi
}

expect_guard single-line flag <<'SH'
ttl="$(cast call "$oracle" 'CREDENTIAL_ROOT_TTL()(uint256)' --rpc-url "$rpc")"
SH
expect_guard multi-line flag <<'SH'
ttl="$(cast call "$oracle" \
    'CREDENTIAL_ROOT_TTL()(uint256)' --rpc-url "$rpc")"
SH
expect_guard tuple flag <<'SH'
info="$(cast call "$oracle" 'getInfo(bytes32)(uint256,bool)' "$root" --rpc-url "$rpc")"
SH
expect_guard inline-wrapped clean <<'SH'
ttl="$(cast_uint "$(cast call "$oracle" 'CREDENTIAL_ROOT_TTL()(uint256)' --rpc-url "$rpc")")"
SH
expect_guard wrapped-via-variable clean <<'SH'
ttl_raw="$(cast call "$oracle" \
    'CREDENTIAL_ROOT_TTL()(uint256)' --rpc-url "$rpc")" || die "rpc"
ttl="$(cast_uint "$ttl_raw")"
SH
expect_guard address-return clean <<'SH'
p="$(cast call "$oracle" 'getProviderPublisher(uint256)(address)' "$id" --rpc-url "$rpc")"
SH

# The real script: every uint it reads from cast goes through cast_uint.
found="$(unwrapped_uint_reads scripts/publish-credential-root.sh)"
if [[ -n "$found" ]]; then
    printf 'FAIL publish-credential-root.sh reads a uint from cast without cast_uint:\n%s\n' "$found"
    failures=$((failures + 1))
else
    printf 'ok   publish-credential-root.sh reads uints through cast_uint\n'
fi

((failures == 0)) || {
    printf '%d failure(s)\n' "$failures"
    exit 1
}
printf 'all passed\n'
