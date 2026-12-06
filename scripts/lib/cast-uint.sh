#!/usr/bin/env bash
# Helpers for reading cast output in scripts. Source it; it defines functions only.

# cast_uint <cast output>: print the decimal value of a decoded uint.
# cast >= 1.5 annotates large decoded uints with scientific notation
# ("172800 [1.728e5]"), which bash arithmetic rejects. Keep the first word and
# refuse anything that is not a plain decimal.
cast_uint() {
    local word="${1%%[[:space:]]*}"
    if [[ ! "$word" =~ ^[0-9]+$ ]]; then
        printf 'cast_uint: not a decimal uint: %q\n' "$1" >&2
        return 1
    fi
    printf '%s\n' "$word"
}
