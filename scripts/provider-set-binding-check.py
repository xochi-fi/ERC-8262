#!/usr/bin/env python3
"""Circuit <-> Oracle provider-set binding check.

Every circuit that exposes `provider_set_hash` as a public input commits a proof to
a provider set, but nothing on-chain re-derives it: the Oracle must look the
(config_hash, provider_set_hash) pair up in its provider-set registry, or a proof
over any provider set mints an attestation (PR #46 review, finding 1). This check
fails CI when a proof type's validator stops making that lookup, or reads either
word from the wrong public-input index.

For each circuit under `circuits/<name>/src/main.nr` with a `provider_set_hash: pub`
parameter:

1. Its word index, and that of `config_hash`, come from the order of the `pub`
   parameters in `fn main(...)` (one 32-byte word each; `scripts/parity-check.py`
   already gates logical == physical arity).
2. The validator is the function `_validateAndExtractTimestamp` dispatches
   `ProofTypes.<CIRCUIT_NAME_UPPER>` to in `src/libraries/OracleValidation.sol`
   (the library ERC8262Oracle links for input validation).
3. That validator, or a `_validate*` helper it calls, must call
   `_assertProviderSetRegistered(r, config, set)` where each
   argument is `bytes32(publicInputs[S:E])` or a local assigned from one, with
   `S == 32 * index`.

Exits 0 when every such circuit is bound, 1 on drift, 2 on usage / parse error.

Usage: provider-set-binding-check.py [project-root]
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

VALIDATORS = Path("src/libraries/OracleValidation.sol")
DISPATCHER = "_validateAndExtractTimestamp"
BINDING_CALL = "_assertProviderSetRegistered"
PUB_PARAM_RE = re.compile(r"(\w+)\s*:\s*pub\s")
DISPATCH_RE = re.compile(r"proofType\s*==\s*ProofTypes\.(\w+)\s*\)\s*\{\s*return\s+(\w+)\s*\(")
SLICE_RE = re.compile(r"^bytes32\(\s*publicInputs\[\s*(\d+)\s*:\s*(\d+)\s*\]\s*\)$")


class ParseError(Exception):
    pass


@dataclass(frozen=True)
class Row:
    circuit: str
    validator: str
    expected: tuple[int, int]
    found: tuple[int, int] | None
    status: str


def pub_params(main_nr: Path) -> list[str]:
    """Names of `fn main`'s `pub` parameters, in declaration order."""
    text = main_nr.read_text()
    start = text.find("fn main(")
    if start < 0:
        raise ParseError(f"{main_nr}: no `fn main(`")
    body = _balanced(text, text.index("(", start))
    lines = [line.split("//", 1)[0] for line in body.splitlines()]
    return PUB_PARAM_RE.findall("\n".join(lines))


def _balanced(text: str, open_idx: int) -> str:
    """Text between the bracket at `open_idx` and its matching close."""
    pairs = {"(": ")", "{": "}"}
    opener = text[open_idx]
    closer = pairs[opener]
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
    raise ParseError(f"unbalanced {opener} at offset {open_idx}")


def function_body(source: str, name: str) -> str:
    match = re.search(rf"\bfunction\s+{name}\s*\(", source)
    if match is None:
        raise ParseError(f"{VALIDATORS}: no function {name}")
    return _balanced(source, source.index("{", match.end()))


def expanded_body(source: str, name: str, seen: frozenset[str] = frozenset()) -> str:
    """`name`'s body followed by the bodies of the `_validate*` helpers it calls (recursively),
    so a check made in a shared helper (e.g. `_validateRiskScoreCore`) counts for each caller.
    Helpers read `publicInputs` under the same name, so slice indices stay comparable."""
    body = function_body(source, name)
    parts = [body]
    for helper in sorted(set(re.findall(r"\b(_validate\w+)\s*\(", body)) - seen - {name}):
        if re.search(rf"\bfunction\s+{helper}\s*\(", source):
            parts.append(expanded_body(source, helper, seen | {name, helper}))
    return "\n".join(parts)


def dispatch_table(source: str) -> dict[str, str]:
    """ProofTypes constant -> validator function name."""
    table = dict(DISPATCH_RE.findall(function_body(source, DISPATCHER)))
    if not table:
        raise ParseError(f"{VALIDATORS}: {DISPATCHER} dispatches nothing")
    return table


def _call_args(body: str, name: str) -> list[list[str]]:
    calls = []
    for match in re.finditer(rf"\b{name}\s*\(", body):
        inner = _balanced(body, match.end() - 1)
        calls.append(_split_args(inner))
    return calls


def _split_args(inner: str) -> list[str]:
    args, depth, current = [], 0, []
    for ch in inner:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    args.append("".join(current).strip())
    return args


def word_index(body: str, expr: str) -> int | None:
    """Public-input word an argument reads, or None if it is not a plain slice."""
    expr = " ".join(expr.split())
    match = SLICE_RE.match(expr)
    if match is None and re.fullmatch(r"\w+", expr):
        assign = re.search(rf"\bbytes32\s+{expr}\s*=\s*([^;]+);", body)
        if assign is not None:
            match = SLICE_RE.match(" ".join(assign.group(1).split()))
    if match is None:
        return None
    start, end = int(match.group(1)), int(match.group(2))
    if start % 32 or end - start != 32:
        return None
    return start // 32


def check(root: Path) -> list[Row]:
    source = (root / VALIDATORS).read_text()
    dispatch = dispatch_table(source)
    rows = []
    for main_nr in sorted((root / "circuits").glob("*/src/main.nr")):
        circuit = main_nr.parent.parent.name
        params = pub_params(main_nr)
        if "provider_set_hash" not in params:
            continue
        if "config_hash" not in params:
            raise ParseError(f"{main_nr}: provider_set_hash without config_hash")
        expected = (params.index("config_hash"), params.index("provider_set_hash"))
        validator = dispatch.get(circuit.upper())
        if validator is None:
            rows.append(Row(circuit, "?", expected, None, "DRIFT(no validator dispatched)"))
            continue
        body = expanded_body(source, validator)
        found = [
            (word_index(body, args[1]), word_index(body, args[2]))
            for args in _call_args(body, BINDING_CALL)
            if len(args) == 3
        ]
        if expected in found:
            rows.append(Row(circuit, validator, expected, expected, "OK"))
        elif found:
            rows.append(Row(circuit, validator, expected, found[0], "DRIFT(wrong public-input words)"))
        else:
            rows.append(Row(circuit, validator, expected, None, f"DRIFT(no {BINDING_CALL})"))
    return rows


def _fmt(words: tuple[int, int] | tuple[int | None, int | None] | None) -> str:
    if words is None:
        return "-"
    return "/".join("?" if w is None else str(w) for w in words)


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    if not (root / VALIDATORS).is_file():
        print(f"[provider-set-binding] {VALIDATORS} not found under {root}", file=sys.stderr)
        return 2
    try:
        rows = check(root)
    except ParseError as err:
        print(f"[provider-set-binding] parse error: {err}", file=sys.stderr)
        return 2
    if not rows:
        print("[provider-set-binding] no circuit exposes provider_set_hash", file=sys.stderr)
        return 2

    headers = ("Circuit", "Validator", "Expected config/set", "Bound config/set", "Status")
    table = [(r.circuit, r.validator, _fmt(r.expected), _fmt(r.found), r.status) for r in rows]
    widths = [max(len(row[i]) for row in table + [headers]) for i in range(len(headers))]
    fmt = "  ".join("{:<" + str(w) + "}" for w in widths)
    print(fmt.format(*headers))
    print("  ".join("-" * w for w in widths))
    for row in table:
        print(fmt.format(*row))

    if any(r.status != "OK" for r in rows):
        print("\n[provider-set-binding] DRIFT detected -- review the rows flagged above")
        return 1
    print("\n[provider-set-binding] every provider_set_hash is registry-bound")
    return 0


if __name__ == "__main__":
    sys.exit(main())
