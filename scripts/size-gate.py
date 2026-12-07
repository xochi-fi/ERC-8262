#!/usr/bin/env python3
"""EIP-170 size gate for every contract Deploy.s.sol deploys, plus the verifier patch.

Fails (exit 1) when:
- any deployable contract's runtime bytecode in `out/` is over 24,576 B (EIP-170),
  including the external libraries each generated verifier links (RelationsLib,
  ZKTranscriptLib; forge deploys them as separate contracts), or
- a generated verifier in `src/generated/` does not carry the Yul pairing rewrite
  from `scripts/patch-pairing-yul.sh` (the bb template moved and the patch stopped
  matching, or a verifier was copied in unpatched).

Run after `forge build`. Prints one line per contract with its size and margin.

Usage: size-gate.py [project-root]
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

EIP170_LIMIT = 24_576

# Marker the patched pairing() carries (scripts/patch-pairing-yul.sh).
PATCH_MARKER = "staticcall(gas(), 0x08, m, 0x180, m, 0x20)"
# The unpatched bb pairing() builds its precompile input with abi.encodePacked.
UNPATCHED_PAIRING = re.compile(r"abi\.encodePacked\(\s*rhs\.x")

HAND_WRITTEN = {
    "ERC8262Oracle.sol": "ERC8262Oracle",
    "ERC8262Verifier.sol": "ERC8262Verifier",
    "SettlementRegistry.sol": "SettlementRegistry",
    "Timelock.sol": "Timelock",
}

VERIFIERS = {
    "compliance_verifier.sol": "ComplianceVerifier",
    "risk_score_verifier.sol": "RiskScoreVerifier",
    "pattern_verifier.sol": "PatternVerifier",
    "attestation_verifier.sol": "AttestationVerifier",
    "membership_verifier.sol": "MembershipVerifier",
    "non_membership_verifier.sol": "NonMembershipVerifier",
    "compliance_signed_verifier.sol": "ComplianceSignedVerifier",
    "risk_score_signed_verifier.sol": "RiskScoreSignedVerifier",
    "compliance_multi_signed_verifier.sol": "ComplianceMultiSignedVerifier",
}


def load_runtime(out_dir: Path, source: str, contract: str) -> dict:
    artifact = out_dir / source / f"{contract}.json"
    if not artifact.is_file():
        raise FileNotFoundError(f"{artifact} missing (run `forge build` first)")
    return json.loads(artifact.read_text())["deployedBytecode"]


def code_size(runtime: dict) -> int:
    code = runtime["object"]
    return (len(code) - 2) // 2 if code.startswith("0x") else len(code) // 2


def linked_libraries(runtime: dict) -> list[tuple[str, str]]:
    """(source file name, library name) for every library the runtime links."""
    return [
        (Path(path).name, lib) for path, libs in runtime.get("linkReferences", {}).items() for lib in sorted(libs)
    ]


def check_patch(sol: Path) -> str | None:
    text = sol.read_text()
    if PATCH_MARKER not in text:
        return "pairing() Yul patch missing"
    if UNPATCHED_PAIRING.search(text):
        return "unpatched abi.encodePacked pairing() still present"
    return None


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    out_dir = root / "out"
    generated = root / "src" / "generated"
    failures: list[str] = []

    pending = [(s, c) for s, c in HAND_WRITTEN.items()] + [(s, c) for s, c in VERIFIERS.items()]
    seen: set[tuple[str, str]] = set()
    while pending:
        source, contract = pending.pop(0)
        if (source, contract) in seen:
            continue
        seen.add((source, contract))
        try:
            runtime = load_runtime(out_dir, source, contract)
        except FileNotFoundError as err:
            failures.append(str(err))
            continue
        pending.extend(linked_libraries(runtime))
        size = code_size(runtime)
        margin = EIP170_LIMIT - size
        status = "ok" if margin >= 0 else "OVER"
        label = contract if source not in VERIFIERS or VERIFIERS[source] == contract else f"{contract} ({source})"
        print(f"{status:4} {label:58} {size:>6,} B  margin {margin:>6,} B")
        if margin < 0:
            failures.append(f"{label} is {size:,} B, over EIP-170 ({EIP170_LIMIT:,} B)")

    for source, contract in VERIFIERS.items():
        problem = check_patch(generated / source)
        if problem:
            failures.append(f"{source} ({contract}): {problem}")

    if failures:
        print("\nsize gate FAILED:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("\nsize gate ok: all contracts within EIP-170, all verifiers patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
