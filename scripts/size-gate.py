#!/usr/bin/env python3
"""EIP-170 size gate for every contract Deploy.s.sol deploys, plus the verifier patch.

The contract list is derived: every `new Name(...)` in script/ whose Name a src/ file
defines, plus the libraries each one links. Fails (exit 1) when:
- any deployable contract's runtime bytecode in `out/` is over 24,576 B (EIP-170),
  including the external libraries each one links (the generated verifiers'
  RelationsLib and ZKTranscriptLib, the Oracle's OracleValidation; forge deploys
  them as separate contracts), or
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

# A contract the scripts deploy: `new Name(...)` or `new Name{salt: ...}(...)` in script/.
# Excludes array allocations (`new Name[](n)`) and comments.
DEPLOY_RE = re.compile(r"\bnew\s+([A-Z]\w*)\s*[({]")
CONTRACT_RE = re.compile(r"^\s*(?:abstract\s+)?contract\s+([A-Za-z_]\w*)\b", re.MULTILINE)


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", text)


def deployed_contracts(root: Path) -> tuple[list[tuple[str, str]], list[str]]:
    """(source file name, contract) for every src/ contract a script under script/ deploys.

    Derived from the scripts, so a contract added to DeployLogic is gated without editing
    this file. The second value lists names a script deploys that no src/ file defines
    (script-local helpers are not part of a deployment, but a typo must not pass silently).
    """
    defined: dict[str, Path] = {}
    for sol in sorted((root / "src").rglob("*.sol")):
        for name in CONTRACT_RE.findall(strip_comments(sol.read_text())):
            defined[name] = sol
    script_defined: set[str] = set()
    names: set[str] = set()
    for sol in sorted((root / "script").rglob("*.sol")):
        text = strip_comments(sol.read_text())
        script_defined.update(CONTRACT_RE.findall(text))
        names.update(DEPLOY_RE.findall(text))
    unknown = sorted(n for n in names if n not in defined and n not in script_defined)
    found = sorted((defined[n].name, n) for n in names if n in defined)
    return found, unknown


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

    contracts, unknown = deployed_contracts(root)
    if not contracts:
        failures.append("no deployed contracts found under script/ (DEPLOY_RE out of date?)")
    for name in unknown:
        failures.append(f"script/ deploys {name}, which no src/ or script/ file defines")
    verifiers = {source: contract for source, contract in contracts if (generated / source).is_file()}
    generated_files = sorted(p.name for p in generated.glob("*_verifier.sol"))
    for source in generated_files:
        if source not in verifiers:
            failures.append(f"src/generated/{source} is not deployed by any script")

    pending = list(contracts)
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
        label = contract if source not in verifiers or verifiers[source] == contract else f"{contract} ({source})"
        print(f"{status:4} {label:58} {size:>6,} B  margin {margin:>6,} B")
        if margin < 0:
            failures.append(f"{label} is {size:,} B, over EIP-170 ({EIP170_LIMIT:,} B)")

    for source in generated_files:
        problem = check_patch(generated / source)
        if problem:
            failures.append(f"src/generated/{source}: {problem}")

    if failures:
        print("\nsize gate FAILED:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("\nsize gate ok: all contracts within EIP-170, all verifiers patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
