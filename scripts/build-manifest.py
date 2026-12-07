#!/usr/bin/env python3
"""Write the audit build manifest from the compiled artifacts.

For each contract Deploy.s.sol deploys it records the compiler settings it was
built with (solc, EVM version, optimizer, runs, viaIR), the runtime bytecode size
and keccak256, and, for the generated verifiers, VK_HASH and the external libraries
they link (deployed as separate contracts). A linking contract's keccak is taken with
each library placeholder zeroed, so it does not depend on where the libraries land.
It also records the toolchain pins from .tool-versions and package.json. The commit is not recorded:
the manifest is committed with the tree it describes, so the commit that adds it
is the one it belongs to.

Run after `forge build`. Keccak uses `cast keccak` (Foundry) so no extra Python
dependency is needed.

Usage: build-manifest.py [project-root] [output-path]
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

DEPLOYED = {
    "ERC8262Oracle.sol": "ERC8262Oracle",
    "ERC8262Verifier.sol": "ERC8262Verifier",
    "SettlementRegistry.sol": "SettlementRegistry",
    "Timelock.sol": "Timelock",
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

LINK_PLACEHOLDER_RE = re.compile(r"__\$[0-9a-f]{34}\$__")
VK_HASH_RE = re.compile(r"^uint256 constant VK_HASH = (0x[0-9a-fA-F]{64});", re.MULTILINE)


def keccak(hex_code: str) -> str:
    result = subprocess.run(["cast", "keccak", hex_code], capture_output=True, text=True, check=True)
    return result.stdout.strip()


def contract_entry(root: Path, source: str, contract: str) -> dict:
    artifact = json.loads((root / "out" / source / f"{contract}.json").read_text())
    metadata = json.loads(artifact["rawMetadata"])
    settings = metadata["settings"]
    runtime = LINK_PLACEHOLDER_RE.sub("0" * 40, artifact["deployedBytecode"]["object"])
    entry = {
        "source": next(iter(settings["compilationTarget"])),
        "compiler": {
            "solc": metadata["compiler"]["version"],
            "evmVersion": settings["evmVersion"],
            "optimizer": settings["optimizer"]["enabled"],
            "optimizerRuns": settings["optimizer"]["runs"],
            "viaIR": bool(settings.get("viaIR", False)),
        },
        "runtimeSize": (len(runtime) - 2) // 2,
        "runtimeKeccak": keccak(runtime),
    }
    sol = root / entry["source"]
    match = VK_HASH_RE.search(sol.read_text())
    if match:
        entry["vkHash"] = match.group(1)
    links = artifact["deployedBytecode"].get("linkReferences", {})
    if links:
        entry["linkedLibraries"] = {
            lib: contract_entry(root, Path(path).name, lib) for path, libs in links.items() for lib in sorted(libs)
        }
    return entry


def toolchain(root: Path) -> dict:
    pins = {}
    for line in (root / ".tool-versions").read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and not line.startswith("#"):
            pins[parts[0]] = parts[1]
    dev = json.loads((root / "package.json").read_text())["devDependencies"]
    pins["bb.js"] = f"@aztec-foundation/bb.js {dev['@aztec-foundation/bb.js']}"
    pins["noir_js"] = f"@noir-lang/noir_js {dev['@noir-lang/noir_js']}"
    pins["xochi-sdk"] = (root / ".xochi-sdk-ref").read_text().strip()
    return pins


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    output = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "docs" / "audit" / "build-manifest.json"
    manifest = {
        "toolchain": toolchain(root),
        "contracts": {c: contract_entry(root, s, c) for s, c in DEPLOYED.items()},
    }
    output.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {output.relative_to(root) if output.is_relative_to(root) else output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
