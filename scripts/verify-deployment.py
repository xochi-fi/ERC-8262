#!/usr/bin/env python3
"""Publish and check source verification for a recorded ERC-8262 deployment.

Reads `deployments/<chainId>.json` and covers every contract in it: the router, the
Oracle, the SettlementRegistry, the Timelock (when deployed), the nine generated
verifiers, and the RelationsLib / ZKTranscriptLib each verifier links.

Explorers: Sourcify and the chain's Blockscout (no key needed), plus Etherscan /
Basescan through Etherscan API v2 when ETHERSCAN_API_KEY is set. A contract passes on
Sourcify with an exact match, on Blockscout when fully verified (a partial match, such
as one Blockscout matched to another project's source, is not enough), and on Etherscan
when the explorer returns its source. On every explorer the verified contract must also
be the one the address file names: the explorer's contract name and source path must
equal the expected ones, so a swapped or mistyped address fails even when the contract
at it is verified. No address may appear twice, and the target count is fixed (the
router, the Oracle, the nine verifiers, the registry, the Timelock unless the file sets
it to the zero address, and 18 linked libraries).

Name and path alone would accept any build of the same source (an older deployment, or
anyone's redeploy), so two checks bind the file to this deployment:
  wiring    eth_call: the router's verifier for each proof type is the file's, the
            Oracle's verifier is the router, the registry's oracle is the Oracle.
  build     each deployed runtime (Blockscout), with immutables, linked library
            addresses (positions from the local build of gitCommit) and a library's
            self-address zeroed, hashes to the runtimeKeccak that
            docs/audit/build-manifest.json records at the file's gitCommit.
  ownership eth_call: the router's and the Oracle's owner and pendingOwner are the
            file's roles; a non-zero Timelock is one of them, and a zero Timelock
            must not hide one (no owner is a Timelock build). Limit: only a Timelock
            built at gitCommit is recognised; one from another build is not.
gitCommit must be a full 40-hex sha.
RPC: BASE_SEPOLIA_RPC_URL / SEPOLIA_RPC_URL, else the chain's public endpoint.

Modes:
  submit (default)  --root is a checkout of the address file's `gitCommit`. Builds there
                    with forge, proves each local creation code is the deployed one (its
                    prefix on chain, constructor arguments after it), reads the linked
                    library addresses from the deployed runtime and proves each library's
                    runtime equals the local build (its self-address masked), submits
                    every contract that does not pass yet with `forge verify-contract`,
                    then checks.
  --check-only      No submission: query the explorers and fail on any contract that
                    does not pass. Libraries come from Blockscout's record of each
                    verifier. Still builds gitCommit (in a temporary worktree unless
                    --root is given) for the immutable and link positions the build
                    check masks. CI runs this for every committed address file.

Exit 1 when any contract fails on any required explorer.

The address file defaults to deployments/<chainId>.json under the current directory, so
an older deployment is verified from main with its build checkout as --root:
  python3 scripts/verify-deployment.py <chainId> --root <checkout of gitCommit>

Usage: verify-deployment.py <chainId> [--check-only] [--root DIR] [--deployment FILE]
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

BLOCKSCOUT = {
    84532: "https://base-sepolia.blockscout.com",
    11155111: "https://eth-sepolia.blockscout.com",
}
# chain -> (env var, public default), the same variables foundry.toml reads.
RPC = {
    84532: ("BASE_SEPOLIA_RPC_URL", "https://sepolia.base.org"),
    11155111: ("SEPOLIA_RPC_URL", "https://ethereum-sepolia-rpc.publicnode.com"),
}
MAX_RETRY_AFTER = 60  # seconds; cap on a server's Retry-After
SOURCIFY = "https://sourcify.dev/server"
ETHERSCAN_V2 = "https://api.etherscan.io/v2/api"
SOLC = "0.8.28"
HTTP_RETRIES = 6
MIN_REQUEST_INTERVAL = 0.5  # seconds between requests to one host (Blockscout rate-limits)
SUBMIT_TIMEOUT = 600  # seconds for one `forge verify-contract --watch`
BLOCKSCOUT_IMPORT_WAIT = 60  # seconds for Blockscout to pick up fresh Sourcify matches

# deployments/<chainId>.json `proofTypeVerifiers` key -> generated source stem.
VERIFIER_STEMS = {
    "COMPLIANCE": "compliance",
    "RISK_SCORE": "risk_score",
    "PATTERN": "pattern",
    "ATTESTATION": "attestation",
    "MEMBERSHIP": "membership",
    "NON_MEMBERSHIP": "non_membership",
    "COMPLIANCE_SIGNED": "compliance_signed",
    "RISK_SCORE_SIGNED": "risk_score_signed",
    "COMPLIANCE_MULTI_SIGNED": "compliance_multi_signed",
}
ZERO_ADDRESS = "0x" + "00" * 20
LIBRARY_COUNT = 2 * len(VERIFIER_STEMS)  # RelationsLib + ZKTranscriptLib per verifier


@dataclass
class Target:
    label: str
    address: str
    source: str  # path relative to the project root
    name: str
    constructor_args: str = ""  # hex, no 0x; resolved in submit mode
    libraries: list[str] = field(default_factory=list)  # forge --libraries entries (Etherscan only)


def log(msg: str) -> None:
    print(msg, flush=True)


_last_request: dict[str, float] = {}


def pace(url: str) -> None:
    host = urllib.parse.urlsplit(url).netloc
    wait = _last_request.get(host, 0.0) + MIN_REQUEST_INTERVAL - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _last_request[host] = time.monotonic()


def http_json(url: str, redact: str = "") -> dict | None:
    """GET a JSON document; None on 404. Retries transient failures, then raises."""
    shown = url.replace(redact, "***") if redact else url
    for attempt in range(HTTP_RETRIES):
        pace(url)
        delay = 5 * (attempt + 1)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "erc8262-verify-deployment"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            # 403 included: explorers answer bot challenges and rate limits with it.
            if e.code < 500 and e.code not in (403, 429):
                raise RuntimeError(f"GET {shown}: HTTP {e.code}") from e
            if e.code == 429:
                retry_after = e.headers.get("Retry-After", "")
                delay = min(int(retry_after), MAX_RETRY_AFTER) if retry_after.isdigit() else 15 * (attempt + 1)
            err: Exception = e
        except (
            urllib.error.URLError,
            TimeoutError,
            ConnectionError,
            http.client.HTTPException,  # RemoteDisconnected, IncompleteRead
            json.JSONDecodeError,  # an HTML maintenance page served with 200
        ) as e:
            err = e
        log(f"  retry {attempt + 1}/{HTTP_RETRIES} in {delay}s after error on {shown}: {err}")
        time.sleep(delay)
    raise RuntimeError(f"GET {shown}: gave up after {HTTP_RETRIES} attempts")


def camel(stem: str) -> str:
    return "".join(part.capitalize() for part in stem.split("_"))


def contract_targets(deployment: dict) -> list[Target]:
    """Every contract the address file names (libraries are added later)."""
    c = deployment["contracts"]
    targets = [
        Target("ERC8262Verifier", c["ERC8262Verifier"], "src/ERC8262Verifier.sol", "ERC8262Verifier"),
        Target("ERC8262Oracle", c["ERC8262Oracle"], "src/ERC8262Oracle.sol", "ERC8262Oracle"),
    ]
    for name in ("SettlementRegistry", "Timelock"):
        if name not in c:
            raise SystemExit(f"address file has no contracts.{name}")
    # Every recorded deploy has a registry; only the Timelock is optional, and only an
    # explicit zero address (not an absent key) says it was not deployed.
    if c["SettlementRegistry"].lower() == ZERO_ADDRESS:
        raise SystemExit("contracts.SettlementRegistry is the zero address; every recorded deploy has one")
    targets.append(
        Target("SettlementRegistry", c["SettlementRegistry"], "src/SettlementRegistry.sol", "SettlementRegistry")
    )
    if c["Timelock"].lower() != ZERO_ADDRESS:
        targets.append(Target("Timelock", c["Timelock"], "src/Timelock.sol", "Timelock"))
    unknown = sorted(set(c["proofTypeVerifiers"]) - set(VERIFIER_STEMS))
    if unknown:
        raise SystemExit(f"unknown proof types in the address file: {unknown}")
    for proof_type, stem in VERIFIER_STEMS.items():
        targets.append(
            Target(
                f"{proof_type} verifier",
                c["proofTypeVerifiers"][proof_type],
                f"src/generated/{stem}_verifier.sol",
                f"{camel(stem)}Verifier",
            )
        )
    return targets


@functools.lru_cache(maxsize=None)
def blockscout_record(chain_id: int, address: str) -> dict | None:
    """Blockscout's code and library record, fetched once per run (it does not change)."""
    return blockscout_fetch(chain_id, address)


def blockscout_fetch(chain_id: int, address: str) -> dict | None:
    return http_json(f"{BLOCKSCOUT[chain_id]}/api/v2/smart-contracts/{address}")


def strip0x(h: str) -> str:
    return h[2:] if h.startswith("0x") else h


def link(code: str, refs: dict, addresses: dict[tuple[str, str], str]) -> str:
    """Substitute library addresses into unlinked bytecode (hex, no 0x)."""
    chars = list(code)
    for source, libs in refs.items():
        for lib, locations in libs.items():
            for loc in locations:
                start = 2 * loc["start"]
                chars[start : start + 40] = list(strip0x(addresses[(source, lib)]).lower())
    return "".join(chars)


def resolve(root: Path, chain_id: int, targets: list[Target]) -> list[Target]:
    """Fill constructor args and libraries from chain data; append the libraries.

    The local creation code (libraries linked) must be a prefix of the deployed
    creation code, so a checkout that is not the deployed commit fails here instead
    of submitting source that does not match.
    """
    libraries: dict[str, Target] = {}
    for t in targets:
        record = blockscout_record(chain_id, t.address)
        if not record or not record.get("creation_bytecode") or not record.get("deployed_bytecode"):
            raise SystemExit(f"{t.label} {t.address}: Blockscout has no creation/runtime code for it")
        creation = strip0x(record["creation_bytecode"]).lower()
        runtime = strip0x(record["deployed_bytecode"]).lower()
        artifact = json.loads((root / "out" / Path(t.source).name / f"{t.name}.json").read_text())

        lib_addresses: dict[tuple[str, str], str] = {}
        for source, libs in artifact["deployedBytecode"]["linkReferences"].items():
            for lib, locations in libs.items():
                start = 2 * locations[0]["start"]
                address = "0x" + runtime[start : start + 40]
                lib_addresses[(source, lib)] = address
                t.libraries.append(f"{source}:{lib}:{address}")
                libraries.setdefault(address, Target(f"{lib} ({Path(source).stem})", address, source, lib))

        initcode = link(strip0x(artifact["bytecode"]["object"]), artifact["bytecode"]["linkReferences"], lib_addresses)
        if not creation.startswith(initcode.lower()):
            raise SystemExit(
                f"{t.label} {t.address}: local creation code is not the deployed one. "
                "Check out the address file's gitCommit and rebuild."
            )
        t.constructor_args = creation[len(initcode) :]

    for lib in libraries.values():
        record = blockscout_record(chain_id, lib.address)
        artifact = json.loads((root / "out" / Path(lib.source).name / f"{lib.name}.json").read_text())
        deployed = strip0x((record or {}).get("deployed_bytecode") or "").lower()
        local = strip0x(artifact["deployedBytecode"]["object"]).lower()
        if mask_library_address(deployed) != mask_library_address(local):
            raise SystemExit(f"{lib.label} {lib.address}: deployed runtime is not the local build")
    return targets + list(libraries.values())


def mask_library_address(runtime: str) -> str:
    """Zero bytes 1..21 of a library runtime: the PUSH20 of its own address.

    solc emits library runtime as PUSH20 <placeholder> ... and the deployer writes the
    library's address there, so that is the only part that differs from the build.
    """
    return runtime[:2] + "00" * 20 + runtime[42:]


def libraries_from_blockscout(chain_id: int, targets: list[Target]) -> list[Target]:
    """Check-only mode: the libraries Blockscout recorded for each verified verifier."""
    found: dict[str, Target] = {}
    for t in targets:
        if not t.source.startswith("src/generated/"):
            continue
        record = blockscout_record(chain_id, t.address) or {}
        for lib in record.get("external_libraries") or []:
            address = lib["address_hash"]
            name = lib["name"].split(":")[-1]  # Blockscout reports "<source path>:<name>"
            found.setdefault(address.lower(), Target(f"{name} ({Path(t.source).stem})", address, t.source, name))
    return list(found.values())


# Sourcify lookups are CDN-cached for an hour per URL, so one URL can still report the
# partial match a later submission upgraded. Each `fields` value is its own cache entry,
# and a match never downgrades, so any variant reporting exact_match is current.
SOURCIFY_LOOKUP_FIELDS = ("creationMatch,runtimeMatch", "runtimeMatch", "creationMatch", "runtimeMatch,creationMatch")


def identity(t: Target, name: str | None, source: str | None) -> str:
    """'' when the explorer's contract is the target's, else what it holds instead."""
    if name == t.name and source == t.source:
        return ""
    return f"{source}:{name}"


def sourcify_status(chain_id: int, t: Target) -> str:
    best, held = "none", ""
    for fields in SOURCIFY_LOOKUP_FIELDS:
        url = f"{SOURCIFY}/v2/contract/{chain_id}/{t.address}?fields={fields},compilation.fullyQualifiedName"
        record = http_json(url) or {}
        if not record.get("match"):
            continue
        source, _, name = ((record.get("compilation") or {}).get("fullyQualifiedName") or "").rpartition(":")
        best, held = record["match"], identity(t, name, source)
        if best == "exact_match":
            break
    return f"other:{held}" if held else best


def blockscout_status(chain_id: int, t: Target) -> str:
    record = blockscout_fetch(chain_id, t.address) or {}  # uncached: submissions change it
    if record.get("is_fully_verified"):
        level = "full"
    elif record.get("is_verified") or record.get("is_partially_verified"):
        level = "partial"
    else:
        return "none"
    held = identity(t, record.get("name"), record.get("file_path"))
    return f"other:{held}" if held else level


def etherscan_status(chain_id: int, t: Target, key: str) -> str:
    query = urllib.parse.urlencode(
        {"chainid": chain_id, "module": "contract", "action": "getsourcecode", "address": t.address, "apikey": key}
    )
    record = http_json(f"{ETHERSCAN_V2}?{query}", redact=key) or {}
    result = record.get("result")
    if record.get("status") != "1" or not isinstance(result, list) or not result:
        raise RuntimeError(f"Etherscan getsourcecode {t.address}: {record.get('message')} {str(result)[:120]}")
    if not result[0].get("SourceCode"):
        return "none"
    # getsourcecode returns the contract name but no source path.
    name = result[0].get("ContractName")
    return "verified" if name == t.name else f"other:{name}"


PASSING = {"sourcify": {"exact_match"}, "blockscout": {"full"}, "etherscan": {"verified"}}


def statuses(chain_id: int, t: Target, explorers: list[str], key: str) -> dict[str, str]:
    out = {}
    for explorer in explorers:
        if explorer == "sourcify":
            out[explorer] = sourcify_status(chain_id, t)
        elif explorer == "blockscout":
            out[explorer] = blockscout_status(chain_id, t)
        else:
            out[explorer] = etherscan_status(chain_id, t, key)
    return out


def structural_failures(targets: list[Target], deployment: dict) -> list[str]:
    """Duplicate addresses and a wrong target count, whatever the explorers say."""
    failures = []
    seen: dict[str, str] = {}
    for t in targets:
        other = seen.setdefault(t.address.lower(), t.label)
        if other != t.label:
            failures.append(f"{t.address} appears twice: {other} and {t.label}")
    timelock = deployment["contracts"]["Timelock"].lower() != ZERO_ADDRESS
    expected = 3 + len(VERIFIER_STEMS) + int(timelock) + LIBRARY_COUNT
    libraries = sum(1 for t in targets if t.name in ("RelationsLib", "ZKTranscriptLib"))
    if libraries != LIBRARY_COUNT:
        failures.append(f"found {libraries} linked libraries, expected {LIBRARY_COUNT}")
    if len(targets) != expected:
        failures.append(f"found {len(targets)} targets, expected {expected}")
    return failures


# --- keccak-256 (Ethereum's, not hashlib's sha3_256), stdlib only -------------------

_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]  # fmt: skip
_KECCAK_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]  # fmt: skip
_MASK64 = (1 << 64) - 1


def _keccak_f(a: list[list[int]]) -> None:
    for rc in _KECCAK_RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _MASK64) for x in range(5)]
        a[:] = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                r = _KECCAK_ROT[x][y]
                b[y][(2 * x + 3 * y) % 5] = ((a[x][y] << r) | (a[x][y] >> (64 - r))) & _MASK64 if r else a[x][y]
        a[:] = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc


def keccak256(data: bytes) -> str:
    rate = 136
    if len(data) % rate == rate - 1:  # one byte left: the 0x01 and 0x80 pad bits share it
        padded = bytearray(data) + b"\x81"
    else:
        padded = bytearray(data) + b"\x01" + b"\x00" * ((-len(data) - 2) % rate) + b"\x80"
    state = [[0] * 5 for _ in range(5)]
    for block in range(0, len(padded), rate):
        for i in range(rate // 8):
            lane = int.from_bytes(padded[block + 8 * i : block + 8 * i + 8], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f(state)
    out = b"".join(state[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return "0x" + out.hex()


assert keccak256(b"") == "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert keccak256(b"abc") == "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


# --- binding to this deployment ---------------------------------------------------

SELECTOR_GET_VERIFIER = "adaad467"  # getVerifier(uint8)
SELECTOR_VERIFIER = "2b7ac3f3"  # verifier()
SELECTOR_ORACLE = "7dc0d1d0"  # oracle()
SELECTOR_OWNER = "8da5cb5b"  # owner()
SELECTOR_PENDING_OWNER = "e30c3978"  # pendingOwner()


def eth_get_code(chain_id: int, address: str) -> str:
    return strip0x(rpc(chain_id, "eth_getCode", [address, "latest"]) or "").lower()


def eth_call_address(chain_id: int, to: str, data: str) -> str:
    try:
        word = strip0x(rpc(chain_id, "eth_call", [{"to": to, "data": "0x" + data}, "latest"]) or "")
    except RpcError as e:
        return f"<revert: {e}>"
    return "0x" + word[-40:] if len(word) == 64 else f"<result 0x{word[:16]}>"


class RpcError(Exception):
    pass


def rpc(chain_id: int, method: str, params: list) -> str | None:
    env, default = RPC[chain_id]
    url = os.environ.get(env) or default
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    for attempt in range(HTTP_RETRIES):
        pace(url)
        try:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json", "User-Agent": "erc8262-verify-deployment"},
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                reply = json.loads(resp.read())
            if "error" in reply:
                raise RpcError(reply["error"].get("message"))
            return reply.get("result")
        except (
            urllib.error.URLError,
            TimeoutError,
            ConnectionError,
            http.client.HTTPException,
            json.JSONDecodeError,
        ) as e:
            log(f"  retry {attempt + 1}/{HTTP_RETRIES} after RPC error on {env}: {e}")
            time.sleep(5 * (attempt + 1))
    raise RuntimeError(f"{method}: RPC ({env}) gave up after {HTTP_RETRIES} attempts")


def wiring_failures(chain_id: int, deployment: dict) -> list[str]:
    c = deployment["contracts"]
    router, oracle, registry = c["ERC8262Verifier"], c["ERC8262Oracle"], c["SettlementRegistry"]
    checks = [
        (f"ERC8262Oracle.verifier() at {oracle}", eth_call_address(chain_id, oracle, SELECTOR_VERIFIER), router),
        (f"SettlementRegistry.oracle() at {registry}", eth_call_address(chain_id, registry, SELECTOR_ORACLE), oracle),
    ]
    for proof_type, name in enumerate(VERIFIER_STEMS, start=1):  # ProofTypes 0x01..0x09, in order
        got = eth_call_address(chain_id, router, SELECTOR_GET_VERIFIER + f"{proof_type:064x}")
        checks.append((f"router {router} getVerifier({proof_type}) ({name})", got, c["proofTypeVerifiers"][name]))
    return [
        f"wiring: {what} is {got}, address file says {want}"
        for what, got, want in checks
        if got.lower() != want.lower()
    ]


def ownership_failures(chain_id: int, deployment: dict, manifest: dict) -> list[str]:
    """Bind the Timelock (and the owner) to this deployment.

    The router and the Oracle are the Ownable2Step contracts (the registry is immutable
    and has no owner or admin). Their owner and pendingOwner must be the file's roles.
    A non-zero Timelock must be one of them on both contracts, since Deploy starts the
    handoff to it. A zero Timelock must not hide a real one: neither contract may be
    owned or pending-owned by code that is a Timelock build (its runtime hashes to the
    manifest's Timelock runtimeKeccak; Timelock has no immutables). Limit: only a
    Timelock built at gitCommit matches; one from another build is not caught.
    """
    c, roles = deployment["contracts"], deployment["roles"]
    timelock = c["Timelock"].lower()
    failures, holders = [], set()
    for name in ("ERC8262Verifier", "ERC8262Oracle"):
        owner = eth_call_address(chain_id, c[name], SELECTOR_OWNER).lower()
        pending = eth_call_address(chain_id, c[name], SELECTOR_PENDING_OWNER).lower()
        holders.update(a for a in (owner, pending) if a.startswith("0x") and a != ZERO_ADDRESS)
        if owner != roles["owner"].lower():
            failures.append(f"ownership: {name}.owner() is {owner}, address file roles.owner says {roles['owner']}")
        if pending != roles["pendingOwner"].lower():
            failures.append(
                f"ownership: {name}.pendingOwner() is {pending}, "
                f"address file roles.pendingOwner says {roles['pendingOwner']}"
            )
        if timelock != ZERO_ADDRESS and timelock not in (owner, pending):
            failures.append(f"ownership: Timelock {c['Timelock']} is neither {name}.owner() nor pendingOwner()")
    if timelock == ZERO_ADDRESS:
        want = (manifest.get("Timelock") or {}).get("runtimeKeccak", "").lower()
        for holder in sorted(holders):
            code = eth_get_code(chain_id, holder)
            if code and want and keccak256(bytes.fromhex(code)) == want:
                failures.append(f"ownership: Timelock is zero, but {holder} (a Timelock build) owns this deployment")
    return failures


COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


def deployed_commit(deployment: dict) -> str:
    commit = deployment.get("gitCommit")
    if not isinstance(commit, str) or not COMMIT_RE.match(commit):
        raise SystemExit(f"gitCommit must be a full 40-hex commit sha, got {commit!r}")
    return commit


def load_manifest(deployment: dict) -> dict:
    commit = deployed_commit(deployment)
    shown = subprocess.run(["git", "show", f"{commit}:docs/audit/build-manifest.json"], capture_output=True, text=True)
    if shown.returncode != 0:
        raise SystemExit(
            f"cannot read docs/audit/build-manifest.json at gitCommit {commit!r} (needs full git history): "
            + shown.stderr.strip()
        )
    return json.loads(shown.stdout)["contracts"]


def manifest_entry(manifest: dict, t: Target) -> dict | None:
    if t.name in ("RelationsLib", "ZKTranscriptLib"):
        stem = Path(t.source).stem.removesuffix("_verifier")
        return (manifest.get(f"{camel(stem)}Verifier") or {}).get("linkedLibraries", {}).get(t.name)
    entry = manifest.get(t.name)
    return entry if entry and entry.get("source") == t.source else None


def zero_ranges(runtime: str, ranges: list[tuple[int, int]]) -> str:
    chars = list(runtime)
    for start, length in ranges:
        chars[2 * start : 2 * (start + length)] = "0" * (2 * length)
    return "".join(chars)


def build_failures(root: Path, chain_id: int, targets: list[Target], manifest: dict) -> list[str]:
    failures = []
    for t in targets:
        entry = manifest_entry(manifest, t)
        if not entry:
            failures.append(f"build: {t.label}: no build-manifest entry for {t.source}:{t.name}")
            continue
        runtime = strip0x((blockscout_record(chain_id, t.address) or {}).get("deployed_bytecode") or "").lower()
        # Mask positions come from the local build of gitCommit, never from the target.
        code = json.loads((root / "out" / Path(t.source).name / f"{t.name}.json").read_text())["deployedBytecode"]
        refs = list((code.get("immutableReferences") or {}).values())
        refs += [locs for libs in (code.get("linkReferences") or {}).values() for locs in libs.values()]
        ranges = [(loc["start"], loc["length"]) for locs in refs for loc in locs]
        if t.name in ("RelationsLib", "ZKTranscriptLib"):
            ranges.append((1, 20))  # the library's own address (call protection)
        got = keccak256(bytes.fromhex(zero_ranges(runtime, ranges))) if runtime else "<no code>"
        if got != entry["runtimeKeccak"].lower():
            failures.append(f"build: {t.label} {t.address}: runtime keccak {got} != manifest {entry['runtimeKeccak']}")
    return failures


def submit(root: Path, chain_id: int, t: Target, explorer: str) -> str | None:
    """Run forge verify-contract; return the match Sourcify reported, if any."""
    cmd = [
        os.environ.get("FORGE", "forge"),
        "verify-contract",
        t.address,
        f"{t.source}:{t.name}",
        "--chain",
        str(chain_id),
        "--compiler-version",
        SOLC,
        "--verifier",
        explorer,
        "--skip-is-verified-check",
        "--watch",
    ]
    if explorer == "blockscout":
        cmd += ["--verifier-url", f"{BLOCKSCOUT[chain_id]}/api/"]
    if t.constructor_args:
        cmd += ["--constructor-args", t.constructor_args]
    if explorer == "etherscan":
        # Etherscan needs the addresses. Sourcify and Blockscout read them from the
        # deployed code; passing them there puts `libraries` into the compiler settings,
        # which changes the metadata hash and yields only a partial match.
        for lib in t.libraries:
            cmd += ["--libraries", lib]
    # foundry.toml's [etherscan] table interpolates ETHERSCAN_API_KEY; forge refuses to
    # start when it is unset, even for Sourcify and Blockscout.
    env = {**os.environ, "ETHERSCAN_API_KEY": os.environ.get("ETHERSCAN_API_KEY", "")}
    for attempt in range(HTTP_RETRIES):
        try:
            result = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, timeout=SUBMIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            log(f"  submit {explorer}: no result after {SUBMIT_TIMEOUT}s; counted as failed")
            return None
        output = result.stdout + result.stderr
        if "Too many requests" not in output:
            break
        log(f"  {explorer} rate limit; retry {attempt + 1}/{HTTP_RETRIES}")
        time.sleep(30 * (attempt + 1))
    tail = [line for line in output.splitlines() if line.strip()][-2:]
    log(f"  submit {explorer}: exit {result.returncode}: {' | '.join(tail)[-240:]}")
    if "already fully verified" in output:
        return "exact_match"
    reported = re.search(r"Status: `(\w+)`", output)
    return reported.group(1) if reported else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("chain_id", type=int, help="a chain with an address file in deployments/")
    parser.add_argument("--check-only", action="store_true", help="query explorers only; no build or submission")
    parser.add_argument(
        "--root",
        type=Path,
        help="checkout of the file's gitCommit to build (default: . to submit; with --check-only, a temporary "
        "worktree of gitCommit)",
    )
    parser.add_argument(
        "--deployment",
        type=Path,
        help="address file (default: deployments/<chainId>.json under the current directory)",
    )
    args = parser.parse_args()

    deployment_path = args.deployment or Path("deployments") / f"{args.chain_id}.json"
    if not deployment_path.is_file():
        raise SystemExit(f"no address file {deployment_path}")
    if args.chain_id not in BLOCKSCOUT or args.chain_id not in RPC:
        raise SystemExit(f"chain {args.chain_id}: no Blockscout instance or RPC known; add it to BLOCKSCOUT and RPC")
    deployment = json.loads(deployment_path.read_text())
    if deployment.get("chainId") != args.chain_id:
        raise SystemExit(f"{deployment_path} is for chain {deployment.get('chainId')}, not {args.chain_id}")
    key = os.environ.get("ETHERSCAN_API_KEY", "")
    explorers = ["sourcify", "blockscout"] + (["etherscan"] if key else [])
    commit = deployed_commit(deployment)
    log(f"chain {args.chain_id}, gitCommit {commit}, explorers: {', '.join(explorers)}")
    if not key:
        log("ETHERSCAN_API_KEY unset: Etherscan/Basescan not checked")

    targets = contract_targets(deployment)
    with build_root(args.root, args.check_only, commit) as root:
        return run(args, root, deployment, targets, explorers, key)


@contextlib.contextmanager
def build_root(given: Path | None, check_only: bool, commit: str):
    """A checkout of `commit`, built with forge. --check-only without --root makes one."""
    if given is not None or not check_only:
        root = (given or Path(".")).resolve()
        require_checkout_of(root, commit)
        forge_build(root)
        yield root
        return
    work = Path(tempfile.mkdtemp(prefix="verify-deployment-"))
    root = work / "src"
    try:
        git(Path("."), "worktree", "add", "--detach", str(root), commit)
        git(root, "submodule", "update", "--init", "--recursive")
        forge_build(root)
        yield root
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(root)], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)


def git(cwd: Path, *argv: str) -> str:
    result = subprocess.run(["git", "-C", str(cwd), *argv], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"git {' '.join(argv)}: {result.stderr.strip()}")
    return result.stdout


def require_checkout_of(root: Path, commit: str) -> None:
    """The build inputs at `root` (sources, settings, forge-std) must be `commit`'s."""
    diff = subprocess.run(
        ["git", "-C", str(root), "diff", "--quiet", commit, "--", "src", "foundry.toml", "lib"], capture_output=True
    )
    if diff.returncode != 0:
        raise SystemExit(f"{root} does not build gitCommit {commit}: src/, foundry.toml or lib/ differ from it")


def forge_build(root: Path) -> None:
    build = subprocess.run(
        [os.environ.get("FORGE", "forge"), "build", "--skip", "test", "script"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if build.returncode != 0:
        log(build.stdout + build.stderr)
        raise SystemExit("forge build failed")


def run(
    args: argparse.Namespace, root: Path, deployment: dict, targets: list[Target], explorers: list[str], key: str
) -> int:
    sourcify_reported: dict[str, str] = {}
    if args.check_only:
        targets += libraries_from_blockscout(args.chain_id, targets)
    else:
        targets = resolve(root, args.chain_id, targets)
        # Sourcify first: Blockscout imports Sourcify matches on its own, so the
        # Blockscout pass only submits what it has not picked up (and stays under its
        # rate limit).
        for explorer in explorers:
            if explorer == "blockscout":
                time.sleep(BLOCKSCOUT_IMPORT_WAIT)
            for t in targets:
                status = statuses(args.chain_id, t, [explorer], key)[explorer]
                if status in PASSING[explorer] or sourcify_reported.get(t.address.lower()) in PASSING[explorer]:
                    continue
                log(f"{t.label} {t.address}: {explorer}={status}, submitting")
                reported = submit(root, args.chain_id, t, explorer)
                if explorer == "sourcify" and reported:
                    sourcify_reported[t.address.lower()] = reported

    failures = structural_failures(targets, deployment)
    manifest = load_manifest(deployment)
    failures += wiring_failures(args.chain_id, deployment)
    failures += ownership_failures(args.chain_id, deployment, manifest)
    failures += build_failures(root, args.chain_id, targets, manifest)
    for t in targets:
        result = statuses(args.chain_id, t, explorers, key)
        # A cached lookup can lag a submission that just returned exact_match, so submit
        # mode may pass here on forge's word; CI's --check-only run is the authoritative check.
        if sourcify_reported.get(t.address.lower()) in PASSING["sourcify"] and result["sourcify"] == "match":
            result["sourcify"] = sourcify_reported[t.address.lower()]
        bad = {e: s for e, s in result.items() if s not in PASSING[e]}
        mark = "FAIL" if bad else "ok  "
        log(f"{mark} {t.label:44} {t.address} " + " ".join(f"{e}={s}" for e, s in result.items()))
        if bad:
            failures.append(f"{t.label} {t.address}: {bad}")
    if failures:
        log(f"\n{len(failures)} failure(s) on chain {args.chain_id}:")
        for f in failures:
            log(f"  {f}")
        return 1
    log(f"\nall {len(targets)} contracts verified on {', '.join(explorers)} (chain {args.chain_id})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
