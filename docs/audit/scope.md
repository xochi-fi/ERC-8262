# Audit scope (ERC-8262#30)

The audit scope planned for `audit-candidate-1` (`9e62ca8`), kept as a record.
Candidate 1 was frozen, not audited. Main is open for development;
`audit-candidate-2` is cut before the Q1 audit, with a new scope, manifest and
SDK pin ([`freeze-plan.md`](freeze-plan.md#cutting-audit-candidate-2)).

## In scope

- `src/ERC8262Oracle.sol`, `src/ERC8262Verifier.sol`, `src/Timelock.sol`,
  `src/libraries/`, `src/interfaces/` (except `ISettlementRegistry.sol`).
- `circuits/` (all nine circuits and `circuits/shared`).
- `src/generated/` as generated output: the nine UltraHonk verifiers from bb 6.0.0,
  patched by `scripts/patch-pairing-yul.sh`. Review the patch and the circuit-to-VK
  binding (`VK_HASH`), not the bb template.
- `script/`, including the registry's deploy and record steps.
- PATTERN (0x03): nothing in scope binds `settlement_root` to a trade; the circuit
  leaves it unconstrained and the Oracle checks only that it is canonical.

## Out of scope (deferred)

`src/SettlementRegistry.sol` and `ISettlementRegistry.sol`. XIP-1 anti-structuring
([#37]) is not an audit claim, for the registry or the `pattern` circuit; [#38]-[#40]
change the registry, Oracle and pattern circuit, and a later round audits that diff.

Boundary: the Oracle does not call the registry. The registry calls `IERC8262Oracle`
and `ERC8262Oracle.isAttestationRevoked`, `jurisdictionReportingThreshold`,
`isValidReportingThreshold`, `paused`, `isProofTypePaused` and
`verifier().resolveVerifier`. It must not reach mainnet before its audit.
`deploySettlementRegistry` in `deployments/config/<chainId>.json` (absent = false, test
chains only) gates our deploy only: anyone can CREATE2 the registry at its predicted
address, so `deployments/<chainId>.json` is the only official address list.

[#37]: https://github.com/xochi-fi/ERC-8262/issues/37
[#38]: https://github.com/xochi-fi/ERC-8262/issues/38
[#39]: https://github.com/xochi-fi/ERC-8262/issues/39
[#40]: https://github.com/xochi-fi/ERC-8262/issues/40

## Build

One compiler setting for every contract; there are no per-file profiles. Why not `via_ir`, and what runs 50 costs: [`compiler-settings.md`](compiler-settings.md).

| Setting | Value |
| ------- | ----- |
| solc | 0.8.28 |
| EVM version | cancun |
| Optimizer | enabled, 50 runs |
| viaIR | false |

The same settings apply to the linked libraries, which forge deploys as separate
contracts: the verifiers' `RelationsLib` and `ZKTranscriptLib`, and the Oracle's
`OracleValidation` (all public-input validation; `src/libraries/OracleValidation.sol`).
Source verification submits these settings for every contract, the libraries
included; the address files do not list libraries (`OracleValidation`'s address is in
the Deploy log and `build-manifest.json` `ERC8262Oracle.linkedLibraries`).
[`build-manifest.json` at the tag](https://github.com/xochi-fi/ERC-8262/blob/audit-candidate-1/docs/audit/build-manifest.json)
records the settings for each contract, with its runtime size and keccak and the
VK_HASH of each verifier. `make manifest` regenerates main's copy.

Toolchain: nargo 1.0.0, bb 6.0.0, `@aztec-foundation/bb.js` 6.0.0,
`@noir-lang/noir_js` 1.0.0, forge 1.5.1.

Runtime sizes (EIP-170 limit 24,576 B) are in the manifest; `make size-gate`
enforces the limit in CI.

## Kept as specified

**0x04 ATTESTATION cross-chain and cross-Oracle replay.** The ATTESTATION circuit
binds no `chain_id` or `oracle_address`. A proof is refused on another chain, or by
another Oracle on the same chain, only because its `credential_root` is not
registered there. Each Oracle registers credential roots per provider through its
own publisher and signing key, with a 48 h TTL. This is the behaviour ERC-8262
specifies ("Cross-chain replay" in Security Considerations; `docs/THREAT_MODEL.md`).
The owner decided to keep it for the audit. A deployment that publishes the same
root on two chains, or to two Oracles, accepts the same proof on both, and each
records its own attestation. The `proofHash` guard still stops replay into the same
(chain, Oracle). Binding it in-circuit needs new public inputs, a new verifier and an
SDK change. An Oracle-side check alone would add 12 B to the Oracle.

**Revoked credential roots.** A revoked root reverts `RevokedCredentialRoot(root)`.
This happens whether or not the root is also past its TTL. `CredentialRootExpired`
is reserved for an unrevoked root past its TTL.

## Canonical encodings (ERC-8262#41)

- Fix 1 (Oracle and router): `ProofTypes.decodePublicInputs` reverts
  `NonCanonicalPublicInput(index)` on any public-input word >= r. The Oracle's
  `_requireCanonicalProof` reverts `NonCanonicalProof(index)` on any proof word >= r.
- Fix 2 (direct calls to a generated verifier): the bb 6.0.0 template refuses a
  public input >= r (`ValueGeFieldOrder`), a pairing-point limb over its bound
  (`ValueGeLimbMax`) and a G1 coordinate >= q (`ValueGeGroupOrder`) instead of
  reducing them. `test_realProof_generatedVerifiers_refuseNonCanonicalWords` covers
  all nine verifiers.
