# CLAUDE.md

## Project Overview

ERC-8262: a standard for zero-knowledge compliance proofs on Ethereum. Users prove AML/sanctions compliance with a ZK proof. A verifier checks the proof and learns only the answer. What an operator stores and discloses off-chain is outside this standard.

- ERC PR: https://github.com/ethereum/ERCs/pull/1747
- Discussion: https://ethereum-magicians.org/t/erc-8262-zero-knowledge-compliance-oracle/28543
- Spec in repo: `ERC-8262.md`

## Architecture

- **Solidity contracts** (src/): Foundry project, Solidity 0.8.28, Cancun EVM, optimizer runs 50 (not via_ir; see foundry.toml)
- **Noir circuits** (circuits/): ZK circuits for each proof type, compiled with nargo/bb
- **Generated verifiers**: bb generates UltraHonk Solidity verifiers from compiled circuits
- **One verifier per proof type**: ERC8262Verifier routes to the correct generated verifier

## Key Commands

```bash
make build                     # compile contracts + circuits
make test                      # run Solidity tests
make test-noir                 # run Noir circuit tests (workspace)
make test-sdk                  # run TS consumer SDK tests (in test/sdk/)
make test-all                  # run all tests
make mutate                    # fail if any Oracle validator check can be removed with tests still green
make fmt                       # format Solidity
make fmt-check                 # check formatting (CI/pre-commit)
make lint                      # lint (fmt-check)
make slither                   # run Slither static analysis
make fixtures                  # regenerate proof fixtures + verifiers, then run the size gate
make size-gate                 # fail if a deployed contract or linked library is over EIP-170, or a verifier lacks the pairing patch
make manifest                  # write docs/audit/build-manifest.json (compiler settings, runtime keccak, VK_HASH, toolchain)
make snapshot                  # capture gas baseline
make deploy-dry-run            # simulate Deploy -> Bootstrap -> credential root on Base Sepolia + Sepolia forks
make verify-deployment CHAIN=<id> DEPLOY_ROOT=<dir>  # source-verify deployments/<id>.json (dir: checkout of gitCommit)
make check-verified            # fail unless each recorded contract is verified as itself (CI-gated)
make help                      # list all targets

# circuit development (workspace)
cd circuits && nargo compile --workspace   # compile all circuits
cd circuits && nargo test --workspace      # run all circuit tests
cd circuits/<name> && nargo test           # run a single circuit's tests
```

## Contract Structure

- `src/interfaces/`: IERC8262Verifier, IERC8262Oracle, IUltraVerifier, ISettlementRegistry
- `src/libraries/`: ProofTypes (encoding + alignment), JurisdictionConfig (thresholds + signed-signals policy), AccessControl (GUARDIAN / REGISTRAR / CONFIG role split), EIP712Attestation (typed data hashing for attestations), EIP712CredentialRoot (typed data hashing for credential roots), Ownable2Step (two-step ownership transfer), Pausable (global + per-proof-type pause), OracleValidation (external library: the Oracle's per-proof-type `_validate*Inputs` and the `Registries` struct they read; linked into the Oracle like the verifiers' `RelationsLib`, deployed by forge through the CREATE2 deployer under `create2_library_salt`)
- `src/`: ERC8262Verifier (routes to per-type verifiers), ERC8262Oracle (attestation storage + input validation via the linked OracleValidation + 8 registries + ratchet + replay), SettlementRegistry (immutable; trades keyed `keccak256(abi.encode(subject, tradeRef))`, 2-16 legs, each compliance attestation backs one leg across all trades, copies the Oracle's jurisdiction reporting threshold at registration, re-checks every leg's `isAttestationRevoked` at finalize (at record only after the revocation epoch, Oracle `invalidationCount` + router `revocationCount`, moves), and while governance blocks closing (XIP-1 L7: revoked leg, revoked trade threshold, PATTERN refused) it takes no more legs and only the subject's proof-less `abandonTrade` closes it, never flagged (causes 2 and 3 only once one unbroken block recorded by `markBlocked`, at least a day before `expiresAt`, outlasts it, judged by the Oracle's and router's `resumeCount`, so transient or separate pauses give no escape; a `markBlocked` after `expiresAt` seals an open abandon against later resumes; `canAbandon` says when); needs the concrete `ERC8262Oracle`), Timelock (2-tier 24h HIGH / 6h LOW selector-gated admin delay)
- `src/generated/`: auto-generated UltraHonk verifiers (do not edit, regenerate via `scripts/generate-fixtures.sh`)
- `test/`: Foundry tests (unit, fuzz, invariant, integration with real proofs); `Incident_VerifierSoundness.t.sol` is the runbook-as-code for soundness incidents (audit F-7); `ValidatorChecks.t.sol` holds one rejection test per Oracle validator check and proof type (add a case there when `make mutate` reports a survivor)
- `test/fixtures/`: binary proof fixtures generated by `scripts/generate-fixtures.sh` for all 9 proof types. The signed types' Prover.toml files (`compliance_signed`, `risk_score_signed`, `compliance_multi_signed`) carry precomputed signatures from public test keys, bound to chain 31337 and `IntegrationTest`'s Oracle address; moving the Oracle deployment in `IntegrationTest.setUp` or changing a signed digest in `circuits/shared` invalidates them, and `generate-fixtures.sh` then aborts at `nargo execute`. Re-sign with `@xochi/provider` (`signSignals` / `signSlotPayload`); each Prover.toml header names its keys and digest
- `test/sdk/`: TypeScript consumer SDK tests (noir_js + bb.js + anvil + on-chain verify); `verifier-drift.test.ts` fails when any `src/generated/*_verifier.sol` VK_HASH differs from its compiled circuit (regenerate all verifiers after touching `circuits/shared`)
- `script/`: deployment scripts (`Deploy.s.sol`, `RecordDeployment.s.sol`, `Bootstrap.s.sol`, `PublishCredentialRoot.s.sol`, `DryRun.s.sol`; shared logic in `script/lib/`). Per-chain inputs in `deployments/config/<chainId>.json` (84532, 11155111), role holders and provider keys from env (`.env.example`), output `deployments/<chainId>.json` written only by `RecordDeployment` from verified on-chain state; Bootstrap writes only to a fresh Oracle (never restores revoked or rotated entries); runbook in `docs/DEPLOYMENT.md`
- `scripts/`: development scripts (`generate-fixtures.sh`, `parity-check.py` -- CI-gated arity check between circuits, generated verifiers, and Solidity expectations, `mutate-validators.py` -- CI-gated mutation run that deletes each `revert` and `_assert*`/`_validate*`/`_require*` call in the Oracle's and OracleValidation's validators (incl. `_requireCanonicalProof`) one at a time and fails if the Solidity suite still passes; `--shard=K/N` splits it across CI jobs)

## Circuit Structure

Nargo workspace at `circuits/Nargo.toml`. Each proof type is a separate Noir project:

- `circuits/shared/`: shared library (hash, merkle, risk, providers, sig, constants, validation). The `sig` module powers in-circuit ECDSA-secp256k1 verification of provider-signed signals.
- `circuits/compliance/`: jurisdiction-aware compliance proof
- `circuits/compliance_signed/`: same plus an in-circuit provider signature over the screening payload
- `circuits/risk_score/`: raw risk-score proof (threshold GT/LT, range)
- `circuits/risk_score_signed/`: signed variant of risk_score
- `circuits/compliance_multi_signed/`: M-of-N quorum across up to 5 registered signers
- `circuits/pattern/`: pattern detection (anti-structuring, velocity, round amounts)
- `circuits/attestation/`: credential verification (KYC tier, accreditation)
- `circuits/membership/`: Merkle inclusion proof
- `circuits/non_membership/`: sorted Merkle adjacency proof (full-Field comparison, no u64 truncation)

`compliance` and `risk_score` both use `compute_risk_score()` from shared. Compliance is the primary jurisdiction-aware proof (provider-committed, timestamp-bound). Risk score is a raw scoring primitive for custom integrations (no jurisdiction, supports GT/LT/range). The `_signed` variants add a secp256k1 ECDSA verify in-circuit over a Pedersen digest of `(domain, chain_id, oracle_address, provider_set_hash, signals, weights, timestamp, submitter)`, where `domain` is per proof type (`DOMAIN_SIGNED_SIGNALS` for 0x07, `DOMAIN_RISK_SIGNED_SIGNALS` for 0x08) so a signature for one type cannot satisfy the other. Same semantics as their unsigned siblings; three extra public inputs -- `signer_pubkey_hash` (validated against the Oracle's signer registry), `chain_id` (must equal `block.chainid`), and `oracle_address` (must equal the consuming Oracle's `address(this)`). In the signed variants the sibling's `timestamp` is the one the provider signed. The chain/oracle binding (audit F-6) ensures a provider signature cannot be replayed across chains or against alternate Oracle deployments; the Oracle's `MAX_PROOF_AGE` check on the signed timestamp (both types) bounds how long it can be used. Every timestamped type, including unsigned 0x02 RISK_SCORE and 0x03 PATTERN, is held to `MAX_PROOF_AGE` with no future tolerance (clients stamp from the chain: `min(now, latest block timestamp)`). Every type except 0x02 and 0x03 also ratchets per (subject, jurisdiction, type) on its own public timestamp. 0x04-0x06 and 0x08, like 0x02 and 0x03, bind no jurisdiction, so their key is the caller's `jurisdictionId` and naming another one sidesteps the ratchet (bounded by `MAX_PROOF_AGE`); they keep it because within one key it stops the slot moving to an earlier proof. 0x02 and 0x03 drop it because their honest flows submit out of order (ERC-8262.md "Ratchet scope").

`compliance_multi_signed` (0x09) extends the signed model to M-of-N: up to `MAX_PROVIDERS_MULTI = 5` parallel signer slots, with a runtime `threshold_m`. A slot is active iff its public `signer_pubkey_hash` is non-zero; each active slot's signature, distinctness, and individual risk-floor compliance are enforced in-circuit. The Oracle additionally enforces the per-jurisdiction `minMultiProviderThreshold` (US/SG/UAE require M ≥ 2). Trust model: from "one trusted provider" to "M of N independent providers all agree".

## Proof Types

Circuit names match Solidity `ProofTypes` constants 1:1. Public input counts are _logical_ inputs (what the circuit's `main()` declares as `pub`). The generated UltraHonk verifiers see `PAIRING_POINTS_SIZE` (8 with bb 6.0.0) more inputs per type: the pairing-point object the proof carries (`NUMBER_OF_PUBLIC_INPUTS - PAIRING_POINTS_SIZE == logical count`; no circuit declares a `pub` array, so physical == logical).

| ID   | ProofType               | Circuit                 | Logical Public Inputs                                                                  |
| ---- | ----------------------- | ----------------------- | -------------------------------------------------------------------------------------- |
| 0x01 | COMPLIANCE              | compliance              | 6                                                                                      |
| 0x02 | RISK_SCORE              | risk_score              | 9 (bounds + result + config + provider_set + timestamp + submitter)                    |
| 0x03 | PATTERN                 | pattern                 | 8 (analysis + result + threshold + window + tx_set_hash + submitter + settlement_root + timestamp) |
| 0x04 | ATTESTATION             | attestation             | 6                                                                                      |
| 0x05 | MEMBERSHIP              | membership              | 5                                                                                      |
| 0x06 | NON_MEMBERSHIP          | non_membership          | 5                                                                                      |
| 0x07 | COMPLIANCE_SIGNED       | compliance_signed       | 9 (compliance + signer_pubkey_hash + chain_id + oracle_address)                        |
| 0x08 | RISK_SCORE_SIGNED       | risk_score_signed       | 12 (risk_score + signer_pubkey_hash + chain_id + oracle_address)                       |
| 0x09 | COMPLIANCE_MULTI_SIGNED | compliance_multi_signed | 14 (compliance + threshold_m + 5 signer_pubkey_hash + chain_id + oracle_address)       |

## Conventions

- Custom errors over require strings
- Named mapping parameters
- Events for all state changes
- NatSpec on public/external functions
- Pedersen hash for in-circuit hashing (Poseidon2 API private in Noir 1.0-beta)
- All public inputs are bytes32-encoded field elements (must be 32-byte aligned and canonical: `ProofTypes.decodePublicInputs`, used by the Oracle and every router verify path, reverts `NonCanonicalPublicInput(index)` on any word >= r; test fixtures that use `keccak256` values reduce them mod r)
- Verification path is fully `view` (IUltraVerifier, IERC8262Verifier, generated verifiers)
- Proof hashes keyed on `keccak256(abi.encodePacked(proof, proofType, block.chainid, address(this)))` to prevent cross-type, cross-chain, and cross-Oracle replay (audit F-6). Use `ERC8262Oracle.computeProofHash(proof, proofType)` as the source of truth from off-chain code.

## Oracle Registries

The Oracle validates public inputs for every proof type via on-chain registries (`OracleValidation.Registries` fields, held in the Oracle as `_registries`, except `_credentialSigner`):

- `validConfigs`: provider config hashes (append-only + revocable; current config cannot be revoked)
- `providerSets`: (config hash, provider_set_hash) bindings (REGISTRAR, 24h Timelock tier like signer keys). Revocation is a permanent tombstone (`ProviderSetPermanentlyRevoked`) and leaves issued attestations live (GUARDIAN `invalidateAttestation`); bindings are scoped to `configGeneration[config]`, which eviction bumps, so re-registering an evicted config does not revive them. After `updateProviderConfig` the REGISTRAR must bind the new config's sets (`script/RegisterProviderSets.s.sol`). Every type carrying `provider_set_hash` (0x01, 0x02, 0x07, 0x08, 0x09) must present a registered pair, else `InvalidProviderSetHash(configHash, providerSetHash)`; matching the caller's `providerSetHash` argument alone is not enough. Trust-on-publish like `configProviders` (the Oracle cannot recompute the Pedersen commitment). 0x09 proofs carry the config's canonical set `H_provider_set(expansion, configWeights)` (testnet: `0x1e31...6f5b`, pinned in `circuits/shared/src/providers.nr`); Bootstrap registers it with provider 1's single-provider set from `deployments/config/<chainId>.json` `providerSetHashes` (labelled). `scripts/provider-set-binding-check.py` (in `make parity-check`, CI-gated) fails if a validator stops binding it or reads the wrong word
- `validMerkleRoots`: merkle roots for MEMBERSHIP / NON_MEMBERSHIP proofs
- `validReportingThresholds`: reporting thresholds for PATTERN proofs; `registerReportingThreshold(jurisdictionId, threshold)` (REGISTRAR, 24h Timelock tier where the Timelock alone holds REGISTRAR; <= the pattern circuit max for split trades) adds one and sets `jurisdictionReportingThreshold[jurisdictionId]`, the value SettlementRegistry copies onto a trade and requires the finalizing PATTERN proof to use
- `credentialRoots`: per-provider credentials trees for ATTESTATION (48h TTL, publisher-EOA gated)
- `signerProvider`: secp256k1 signer pubkey commitments for COMPLIANCE_SIGNED / RISK_SCORE_SIGNED / COMPLIANCE_MULTI_SIGNED (each non-zero slot in 0x09 must be registered here, and its provider must be in the proof config's expansion, else `SignerProviderNotInConfig`)
- `_credentialSigner`: per-provider credential-root signing key for ATTESTATION (separate from publisher EOA)

Per-jurisdiction policy: `JurisdictionConfig.requireSignedSignals(uint8)` returns true for US (BSA), Singapore (MAS), and UAE (VARA). The Oracle's submission dispatcher rejects unsigned COMPLIANCE / RISK_SCORE for those jurisdictions with `SignedSignalsRequired`. Where `minMultiProviderThreshold` is above 1 (the same three), it also rejects the single-provider COMPLIANCE / COMPLIANCE_SIGNED with `MultiProviderRequired(jurisdictionId, proofType, floor)` (unsigned 0x01 reports `SignedSignalsRequired` first), so no strict-jurisdiction slot -- `checkCompliance` or `checkComplianceByType(.., 0x07)` -- ever holds one provider's word; only 0x09 with M >= 2 serves them.

Admin functions: `registerProviderSetHash`, `revokeProviderSetHash`, `registerMerkleRoot`, `revokeMerkleRoot`, `registerReportingThreshold`, `revokeReportingThreshold`, `revokeConfig`, `updateProviderConfig`, `setProviderPublisher`, `setCredentialSigner`, `publishCredentialRoot` (publisher), `revokeCredentialRoot`, `registerSignerPubkeyHash`, `revokeSignerPubkeyHash`.

Verifier rotation: nothing on-chain checks a candidate verifier's public-input count (`setVerifierInitial` / `proposeVerifier` check code, codehash and revocation). Run `script/CheckVerifierArity.s.sol` against the candidate (with `VERIFIER_ROUTER`, so the live verifier's count is the reference) before proposing it; see `docs/DEPLOYMENT.md` "A public-input layout change requires a full redeploy".

## TypeScript SDK Test

`test/sdk/` contains a standalone TS consumer test validating the integrator path:

- Loads compiled circuit JSON from `circuits/{name}/target/`
- Generates proofs via `@noir-lang/noir_js` + `@aztec-foundation/bb.js` (UltraHonk, `verifierTarget: 'evm'`)
- Deploys contracts to anvil, verifies proofs on-chain
- Run: `make test-sdk` (requires `npm install` first)

## Pre-commit Hook

`.githooks/pre-commit` runs `forge fmt --check`. Configured via `core.hooksPath = .githooks`.
