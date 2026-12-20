# Integration

How a proof gets from a client to an attestation, the submission errors integrators hit first, retroactive flagging, and the SettlementRegistry. The normative rules are in [ERC-8262.md](../ERC-8262.md); this file does not restate them.

## How it works

```
User's client fetches signed risk signals from screening providers
  -> Computes risk score locally (deterministic formula, published weights)
  -> Generates ZK proof (Noir circuit, UltraHonk backend) that:
       - Signal values were used (hidden)
       - Published weights were applied correctly (public config hash)
       - Score meets jurisdiction threshold (boolean: yes/no)
  -> Proof submitted on-chain to ERC8262Oracle
  -> Oracle routes to the correct UltraHonk verifier via ERC8262Verifier
  -> Attestation recorded on-chain (subject, jurisdiction, timestamp, proof hash)
```

The signed variants (0x07, 0x08) verify a secp256k1 ECDSA signature in-circuit over the screening payload, so a user cannot submit fabricated signal values. 0x09 extends this to an M-of-N quorum across up to 5 registered signers, with a runtime `threshold_m`. The `signer_pubkey_hash` public input is checked against an on-chain registry (`registerSignerPubkeyHash`), so a compromised provider key can be rotated without redeploying circuits.

## Jurisdiction thresholds and policy

Risk scores are in basis points (0-10000 = 0.00%-100.00%). The normative thresholds are in [ERC-8262.md §Jurisdiction Configuration](../ERC-8262.md#jurisdiction-configuration) and the acceptance rules in [§Jurisdiction Policy](../ERC-8262.md#jurisdiction-policy); the on-chain source of truth is [`src/libraries/JurisdictionConfig.sol`](../src/libraries/JurisdictionConfig.sol). In this implementation `JurisdictionConfig.requireSignedSignals` makes US (BSA), Singapore (MAS) and UAE (VARA) refuse unsigned proofs, and `minMultiProviderThreshold` (2 there) makes them refuse single-provider 0x01 and 0x07, so only 0x09 with M >= 2 serves them. EU (AMLD6) and UK (MLR) accept either.

## Client-side proof generation

Proofs are generated client-side using `@noir-lang/noir_js` and `@aztec-foundation/bb.js`:

```typescript
import { Noir } from "@noir-lang/noir_js";
import { Barretenberg, UltraHonkBackend } from "@aztec-foundation/bb.js";
import circuit from "./circuits/compliance/target/compliance.json";

const api = await Barretenberg.new();
const noir = new Noir(circuit);
const backend = new UltraHonkBackend(circuit.bytecode, api);

// Private inputs never leave the client
const inputs = {
  signals: ["20", "30", "10", "0", "0", "0", "0", "0"],
  weights: ["50", "30", "20", "0", "0", "0", "0", "0"],
  weight_sum: "100",
  provider_ids: ["1", "2", "3", "0", "0", "0", "0", "0"],
  num_providers: "3",
  // Public inputs
  jurisdiction_id: "0", // EU
  provider_set_hash: "0x...",
  config_hash: "0x...",
  timestamp: "1700000000",
  meets_threshold: "1",
};

const { witness } = await noir.execute(inputs);
const proof = await backend.generateProof(witness, { verifierTarget: "evm" });

// Submit proof.proof and proof.publicInputs to ERC8262Oracle.submitCompliance()
await api.destroy();
```

A higher-level SDK is available at [`@xochi/sdk`](https://github.com/xochi-fi/xochi-sdk) with typed input builders and automatic validation.

## Submission errors integrators hit first

Oracle custom errors; decode them from the revert data (the ABI is in `out/ERC8262Oracle.sol/ERC8262Oracle.json`).

| Error | When | Fix |
| ----- | ---- | --- |
| `InvalidProviderSetHash(bytes32 configHash, bytes32 providerSetHash)` | The proof's (`config_hash`, `provider_set_hash`) pair is not registered (0x01, 0x02, 0x07, 0x08, 0x09) | Use a provider set the deployment lists (`providerConfig.providerSetHashes` in `deployments/<chainId>.json`), or have the REGISTRAR register it; check with `isValidProviderSetHash(configHash, providerSetHash)` |
| `SignerProviderNotInConfig(uint256 providerId, bytes32 configHash)` | A signer of a 0x07, 0x08 or 0x09 proof belongs to a provider outside its config's expansion (`getProviderConfigExpansion(configHash)`) | Sign with keys of the config's providers |
| `MultiProviderRequired(uint8 jurisdictionId, uint8 proofType, uint8 floor)` | COMPLIANCE_SIGNED (or COMPLIANCE) for a jurisdiction whose provider minimum is above 1 (US, SG, UAE) | Submit COMPLIANCE_MULTI_SIGNED (0x09) with `threshold_m >= floor` |
| `SignedSignalsRequired(uint8 jurisdictionId, uint8 proofType)` | Unsigned COMPLIANCE / RISK_SCORE for US, SG or UAE | Use the signed variant (0x09 for compliance) |

## Retroactive flagging

Sanctions lists update continuously: an address clean at transaction time may be flagged 90 days later. Each compliance attestation records the provider set queried (`providerSetHash`), the clearing decision (`meetsThreshold`), a timestamp, and the proof hash, so a counterparty can retrieve the original attestation with `getHistoricalProof()` to show it could not have known ([ERC-8262.md §Retroactive Flagging](../ERC-8262.md#retroactive-flagging)).

The record is never altered or deleted, but its validity can change ([ERC-8262.md §Attestation Lifecycle](../ERC-8262.md#attestation-lifecycle)). `getHistoricalProof()` ignores current validity. Check `isAttestationValid()`, which returns `false` once an attestation has expired or been invalidated, and watch `AttestationInvalidated` (both are in the standard). In this implementation a GUARDIAN invalidates an attestation with `invalidateAttestation`, for example after a key, config or root compromise. `isAttestationRevoked()` reports guardian invalidation or a revoked verifier version, ignoring expiry. Indexers can read the proof type from the `proofType` field of each `ComplianceVerified` log without calling `getProofType`.

## SettlementRegistry

Standalone immutable contract that links split settlement proofs to a tradeId (XIP-1). When a large trade is split into sub-trades for privacy, the registry records each sub-trade's compliance proof and enforces an anti-structuring pattern proof at finalization. Trades are keyed per subject: `registerTrade(tradeRef, ...)` returns `tradeId = computeTradeId(msg.sender, tradeRef) = keccak256(abi.encode(subject, tradeRef))`, so no other caller can occupy a subject's id.

Not deployed on every chain: `deployments/<chainId>.json` records zero where it is off.

- No admin, no pause, no upgradability. The contract code is immutable.
- References the Oracle via `getHistoricalProof()` to validate proof existence; historical lookups never expire, so the registry enforces freshness. It also calls `ERC8262Oracle.isAttestationRevoked` and `jurisdictionReportingThreshold`, which `IERC8262Oracle` does not define, so it needs the reference Oracle.
- `registerTrade` takes 2-16 legs (the PATTERN circuit's 16 slots) and copies the Oracle's `jurisdictionReportingThreshold(jurisdictionId)` onto the trade (`Settlement.reportingThreshold`); it reverts `UnsupportedJurisdiction` if that is unset or no longer registered. The REGISTRAR sets it with `registerReportingThreshold(jurisdictionId, threshold)` (24 h timelock tier, only where the Timelock alone holds REGISTRAR); later changes affect only new trades.
- `recordSubSettlement` rejects any proof type other than COMPLIANCE / COMPLIANCE_SIGNED / COMPLIANCE_MULTI_SIGNED. Substituting a MEMBERSHIP, RISK_SCORE, ATTESTATION, or PATTERN attestation reverts with `NonComplianceProofType`.
- Each leg's attestation must be unexpired and unrevoked at record time (`AttestationExpired`, `AttestationRevoked`), recorded no earlier than `registerTrade` (`AttestationPredatesTrade`), and never used by any leg of any trade (`DuplicateSubSettlementProof`): one attestation evidences one payment.
- `expireTrade` sets `Settlement.expired`; only a successful `finalizeTrade` sets `finalized`.
- Governance can block closing (XIP-1 L7, `unprovableCause(tradeId)`): 1, a recorded leg is revoked (it can never be replaced and blocks `finalizeTrade`); 2, the trade's copied threshold was revoked; 3, the Oracle refuses PATTERN proofs (Oracle or router paused, PATTERN paused, no PATTERN verifier). While one holds, `recordSubSettlement` reverts `TradeUnprovable(tradeId, cause)`. The subject closes the trade with `abandonTrade(tradeId, 0, "")`: it sets `abandoned` (never `finalized`) and emits `TradeAbandonedUnprovable(tradeId, settledCount, cause)`. Cause 1 is permanent and counts at once, also after `expireTrade`; so does cause 2 once the jurisdiction's `jurisdictionReportingThreshold` is another registered value. Otherwise causes 2 and 3 can lift, so they count only after `expiresAt`, and only if the block `markBlocked(tradeId)` recorded before then (at least 1 day before it) has held without a break (no `resumeCount` change at the Oracle or router), else `ClosingBlockedTransiently`; `canAbandon(tradeId)` says whether the abandon is open. `markBlocked` is permissionless and repeatable while a cause holds and the trade is not past `expiresAt`; it sets `expiresAt` to at least `now + 7 days` (at most `createdAt + 14 days`) and to at least a day after the observation (at most `createdAt + 90 days`), so the trade records and finalizes after the cause lifts. Wallets and keepers MUST call it whenever they see a cause (`TradeUnprovable`, `unprovableCause` != 0), and again after any unpause: a trade nobody marks during a block that spans its deadline cannot be abandoned. Past `expiresAt`, `markBlocked` only seals: it succeeds iff `canAbandon` is open, extends nothing, and keeps the abandon open whatever resumes later (also once no cause holds; the sealed cause is reported). Keepers MUST seal, or the subject abandon, as soon as `canAbandon` opens: until then any resume (any unpause at the Oracle or router, a new threshold for any jurisdiction) closes it for good, and the trade can only be `expireTrade`d. The registry needs an Oracle and router from the same release: it reads their `resumeCount`s for this, and the Oracle's `invalidationCount` plus the router's `revocationCount` (both only grow) to skip re-checking earlier legs at record time while neither moves; its constructor reverts against a pair without them. With no cause it reverts `ClosingNotBlocked`; abandoning with a PATTERN proof is [#39](https://github.com/xochi-fi/ERC-8262/issues/39).
- `finalizeTrade` re-checks every recorded leg with `isAttestationRevoked` (`AttestationRevoked`): a leg invalidated, or minted by a verifier version revoked, after it was recorded blocks finalization. Leg expiry is not re-checked; the PATTERN attestation must be unexpired (`AttestationExpired`). If it has expired, submit a fresh PATTERN proof (same `settlement_root`, timestamp >= `lastSettledAt`) and finalize with it; submit and finalize together. It binds the pattern proof to the specific settlement: the PATTERN circuit's `settlement_root` public input must equal `computeSettlementRoot(tradeId)` (keccak commitment over the recorded sub-settlement hashes, reduced into the BN254 scalar field). The same pattern proof cannot finalize two trades (`_usedPatternProofs`). Its `reporting_threshold` must equal the trade's copied threshold (`ReportingThresholdMismatch`). Its `timestamp` public input (index 7) must be no earlier than the last leg's record time (`PatternProofPredatesLastLeg`), and its `time_window` must reach back from that timestamp to `registerTrade` (`PatternWindowTooShort`), so the analysed range spans every leg. The timestamp is prover-chosen and the analysed amounts are private witness data, so this does not prove the analysis saw the legs' amounts. Legs are checked on their Oracle submission time instead, because the registry never sees leg public inputs.
- PATTERN proofs are self-attested ([THREAT_MODEL.md](THREAT_MODEL.md#pattern-proofs-are-still-self-attested)); `finalizeTrade` inherits that gap.
- Interface: `ISettlementRegistry`

## Verifying a deposit receipt

A receipt carries `chainId`, the SettlementRegistry address, `tradeId`, and per leg the `proofHash` and `publicInputs`. Trades have 2-16 legs; a single attestation needs only steps 3-6. Check both addresses against `deployments/<chainId>.json` and `registry.oracle()` against that Oracle, and read at the `finalized` (or `safe`) block tag. The registry is outside `audit-candidate-1` ([scope](audit/scope.md)), so step 4 re-checks each leg.

1. `getSettlement(tradeId)`: `subject` is the depositor, `jurisdictionId` is the one you require (EU and UK admit single-provider legs), `settledCount == subTradeCount`, and either `finalized` or `!expired && !abandoned && block.timestamp <= expiresAt`. Require `finalized` if you need the PATTERN proof.
2. `getSubSettlements(tradeId)`: one `proofHash` per recorded leg, matching the receipt.
3. Per `proofHash`, `isAttestationValid(proofHash)`: `false` for an unknown, expired or invalidated attestation, or one from a revoked verifier version. A leg expires at `getHistoricalProof(proofHash).expiresAt`; after that, `isAttestationRevoked(proofHash) == false` (`ERC8262Oracle` only, not in `IERC8262Oracle`) says it was not invalidated. Revoking its signer key, provider or config does not affect it.
4. `getHistoricalProof(proofHash)`: `subject` and `jurisdictionId` equal the settlement's, `proofType` is 0x01, 0x07 or 0x09 and in the [policy tier](../README.md#policy-tiers-non-normative) you accept, and `timestamp >= settlement.createdAt`. Keep `publicInputsHash`. The record outlives expiry and invalidation, so this call alone proves nothing current.
5. A value carried only in the public inputs, such as `threshold_m` for 0x09, is not stored on-chain. Take `publicInputs` from the receipt, require `keccak256(publicInputs) == publicInputsHash`, then decode: 32-byte words, `threshold_m` is word 5 (bytes 160-191). If the receipt lacks them, find the transaction by the `ComplianceVerified` log for `proofHash` and decode the Oracle call from its trace (batches, relayers and smart accounts nest it). On the testnet (v4, recorded in `deployments/<chainId>.json`; staging runs v2 until its cutover), M >= 2 is one attestor ([disclosure: v2](DEPLOYMENT.md#trust-tier-disclosure-erc8262-testnet-v2)).
6. Watch the Oracle for `AttestationInvalidated(proofHash, subject)` and the router (`ERC8262Verifier`) for `VerifierVersionRevoked(proofType, version, verifier)`. Drop a leg the first names, or whose `verifierUsed` is the second's `verifier`. Both are permanent. Alternatively re-call `isAttestationRevoked` instead of caching.

Normative rules: [ERC-8262.md §Attestation Lifecycle](../ERC-8262.md#attestation-lifecycle).
