/**
 * Settlement splitting E2E integration test.
 *
 * Full pipeline: planSplit -> proveBatch -> registerTrade ->
 * recordSubSettlement -> pattern proof -> finalizeTrade.
 *
 * Runs against local anvil with deployed Oracle, Verifier,
 * and SettlementRegistry contracts.
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import {
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  http,
  keccak256,
  zeroHash,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import {
  ERC8262Prover,
  ERC8262Oracle,
  SettlementRegistryClient,
  planSplit,
  proveBatch,
  PROOF_TYPES,
  PATTERN_TIME_WINDOW_MIN,
} from "@xochi/sdk";
import { NodeCircuitLoader } from "@xochi/sdk/node";
import { startAnvil, stopAnvil, ANVIL_RPC, ALICE_KEY, FIXTURE_TIMESTAMP } from "./anvil";
import {
  deployContracts,
  FIXTURE_HASHES,
  type DeployedContracts,
} from "./deploy";

const REPO_ROOT = new URL("../..", import.meta.url).pathname;
const EU = 0;
const ETH = 10n ** 18n;

let contracts: DeployedContracts;
let prover: ERC8262Prover;
let oracle: ERC8262Oracle;
let registry: SettlementRegistryClient;

const alice = privateKeyToAccount(ALICE_KEY);

const publicClient = createPublicClient({
  chain: foundry,
  transport: http(ANVIL_RPC),
});

const aliceClient = createWalletClient({
  account: alice,
  chain: foundry,
  transport: http(ANVIL_RPC),
});

// The Oracle keys attestations on keccak256(proof, proofType, chainid, oracle)
// (audit F-6); read the hash from the contract instead of re-deriving it.
async function computeProofHash(proof: Hex, proofType: number): Promise<Hex> {
  return (await publicClient.readContract({
    address: contracts.oracle,
    abi: contracts.oracleAbi,
    functionName: "computeProofHash",
    args: [proof, proofType],
  })) as Hex;
}

// SettlementRegistry keys trades per subject: tradeId = keccak256(abi.encode(subject, tradeRef))
// (ERC-8262#38). The SDK's planSplit id is the caller's tradeRef.
function tradeIdOf(subject: Hex, tradeRef: Hex): Hex {
  return keccak256(encodeAbiParameters([{ type: "address" }, { type: "bytes32" }], [subject, tradeRef]));
}

beforeAll(async () => {
  await startAnvil();
  contracts = await deployContracts();

  const loader = new NodeCircuitLoader(REPO_ROOT);
  prover = new ERC8262Prover(loader);
  oracle = new ERC8262Oracle(
    contracts.oracle,
    publicClient,
    aliceClient,
    foundry,
  );
  registry = new SettlementRegistryClient(
    contracts.registry,
    publicClient,
    aliceClient,
    foundry,
  );
}, 120_000);

afterAll(async () => {
  await prover.destroy();
  stopAnvil();
});

describe("settlement splitting E2E", () => {
  it("full split -> prove -> register -> settle -> finalize pipeline", async () => {
    // Step 1: Plan the split
    const plan = planSplit(300n * ETH, EU, alice.address, {
      splitThreshold: 100n * ETH,
      maxSubTrades: 10,
      minSubTradeSize: 1n * ETH,
    });

    expect(plan.subTrades).toHaveLength(3);
    expect(plan.subTrades[0].amount).toBe(100n * ETH);
    expect(plan.subTrades[1].amount).toBe(100n * ETH);
    expect(plan.subTrades[2].amount).toBe(100n * ETH);

    // Step 2: Prove all sub-trades
    // anvil is started at FIXTURE_TIMESTAMP (1700000000) and only moves forward,
    // so a proof dated exactly then is never in the future and stays within the
    // Oracle's MAX_PROOF_AGE (1h) for the run. (+5 raced the clock: ProofTimestampInFuture.)
    const batchResult = await proveBatch(prover, plan, {
      score: 25,
      jurisdictionId: EU,
      providerSetHash: FIXTURE_HASHES.PROVIDER_SET_HASH,
      configHash: FIXTURE_HASHES.CONFIG_HASH,
      submitter: alice.address,
      timestamp: String(FIXTURE_TIMESTAMP),
    });

    expect(batchResult.proofs).toHaveLength(3);
    expect(batchResult.tradeId).toBe(plan.tradeId);

    // Step 3: Register the trade on-chain (plan.tradeId is the tradeRef)
    const registerTx = await registry.registerTrade(
      plan.tradeId,
      EU,
      plan.subTrades.length,
    );
    await publicClient.waitForTransactionReceipt({ hash: registerTx });
    expect(registerTx).toMatch(/^0x/);
    const tradeId = tradeIdOf(alice.address, plan.tradeId);

    // Verify settlement was created
    const settlement = await registry.getSettlement(tradeId);
    expect(settlement.subject.toLowerCase()).toBe(alice.address.toLowerCase());
    expect(Number(settlement.subTradeCount)).toBe(3);
    expect(Number(settlement.settledCount)).toBe(0);
    expect(settlement.finalized).toBe(false);

    // Step 4: Submit each proof to Oracle, then record in Registry
    const proofHashes: Hex[] = [];

    for (const { index, proofResult } of batchResult.proofs) {
      // Submit to Oracle and wait for mining
      const submitTx = await oracle.submitCompliance({
        jurisdictionId: EU,
        proofType: PROOF_TYPES.COMPLIANCE,
        proof: proofResult.proofHex,
        publicInputs: proofResult.publicInputsHex,
        providerSetHash: FIXTURE_HASHES.PROVIDER_SET_HASH,
      });
      await publicClient.waitForTransactionReceipt({ hash: submitTx });

      const proofHash = await computeProofHash(proofResult.proofHex, PROOF_TYPES.COMPLIANCE);
      proofHashes.push(proofHash);

      // Record in Registry and wait
      const recordTx = await registry.recordSubSettlement(tradeId, index, proofHash);
      await publicClient.waitForTransactionReceipt({ hash: recordTx });
    }

    // Verify all sub-settlements recorded
    const midSettlement = await registry.getSettlement(tradeId);
    expect(Number(midSettlement.settledCount)).toBe(3);

    const subs = await registry.getSubSettlements(tradeId);
    expect(subs.length).toBe(3);

    // Step 5: Generate pattern proof using fixture data from circuits/pattern/Prover.toml.
    // The txSetHash is a Pedersen commitment that must match the circuit's expected value.
    // We use the circuit's own test fixture for a known-good input set. The proof must
    // commit to this trade's settlement root (audit H-1), which only exists once every
    // sub-settlement is recorded, so it is generated after Step 4.
    const settlementRoot = await registry.computeSettlementRoot(tradeId);
    // Proof timestamp (ERC-8262#25, #38): finalizeTrade requires it >= the last leg's record
    // time, and the Oracle rejects future timestamps. The latest block (the last leg's record
    // tx) satisfies both. Its 24h time_window reaches back to registration, as finalize requires.
    const patternTimestamp = (await publicClient.getBlock()).timestamp;
    const patternResult = await prover.provePattern({
      amounts: [500, 1200, 3000, 7500],
      timestamps: [1699990000, 1699991000, 1699992000, 1699993000],
      numTransactions: 4,
      analysisType: 1, // structuring
      reportingThreshold: Number(FIXTURE_HASHES.REPORTING_THRESHOLD),
      timeWindow: PATTERN_TIME_WINDOW_MIN,
      txSetHash: "0x2b3a892d0f3dfeb2474d341a27f3f48fbab2ae0d5a8b4ecca47ef9be42e20f56",
      submitter: alice.address,
      settlementRoot,
      timestamp: String(patternTimestamp),
    });

    const patternSubmitTx = await oracle.submitCompliance({
      jurisdictionId: EU,
      proofType: PROOF_TYPES.PATTERN,
      proof: patternResult.proofHex,
      publicInputs: patternResult.publicInputsHex,
      providerSetHash: zeroHash,
    });
    await publicClient.waitForTransactionReceipt({ hash: patternSubmitTx });

    const patternProofHash = await computeProofHash(patternResult.proofHex, PROOF_TYPES.PATTERN);

    // Verify Oracle stored the proof type
    const storedType = await oracle.getProofType(patternProofHash);
    expect(storedType).toBe(PROOF_TYPES.PATTERN);

    // Step 6: Finalize the trade.
    // Audit H-2: pass the original publicInputs bytes so the registry can verify
    // hash equality against attestation.publicInputsHash AND analysis_type==1.
    const finalizeTx = await registry.finalizeTrade(
      tradeId,
      patternProofHash,
      patternResult.publicInputsHex,
    );
    await publicClient.waitForTransactionReceipt({ hash: finalizeTx });
    expect(finalizeTx).toMatch(/^0x/);

    // Verify finalized state
    const finalSettlement = await registry.getSettlement(tradeId);
    expect(finalSettlement.finalized).toBe(true);
    expect(Number(finalSettlement.settledCount)).toBe(3);
  }, 180_000);

  it("finalizeTrade rejects non-PATTERN proof type", async () => {
    // Quick setup: register + settle a 2-sub-trade split
    const plan = planSplit(200n * ETH, EU, alice.address, {
      splitThreshold: 100n * ETH,
    });

    // anvil is started at FIXTURE_TIMESTAMP (1700000000); see the first test.
    const batchResult = await proveBatch(prover, plan, {
      score: 25,
      jurisdictionId: EU,
      providerSetHash: FIXTURE_HASHES.PROVIDER_SET_HASH,
      configHash: FIXTURE_HASHES.CONFIG_HASH,
      submitter: alice.address,
      timestamp: String(FIXTURE_TIMESTAMP),
    });

    const regTx = await registry.registerTrade(plan.tradeId, EU, 2);
    await publicClient.waitForTransactionReceipt({ hash: regTx });
    const tradeId = tradeIdOf(alice.address, plan.tradeId);

    for (const { index, proofResult } of batchResult.proofs) {
      const tx = await oracle.submitCompliance({
        jurisdictionId: EU,
        proofType: PROOF_TYPES.COMPLIANCE,
        proof: proofResult.proofHex,
        publicInputs: proofResult.publicInputsHex,
        providerSetHash: FIXTURE_HASHES.PROVIDER_SET_HASH,
      });
      await publicClient.waitForTransactionReceipt({ hash: tx });

      const proofHash = await computeProofHash(proofResult.proofHex, PROOF_TYPES.COMPLIANCE);
      const recTx = await registry.recordSubSettlement(tradeId, index, proofHash);
      await publicClient.waitForTransactionReceipt({ hash: recTx });
    }

    // Try to finalize with a COMPLIANCE proof instead of PATTERN
    const complianceProofHash = await computeProofHash(
      batchResult.proofs[0].proofResult.proofHex,
      PROOF_TYPES.COMPLIANCE,
    );

    // Even with public inputs, a COMPLIANCE proofHash is rejected because
    // oracle.getProofType returns COMPLIANCE not PATTERN. Pin the decoded error
    // so an AttestationNotFound (wrong hash derivation, #34) cannot pass this test.
    await expect(
      registry.finalizeTrade(
        tradeId,
        complianceProofHash,
        batchResult.proofs[0].proofResult.publicInputsHex,
      ),
    ).rejects.toMatchObject({ errorName: "PatternProofRequired" });
  }, 180_000);
});
