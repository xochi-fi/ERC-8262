/**
 * Self-contained contract deployment for SDK tests.
 *
 * Reads forge artifacts from out/ and deploys the full ERC-8262 stack
 * to a local anvil instance.
 */

import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import {
  createWalletClient,
  createPublicClient,
  http,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import { ANVIL_RPC, DEPLOYER_KEY } from "./anvil";

const REPO_ROOT = resolve(import.meta.dirname, "../..");
const FORGE_OUT = resolve(REPO_ROOT, "out");

export const PROOF_TYPES = {
  COMPLIANCE: 0x01,
  RISK_SCORE: 0x02,
  PATTERN: 0x03,
  ATTESTATION: 0x04,
  MEMBERSHIP: 0x05,
  NON_MEMBERSHIP: 0x06,
} as const;

export const FIXTURE_HASHES = {
  CONFIG_HASH:
    "0x18574f427f33c6c77af53be06544bd749c9a1db855599d950af61ea613df8405" as Hex,
  PROVIDER_SET_HASH:
    "0x14b6becf762f80a24078e62fc9a7eca246b8e406d19962dda817b173f30a94b2" as Hex,
  MEMBERSHIP_ROOT:
    "0x30211953f68b315a285af9496cdaa51517aba83cb3bb40bdd20b2e42eb189fe6" as Hex,
  NON_MEMBERSHIP_ROOT:
    "0x12d001bc3463cb4d3a745f802dffd80c00a2927f77110d1b0a59b9a3bd787b86" as Hex,
  TIER_MERKLE_ROOT:
    "0x15861259068f1398397423d4b3bad764e19c1a68699115ef9ccd090a8a5eba3e" as Hex,
  REPORTING_THRESHOLD: 10000n,
};

export interface DeployedContracts {
  verifier: Address;
  oracle: Address;
  registry: Address;
  verifierAbi: unknown[];
  oracleAbi: unknown[];
  registryAbi: unknown[];
}

type LinkReferences = Record<
  string,
  Record<string, { start: number; length: number }[]>
>;

interface ForgeArtifact {
  abi: unknown[];
  bytecode: Hex;
  linkReferences: LinkReferences;
}

// `sourcePath` (a link reference's full path) is checked against the artifact's compilation
// target: `out/` is keyed by file basename, so two sources sharing one would be mixed up.
function readForgeArtifact(
  solidityFile: string,
  contractName: string,
  sourcePath?: string,
): ForgeArtifact {
  const path = resolve(FORGE_OUT, solidityFile, `${contractName}.json`);
  const raw = JSON.parse(readFileSync(path, "utf-8"));
  const target = raw.metadata?.settings?.compilationTarget ?? {};
  if (sourcePath && target[sourcePath] !== contractName)
    throw new Error(
      `${path} is not ${sourcePath}:${contractName} (${JSON.stringify(target)})`,
    );
  return {
    abi: raw.abi as unknown[],
    bytecode: raw.bytecode.object as Hex,
    linkReferences: (raw.bytecode.linkReferences || {}) as LinkReferences,
  };
}

function linkBytecode(
  bytecode: Hex,
  linkReferences: LinkReferences,
  libraries: Record<string, Address>,
): Hex {
  let linked = bytecode.slice(2);
  for (const [path, libs] of Object.entries(linkReferences)) {
    for (const [libName, refs] of Object.entries(libs)) {
      const addr = libraries[`${path}:${libName}`];
      if (!addr)
        throw new Error(`Missing library address for ${path}:${libName}`);
      const addrHex = addr.slice(2).toLowerCase();
      for (const ref of refs) {
        const hexStart = ref.start * 2;
        const hexLen = ref.length * 2;
        linked =
          linked.slice(0, hexStart) + addrHex + linked.slice(hexStart + hexLen);
      }
    }
  }
  return `0x${linked}` as Hex;
}

export async function deployContracts(): Promise<DeployedContracts> {
  const account = privateKeyToAccount(DEPLOYER_KEY);
  const walletClient = createWalletClient({
    account,
    chain: foundry,
    transport: http(ANVIL_RPC),
  });
  const publicClient = createPublicClient({
    chain: foundry,
    transport: http(ANVIL_RPC),
  });

  // Deploy every external library `artifact` links (the Oracle's OracleValidation, each
  // verifier's RelationsLib / ZKTranscriptLib) and return its linked bytecode. Libraries
  // are deployed once per `path:name` and linked to their own libraries first.
  const deployedLibraries: Record<string, Address> = {};
  async function linkLibraries(artifact: ForgeArtifact): Promise<Hex> {
    for (const [path, libs] of Object.entries(artifact.linkReferences)) {
      for (const libName of Object.keys(libs)) {
        const key = `${path}:${libName}`;
        if (deployedLibraries[key]) continue;
        const libArtifact = readForgeArtifact(basename(path), libName, path);
        const libHash = await walletClient.deployContract({
          abi: libArtifact.abi,
          bytecode: await linkLibraries(libArtifact),
        });
        const libReceipt = await publicClient.waitForTransactionReceipt({
          hash: libHash,
        });
        deployedLibraries[key] = libReceipt.contractAddress!;
      }
    }
    return linkBytecode(
      artifact.bytecode,
      artifact.linkReferences,
      deployedLibraries,
    );
  }

  // Deploy ERC8262Verifier
  const verifierArtifact = readForgeArtifact(
    "ERC8262Verifier.sol",
    "ERC8262Verifier",
  );
  const verifierHash = await walletClient.deployContract({
    abi: verifierArtifact.abi,
    bytecode: verifierArtifact.bytecode,
    args: [account.address],
  });
  const verifierReceipt = await publicClient.waitForTransactionReceipt({
    hash: verifierHash,
  });
  const verifierAddress = verifierReceipt.contractAddress!;

  // Deploy ERC8262Oracle
  const oracleArtifact = readForgeArtifact(
    "ERC8262Oracle.sol",
    "ERC8262Oracle",
  );
  const oracleHash = await walletClient.deployContract({
    abi: oracleArtifact.abi,
    bytecode: await linkLibraries(oracleArtifact),
    // Audit F-2: constructor now takes initialProviderIds atomically with the
    // initial config so denylist enforcement is in effect from block one.
    args: [verifierAddress, account.address, FIXTURE_HASHES.CONFIG_HASH, [1n]],
  });
  const oracleReceipt = await publicClient.waitForTransactionReceipt({
    hash: oracleHash,
  });
  const oracleAddress = oracleReceipt.contractAddress!;

  // Deploy generated UltraHonk verifiers
  const circuits: [string, string, number][] = [
    ["compliance_verifier.sol", "ComplianceVerifier", PROOF_TYPES.COMPLIANCE],
    ["risk_score_verifier.sol", "RiskScoreVerifier", PROOF_TYPES.RISK_SCORE],
    ["pattern_verifier.sol", "PatternVerifier", PROOF_TYPES.PATTERN],
    [
      "attestation_verifier.sol",
      "AttestationVerifier",
      PROOF_TYPES.ATTESTATION,
    ],
    ["membership_verifier.sol", "MembershipVerifier", PROOF_TYPES.MEMBERSHIP],
    [
      "non_membership_verifier.sol",
      "NonMembershipVerifier",
      PROOF_TYPES.NON_MEMBERSHIP,
    ],
  ];

  for (const [solidityFile, contractName, proofType] of circuits) {
    const artifact = readForgeArtifact(solidityFile, contractName);
    const hash = await walletClient.deployContract({
      abi: artifact.abi,
      bytecode: await linkLibraries(artifact),
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash });
    const addr = receipt.contractAddress!;

    await walletClient.writeContract({
      address: verifierAddress,
      abi: verifierArtifact.abi,
      functionName: "setVerifierInitial",
      args: [proofType, addr],
    });
  }

  // Bind the fixture provider set (provider 1, weight 100) to the fixture config:
  // every proof carrying provider_set_hash is refused until its set is registered.
  await walletClient.writeContract({
    address: oracleAddress,
    abi: oracleArtifact.abi,
    functionName: "registerProviderSetHash",
    args: [FIXTURE_HASHES.CONFIG_HASH, FIXTURE_HASHES.PROVIDER_SET_HASH],
  });

  // Register merkle roots + reporting threshold
  await walletClient.writeContract({
    address: oracleAddress,
    abi: oracleArtifact.abi,
    functionName: "registerMerkleRoot",
    args: [PROOF_TYPES.MEMBERSHIP, FIXTURE_HASHES.MEMBERSHIP_ROOT],
  });
  await walletClient.writeContract({
    address: oracleAddress,
    abi: oracleArtifact.abi,
    functionName: "registerMerkleRoot",
    args: [PROOF_TYPES.NON_MEMBERSHIP, FIXTURE_HASHES.NON_MEMBERSHIP_ROOT],
  });
  await walletClient.writeContract({
    address: oracleAddress,
    abi: oracleArtifact.abi,
    functionName: "registerMerkleRoot",
    args: [PROOF_TYPES.MEMBERSHIP, FIXTURE_HASHES.TIER_MERKLE_ROOT],
  });
  // EU (0): the PATTERN fixture's threshold, and the one SettlementRegistry copies onto EU trades.
  await walletClient.writeContract({
    address: oracleAddress,
    abi: oracleArtifact.abi,
    functionName: "registerReportingThreshold",
    args: [
      0,
      `0x${FIXTURE_HASHES.REPORTING_THRESHOLD.toString(16).padStart(64, "0")}` as Hex,
    ],
  });

  // Deploy SettlementRegistry
  const registryArtifact = readForgeArtifact(
    "SettlementRegistry.sol",
    "SettlementRegistry",
  );
  const registryHash = await walletClient.deployContract({
    abi: registryArtifact.abi,
    bytecode: registryArtifact.bytecode,
    args: [oracleAddress],
  });
  const registryReceipt = await publicClient.waitForTransactionReceipt({
    hash: registryHash,
  });
  const registryAddress = registryReceipt.contractAddress!;

  return {
    verifier: verifierAddress,
    oracle: oracleAddress,
    registry: registryAddress,
    verifierAbi: verifierArtifact.abi,
    oracleAbi: oracleArtifact.abi,
    registryAbi: registryArtifact.abi,
  };
}
