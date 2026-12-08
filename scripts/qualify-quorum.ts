/**
 * ERC-8262#29 qualification: signed 0x07 and 2-of-3 0x09 against a live testnet Oracle
 * (v2: provider-set binding, single-provider refusal in strict jurisdictions).
 *
 * Every case is a real proof over signatures from the providers' signing daemons
 * (`@xochi/provider`, one per provider and pinned chain/Oracle). Accepted cases are
 * submitted and their receipts and attestations read back; rejected cases are
 * simulated with `eth_call` from the submitter against the same Oracle and the
 * decoded revert is recorded. Admin steps (rotation key, denial, a throwaway provider
 * set) are sent with `cast send` from Foundry keystores, so no key reaches this process.
 *
 *   node scripts/qualify-quorum.ts <signers.json> <results.json>
 *   QUAL_SECTIONS=FG node scripts/qualify-quorum.ts ...   # rerun sections, merge results
 *   QUAL_CHAIN=11155111 node scripts/qualify-quorum.ts ...  # qualify Sepolia instead
 *
 * The default runs every section, A-H and the observation O. A QUAL_SECTIONS rerun
 * merges into the results file only when it records the same xochi-sdk and ERC-8262
 * commits, chain, Oracle and submitter. The run refuses uncommitted changes under
 * scripts/, deployments/ or circuits/ unless QUAL_ALLOW_DIRTY=1, and records `ercRef`.
 *
 * QUAL_CHAIN (84532 or 11155111, default 84532) is the chain qualified (the "home" chain);
 * the signers p1-p3 must be pinned to it and p2s/p3s to the other test chain, and both
 * chains need an `rpc` entry.
 *
 * signers.json (see docs/qualification/signers.example.json):
 *   {
 *     "rpc": { "84532": "https://sepolia.base.org", "11155111": "..." },
 *     "keystores": { "dir": "...", "passwordFile": "...",
 *                    "submitter": "qualifier", "registrar": "registrar", "guardian": "guardian" },
 *     "signers": { "<name>": { "providerId": 1, "chainId": 84532, "oracle": "0x..",
 *                              "daemonRef": "<40-hex xochi-sdk commit of the daemon>",
 *                              "http": "http://127.0.0.1:8562", "apiKeyFile": "..." }
 *                  | { ..., "command": ["ssh", "host", "... {route} ..."] } }
 *   }
 * A `command` signer gets the request body on stdin and prints the daemon's JSON
 * response; `{route}` in any argument is replaced by `/sign` or `/sign-multi`.
 *
 * Signer names the cases use: p1, p2, p3 (the registered keys), p1old (provider 1's
 * pre-rotation key, never registered on v2 or later), p2rot (a throwaway key this run registers
 * to provider 2, then to provider 5 (UNREGISTERED_PROVIDER), and revokes; a `finally` revokes it whatever fails),
 * p2s/p3s (pinned to the other test chain). The alternate Oracle is `ALT_ORACLE` (the v2
 * Oracle, same address on both test chains, which registers the same signer keys), reached
 * by submitting proofs bound to the Oracle under test to it.
 * The run needs the circuits compiled (`cd circuits && nargo compile --workspace`),
 * `forge build` for the error ABI, and `@xochi/sdk` at `.xochi-sdk-ref` (see lib/sdk-commit.ts).
 */

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { Noir } from "@noir-lang/noir_js";
import { Barretenberg, UltraHonkBackend } from "@aztec-foundation/bb.js";
import {
  BaseError,
  ContractFunctionRevertedError,
  concat,
  createPublicClient,
  encodeFunctionData,
  getAddress,
  hexToBytes,
  http,
  pad,
  toHex,
  zeroAddress,
  type Abi,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import {
  ERC8262Prover,
  PROOF_TYPES,
  ProofBundler,
  buildComplianceMultiSignedInputs,
  buildComplianceSignedInputs,
  computeProviderSetHash,
  parseDeployment,
  type Deployment,
  type MultiSignedSlot,
} from "@xochi/sdk";
import { NodeCircuitLoader } from "@xochi/sdk/node";

import { checkErcRef, type ErcRef } from "./lib/erc-ref.ts";
import { checkSdkCommit, type SdkPin } from "./lib/sdk-commit.ts";

type AbiError = Extract<Abi[number], { type: "error" }>;

const REPO_ROOT = resolve(import.meta.dirname, "..");
const TEST_CHAINS = [84532, 11155111] as const;
/** The chain qualified (QUAL_CHAIN); the other test chain is the cross-chain check. */
const HOME = Number(process.env.QUAL_CHAIN ?? TEST_CHAINS[0]);
if (!(TEST_CHAINS as readonly number[]).includes(HOME))
  throw new Error(`QUAL_CHAIN must be one of ${TEST_CHAINS.join(", ")}`);
const OTHER = HOME === TEST_CHAINS[0] ? TEST_CHAINS[1] : TEST_CHAINS[0];
const EU = 0;
const US = 1;
const SG = 3;
/** 0x07 provider set: `H([1],[100])`, what the SDK's single-provider witness computes (registered). */
const SINGLE_SET_HASH: Hex = "0x14b6becf762f80a24078e62fc9a7eca246b8e406d19962dda817b173f30a94b2";
/** 0x09 provider set: the config's canonical set over providers 1-3 (registered). */
const CANONICAL_SET_HASH: Hex =
  "0x1e31e80def51dadadb4125509d0359354b07c3b09f6ff28f555e0db6ff236f5b";
/** A provider set never registered under the config (0x09 signs whatever set it is given). */
const UNBOUND_SET_HASH: Hex = "0x0000000000000000000000000000000000000000000000000000000000005e7e";
/**
 * A throwaway provider set this run registers, uses once and tombstones; the signers
 * file's `tombstoneSetHash` replaces it once a run on the same Oracle has tombstoned it.
 */
const TOMBSTONE_SET_HASH: Hex =
  "0x00000000000000000000000000000000000000000000000000000000071b5e7d";
/** The v2 Oracle (same address on both test chains): another deployment that registers the same signer keys and config. */
const ALT_ORACLE: Address = "0x88CC9cd6C5df1E83f1629052d4E6610E9A4D4a18";
/** A config hash the Oracle never registered (config drift). */
const DRIFT_CONFIG_HASH: Hex = "0x0000000000000000000000000000000000000000000000000000000000c0ff1e";
/** A provider-set hash other than the proof's (provider-set drift). */
const DRIFT_PROVIDER_SET_HASH: Hex =
  "0x0000000000000000000000000000000000000000000000000000000000005e7d";
/** BN254 scalar field order: a provider-set hash is a field element. */
const FIELD_ORDER = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const US_FLOOR = 2;
// No provider holds this id (provider 4 is registered on v4); asserted at startup.
const UNREGISTERED_PROVIDER = 5;
const SIGNALS = [25, 0, 0, 0, 0, 0, 0, 0];
const WEIGHTS = [100, 0, 0, 0, 0, 0, 0, 0];

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

interface SignerConfig {
  providerId: number;
  /** xochi-sdk commit the signer's `@xochi/provider` daemon runs; recorded with the results. */
  daemonRef: string;
  chainId: number;
  oracle: Address;
  http?: string;
  apiKeyFile?: string;
  command?: string[];
}

interface QualConfig {
  rpc: Record<string, string>;
  keystores: {
    dir: string;
    passwordFile: string;
    submitter: string;
    registrar: string;
    guardian: string;
  };
  signers: Record<string, SignerConfig>;
  /** Overrides TOMBSTONE_SET_HASH (32-byte hex). */
  tombstoneSetHash?: Hex;
}

function loadConfig(path: string): QualConfig {
  const raw = JSON.parse(readFileSync(path, "utf8")) as QualConfig;
  if (!raw.rpc?.[String(HOME)]) throw new Error(`${path}: rpc.${String(HOME)} required`);
  for (const [name, signer] of Object.entries(raw.signers ?? {})) {
    if (!signer.http === !signer.command) {
      throw new Error(`${path}: signer ${name} needs exactly one of http or command`);
    }
    if (signer.http && !signer.apiKeyFile)
      throw new Error(`${path}: signer ${name} needs apiKeyFile`);
    if (!/^[0-9a-f]{40}$/.test(signer.daemonRef ?? "")) {
      throw new Error(
        `${path}: signer ${name} needs daemonRef (the daemon's 40-hex xochi-sdk commit)`,
      );
    }
  }
  return raw;
}

// ---------------------------------------------------------------------------
// Logging and results
// ---------------------------------------------------------------------------

type Outcome = "pass" | "FAIL";

interface CaseResult {
  id: string;
  criterion: string;
  title: string;
  expected: string;
  observed: string;
  outcome: Outcome;
  tx?: Hex;
  path: "ProofBundler" | "raw witness" | "daemon" | "admin" | "crafted" | "read";
}

const results: CaseResult[] = [];

const log = (line: string): void => {
  process.stdout.write(`${new Date().toISOString()} ${line}\n`);
};

function record(result: CaseResult): void {
  results.push(result);
  log(
    `[${result.outcome}] ${result.id} ${result.title}: ${result.observed}${result.tx ? ` tx ${result.tx}` : ""}`,
  );
}

// ---------------------------------------------------------------------------
// Signing daemons
// ---------------------------------------------------------------------------

interface SignedResponse {
  signature: Hex;
  pubkeyX: Hex;
  pubkeyY: Hex;
  signerPubkeyHash: Hex;
  payloadHash: Hex;
}

class DaemonRefused extends Error {
  readonly signer: string;
  readonly body: string;

  constructor(signer: string, body: string) {
    super(`${signer} refused: ${body}`);
    this.signer = signer;
    this.body = body;
  }
}

async function callDaemon(
  name: string,
  signer: SignerConfig,
  route: "/sign" | "/sign-multi",
  body: Record<string, unknown>,
): Promise<SignedResponse> {
  const payload = JSON.stringify(body);
  let text: string;
  if (signer.http) {
    const apiKey = readFileSync(signer.apiKeyFile as string, "utf8").trim();
    const response = await fetch(new URL(route, signer.http), {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}` },
      body: payload,
    });
    text = await response.text();
    if (!response.ok)
      throw new DaemonRefused(name, `${String(response.status)} ${text.slice(0, 300)}`);
  } else {
    const [cmd, ...args] = (signer.command as string[]).map((arg) =>
      arg.replaceAll("{route}", route),
    );
    const run = spawnSync(cmd as string, args, {
      input: payload,
      encoding: "utf8",
      timeout: 60_000,
    });
    if (run.status !== 0) {
      throw new Error(
        `${name}: signer command exited ${String(run.status)}: ${run.stderr.slice(0, 300)}`,
      );
    }
    text = run.stdout.trim();
  }
  const parsed = JSON.parse(text) as Partial<SignedResponse> & { error?: string; code?: string };
  if (parsed.error !== undefined || !parsed.signature)
    throw new DaemonRefused(name, text.slice(0, 300));
  return parsed as SignedResponse;
}

// ---------------------------------------------------------------------------
// Proving
// ---------------------------------------------------------------------------

interface Bundle {
  proofType: number;
  jurisdictionId: number;
  proof: Hex;
  publicInputs: Hex;
  providerSetHash: Hex;
  timestamp: bigint;
  chainId: number;
  oracle: Address;
  path: "ProofBundler" | "raw witness";
  signerHashes: Hex[];
}

const loader = new NodeCircuitLoader(REPO_ROOT);
let bbApi: Barretenberg | undefined;

async function proveRaw(
  circuitName: "compliance_signed" | "compliance_multi_signed",
  inputs: Record<string, unknown>,
): Promise<{ proof: Hex; publicInputs: Hex }> {
  const circuit = await loader.load(circuitName);
  bbApi ??= await Barretenberg.new();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const { witness } = await new Noir(circuit as any).execute(inputs as any);
  const backend = new UltraHonkBackend(circuit.bytecode, bbApi);
  const data = await backend.generateProof(witness, { verifierTarget: "evm" });
  return {
    proof: toHex(data.proof),
    publicInputs: concat(data.publicInputs.map((word) => pad(word as Hex, { size: 32 }))),
  };
}

/** Circuit-level refusal: execute the witness only, return the assertion message. */
async function executeExpectingFailure(
  circuitName: "compliance_signed" | "compliance_multi_signed",
  inputs: Record<string, unknown>,
): Promise<string | undefined> {
  const circuit = await loader.load(circuitName);
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await new Noir(circuit as any).execute(inputs as any);
    return undefined;
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

function byteStrings(hex: Hex): string[] {
  return Array.from(hexToBytes(hex), (b) => String(b));
}

function slotFrom(signed: SignedResponse): MultiSignedSlot {
  return {
    signals: SIGNALS,
    weights: WEIGHTS,
    pubkeyX: hexToBytes(signed.pubkeyX),
    pubkeyY: hexToBytes(signed.pubkeyY),
    signature: hexToBytes(signed.signature),
    signerPubkeyHash: hexToBytes(signed.signerPubkeyHash),
  };
}

// ---------------------------------------------------------------------------
// Chain
// ---------------------------------------------------------------------------

interface Chain {
  chainId: number;
  client: PublicClient;
  deployment: Deployment;
  rpc: string;
}

function loadAbi(): Abi {
  const oracle = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "out/ERC8262Oracle.sol/ERC8262Oracle.json"), "utf8"),
  ) as { abi: Abi };
  // Errors raised from libraries and the router are not all in the Oracle's ABI.
  const seen = new Set(
    oracle.abi.filter((item) => item.type === "error").map((item) => (item as AbiError).name),
  );
  const extra: AbiError[] = [];
  for (const dir of readdirSync(resolve(REPO_ROOT, "out"))) {
    if (!dir.endsWith(".sol")) continue;
    for (const file of readdirSync(resolve(REPO_ROOT, "out", dir))) {
      if (!file.endsWith(".json")) continue;
      const { abi } = JSON.parse(readFileSync(resolve(REPO_ROOT, "out", dir, file), "utf8")) as {
        abi?: Abi;
      };
      for (const item of abi ?? []) {
        if (item.type === "error" && !seen.has(item.name)) {
          seen.add(item.name);
          extra.push(item);
        }
      }
    }
  }
  return [...oracle.abi, ...extra];
}

const ABI = loadAbi();

async function chainNow(chain: Chain): Promise<bigint> {
  return (await chain.client.getBlock({ blockTag: "latest" })).timestamp;
}

function submitData(bundle: Bundle, providerSetHash: Hex = bundle.providerSetHash): Hex {
  return encodeFunctionData({
    abi: ABI,
    functionName: "submitCompliance",
    args: [
      bundle.jurisdictionId,
      bundle.proofType,
      bundle.proof,
      bundle.publicInputs,
      providerSetHash,
    ],
  });
}

/** `eth_call` submitCompliance; returns "success" or the decoded revert. */
async function simulate(
  chain: Chain,
  submitter: Address,
  bundle: Bundle,
  providerSetHash?: Hex,
  publicInputs?: Hex,
  oracle: Address = chain.deployment.contracts.ERC8262Oracle,
): Promise<string> {
  try {
    await chain.client.simulateContract({
      address: oracle,
      abi: ABI,
      functionName: "submitCompliance",
      args: [
        bundle.jurisdictionId,
        bundle.proofType,
        bundle.proof,
        publicInputs ?? bundle.publicInputs,
        providerSetHash ?? bundle.providerSetHash,
      ],
      account: submitter,
    });
    return "success";
  } catch (err) {
    if (err instanceof BaseError) {
      const reverted = err.walk((e) => e instanceof ContractFunctionRevertedError);
      if (reverted instanceof ContractFunctionRevertedError && reverted.data?.errorName) {
        const args = (reverted.data.args ?? []).map((a) =>
          typeof a === "bigint" ? a.toString() : String(a),
        );
        return `${reverted.data.errorName}(${args.join(", ")})`;
      }
      if (reverted instanceof ContractFunctionRevertedError) {
        return `revert ${reverted.signature ?? reverted.reason ?? "(no data)"}`;
      }
    }
    throw err;
  }
}

function castSend(
  cfg: QualConfig,
  chain: Chain,
  account: string,
  to: Address,
  args: string[],
): Hex {
  const run = spawnSync(
    "cast",
    [
      "send",
      to,
      ...args,
      "--rpc-url",
      chain.rpc,
      "--keystore",
      resolve(cfg.keystores.dir, account),
      "--password-file",
      cfg.keystores.passwordFile,
      "--json",
    ],
    { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, env: { ...process.env, MISE_QUIET: "1" } },
  );
  if (run.status !== 0)
    throw new Error(`cast send ${args[0] ?? ""} failed: ${run.stderr.slice(0, 500)}`);
  const receipt = JSON.parse(run.stdout) as {
    transactionHash: Hex;
    status: string;
    gasUsed: string;
  };
  if (receipt.status !== "0x1" && receipt.status !== "1") {
    throw new Error(
      `cast send ${args[0] ?? ""}: tx ${receipt.transactionHash} status ${receipt.status}`,
    );
  }
  log(
    `  sent ${args[0] ?? ""} as ${account}: ${receipt.transactionHash} gas ${BigInt(receipt.gasUsed).toString()}`,
  );
  return receipt.transactionHash;
}

/** Submit for real and verify the receipt plus the typed attestation. */
async function submit(
  cfg: QualConfig,
  chain: Chain,
  submitter: Address,
  bundle: Bundle,
): Promise<Hex> {
  const tx = castSend(
    cfg,
    chain,
    cfg.keystores.submitter,
    chain.deployment.contracts.ERC8262Oracle,
    [
      "submitCompliance(uint8,uint8,bytes,bytes,bytes32)",
      String(bundle.jurisdictionId),
      String(bundle.proofType),
      bundle.proof,
      bundle.publicInputs,
      bundle.providerSetHash,
    ],
  );
  const receipt = await chain.client.getTransactionReceipt({ hash: tx });
  if (receipt.status !== "success") throw new Error(`${tx} reverted`);
  const [valid] = (await chain.client.readContract({
    address: chain.deployment.contracts.ERC8262Oracle,
    abi: ABI,
    functionName: "checkComplianceByType",
    args: [submitter, bundle.jurisdictionId, bundle.proofType],
  })) as [boolean, unknown];
  if (!valid) throw new Error(`${tx}: typed attestation not live after submit`);
  return tx;
}

async function complianceSlotLive(
  chain: Chain,
  submitter: Address,
  jurisdictionId: number,
): Promise<boolean> {
  const [valid] = (await chain.client.readContract({
    address: chain.deployment.contracts.ERC8262Oracle,
    abi: ABI,
    functionName: "checkCompliance",
    args: [submitter, jurisdictionId],
  })) as [boolean, unknown];
  return valid;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  const [configPath, outPath] = process.argv.slice(2);
  if (!configPath || !outPath)
    throw new Error("usage: qualify-quorum.ts <signers.json> <results.json>");
  const cfg = loadConfig(configPath);
  const tombstoneSetHash = cfg.tombstoneSetHash ?? TOMBSTONE_SET_HASH;
  if (!/^0x[0-9a-f]{64}$/.test(tombstoneSetHash))
    throw new Error(`${configPath}: tombstoneSetHash must be 32-byte lowercase hex`);
  if (BigInt(tombstoneSetHash) === 0n || BigInt(tombstoneSetHash) >= FIELD_ORDER)
    throw new Error(`${configPath}: tombstoneSetHash must be a non-zero field element`);
  if (
    [CANONICAL_SET_HASH, SINGLE_SET_HASH, UNBOUND_SET_HASH, DRIFT_PROVIDER_SET_HASH].includes(
      tombstoneSetHash,
    )
  )
    throw new Error(`${configPath}: tombstoneSetHash must differ from the run's other set hashes`);
  const ercRef = checkErcRef();
  const sdk = checkSdkCommit();
  const signerOf = (name: string): SignerConfig => {
    const signer = cfg.signers[name];
    if (!signer) throw new Error(`signer ${name} missing from ${configPath}`);
    return signer;
  };

  const loadChain = (chainId: number): Chain => {
    const rpc = cfg.rpc[String(chainId)];
    if (!rpc) throw new Error(`rpc.${String(chainId)} required`);
    const deployment = parseDeployment(
      JSON.parse(readFileSync(resolve(REPO_ROOT, `deployments/${String(chainId)}.json`), "utf8")),
      chainId,
    );
    return {
      chainId,
      rpc,
      deployment,
      client: createPublicClient({ transport: http(rpc) }) as PublicClient,
    };
  };
  const home = loadChain(HOME);
  const other = loadChain(OTHER);
  for (const chain of [home, other]) {
    if ((await chain.client.getChainId()) !== chain.chainId)
      throw new Error(`rpc.${String(chain.chainId)} is not chain ${String(chain.chainId)}`);
  }
  const oracle = home.deployment.contracts.ERC8262Oracle;
  for (const fn of ["getProviderPublisher", "getCredentialSigner"] as const) {
    const held = (await home.client.readContract({
      address: oracle,
      abi: ABI,
      functionName: fn,
      args: [BigInt(UNREGISTERED_PROVIDER)],
    })) as Address;
    if (held !== zeroAddress)
      throw new Error(
        `${fn}(${String(UNREGISTERED_PROVIDER)}) is ${held}: section H needs a provider id no one holds`,
      );
  }

  const keystoreAddress = (name: string): Address => {
    const run = spawnSync(
      "cast",
      [
        "wallet",
        "address",
        "--keystore",
        resolve(cfg.keystores.dir, name),
        "--password-file",
        cfg.keystores.passwordFile,
      ],
      { encoding: "utf8", env: { ...process.env, MISE_QUIET: "1" } },
    );
    if (run.status !== 0) throw new Error(`keystore ${name}: ${run.stderr.slice(0, 200)}`);
    return getAddress(run.stdout.trim());
  };
  const submitter = keystoreAddress(cfg.keystores.submitter);
  log(`Oracle ${oracle} on ${String(HOME)}; submitter ${submitter}`);

  // A partial rerun merges into outPath's results, which must come from the same run
  // setup: SDK, ERC-8262 commit, chain, Oracle and submitter.
  if (process.env.QUAL_SECTIONS && existsSync(outPath)) {
    const prev = JSON.parse(readFileSync(outPath, "utf8")) as {
      chainId?: number;
      oracle?: string;
      submitter?: string;
      ercRef?: ErcRef;
      xochiSdk?: SdkPin;
      xochiSdkCommit?: string;
    };
    const prevCommit = prev.xochiSdk?.commit ?? prev.xochiSdkCommit;
    const mismatch =
      prevCommit !== sdk.commit
        ? `xochi-sdk ${String(prevCommit)}, not ${sdk.commit}`
        : prev.ercRef?.commit !== ercRef.commit || prev.ercRef.dirty !== ercRef.dirty
          ? `ERC-8262 ${String(prev.ercRef?.commit)}${prev.ercRef?.dirty ? " (dirty)" : ""}, not ${ercRef.commit}${ercRef.dirty ? " (dirty)" : ""}`
          : prev.chainId !== HOME
            ? `chain ${String(prev.chainId)}, not ${String(HOME)}`
            : !prev.oracle || getAddress(prev.oracle) !== getAddress(oracle)
              ? `Oracle ${String(prev.oracle)}, not ${oracle}`
              : !prev.submitter || getAddress(prev.submitter) !== submitter
                ? `submitter ${String(prev.submitter)}, not ${submitter}`
                : undefined;
    if (mismatch) throw new Error(`${outPath} ran on ${mismatch}; rerun all sections`);
  }

  // The daemons report their own signer hash; each must resolve on-chain to its provider.
  const hashes: Record<string, Hex> = {};
  const signedHash = async (name: string): Promise<Hex> => {
    const signer = signerOf(name);
    const probe = await callDaemon(name, signer, "/sign-multi", {
      slotIndex: 0,
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
      jurisdictionId: EU,
      providerSetHash: CANONICAL_SET_HASH,
      configHash: home.deployment.providerConfig.configHash,
      signals: SIGNALS,
      weights: WEIGHTS,
      timestamp: (await chainNow(home)).toString(),
      submitter,
    });
    return probe.signerPubkeyHash.toLowerCase() as Hex;
  };
  for (const name of Object.keys(cfg.signers)) hashes[name] = await signedHash(name);
  const providerOf = async (hash: Hex): Promise<bigint> =>
    (await home.client.readContract({
      address: oracle,
      abi: ABI,
      functionName: "signerProvider",
      args: [hash],
    })) as bigint;

  // ProofBundler checks signers against the address file: every listed key must be
  // registered to its provider on-chain.
  const homeDeployment: Deployment = home.deployment;
  for (const p of homeDeployment.providers) {
    const onchain = await providerOf(p.signerPubkeyHash as Hex);
    if (onchain !== BigInt(p.id))
      throw new Error(`provider ${String(p.id)} hash not registered to it`);
  }
  for (const name of ["p1", "p2", "p3"]) {
    const listed = homeDeployment.providers.find((p) => p.id === signerOf(name).providerId);
    if (listed?.signerPubkeyHash.toLowerCase() !== hashes[name])
      throw new Error(`${name} daemon key ${String(hashes[name])} is not the address file's`);
  }
  const configHash0 = homeDeployment.providerConfig.configHash as Hex;
  const prover = new ERC8262Prover(loader);
  const bundler = new ProofBundler(prover, homeDeployment);

  // ---- builders -----------------------------------------------------------

  const signMulti = async (
    name: string,
    slotIndex: number,
    jurisdictionId: number,
    timestamp: bigint,
    configHash: Hex = configHash0,
    providerSetHash: Hex = CANONICAL_SET_HASH,
  ): Promise<SignedResponse> => {
    const signer = signerOf(name);
    return callDaemon(name, signer, "/sign-multi", {
      slotIndex,
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
      jurisdictionId,
      providerSetHash,
      configHash,
      signals: SIGNALS,
      weights: WEIGHTS,
      timestamp: timestamp.toString(),
      submitter,
    });
  };

  interface MultiOptions {
    jurisdictionId: number;
    signers: string[];
    thresholdM?: number;
    configHash?: Hex;
    providerSetHash?: Hex;
    /** Bypass ProofBundler: unpublished keys, other deployments, unbound sets, sub-floor M. */
    raw?: boolean;
    chain?: Chain;
  }

  const multi = async (opts: MultiOptions): Promise<Bundle> => {
    const chain = opts.chain ?? home;
    const timestamp = await chainNow(chain);
    const first = signerOf(opts.signers[0] as string);
    const configHash = opts.configHash ?? configHash0;
    const providerSetHash = opts.providerSetHash ?? CANONICAL_SET_HASH;
    const signed = await Promise.all(
      opts.signers.map((name, slot) =>
        signMulti(name, slot, opts.jurisdictionId, timestamp, configHash, providerSetHash),
      ),
    );
    const slots = [...signed.map(slotFrom), ...Array<null>(5 - signed.length).fill(null)];
    const thresholdM = opts.thresholdM ?? 2;
    const signerHashes = signed.map((s) => s.signerPubkeyHash.toLowerCase() as Hex);
    if (!opts.raw) {
      const bundle = await bundler.complianceMultiSigned({
        jurisdictionId: opts.jurisdictionId as 0 | 1 | 2 | 3 | 4,
        thresholdM,
        providerSetHash,
        configHash,
        timestamp: timestamp.toString(),
        submitter,
        slots,
      });
      return {
        ...bundle,
        path: "ProofBundler",
        timestamp,
        chainId: bundle.chainId,
        oracle: bundle.oracleAddress,
        signerHashes,
      };
    }
    // The SDK builder refuses an M below the jurisdiction floor; build at EU (floor 1)
    // and set the signed jurisdiction back, which is what a non-SDK prover would do.
    const inputs = buildComplianceMultiSignedInputs({
      jurisdictionId: EU,
      thresholdM,
      providerSetHash,
      configHash,
      timestamp: timestamp.toString(),
      submitter,
      chainId: first.chainId,
      oracleAddress: first.oracle,
      slots,
    });
    inputs.jurisdiction_id = String(opts.jurisdictionId);
    const { proof, publicInputs } = await proveRaw("compliance_multi_signed", inputs);
    return {
      proofType: PROOF_TYPES.COMPLIANCE_MULTI_SIGNED,
      jurisdictionId: opts.jurisdictionId,
      proof,
      publicInputs,
      providerSetHash,
      timestamp,
      chainId: first.chainId,
      oracle: first.oracle,
      path: "raw witness",
      signerHashes,
    };
  };

  interface SingleOptions {
    configHash?: Hex;
    raw?: boolean;
    /** Private witness provider id (the provider set is `H([id],[100])`); default 1. */
    providerId?: number;
  }

  const single = async (
    name: string,
    jurisdictionId: number,
    opts: SingleOptions = {},
  ): Promise<Bundle> => {
    const signer = signerOf(name);
    const timestamp = await chainNow(home);
    const providerId = opts.providerId ?? 1;
    bbApi ??= await Barretenberg.new();
    const providerSetHash =
      providerId === 1
        ? SINGLE_SET_HASH
        : await computeProviderSetHash(bbApi, [providerId], [100]);
    const signed = await callDaemon(name, signer, "/sign", {
      proofType: 7,
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
      providerSetHash,
      signals: SIGNALS,
      weights: WEIGHTS,
      timestamp: timestamp.toString(),
      submitter,
    });
    const signedBundle = {
      signature: hexToBytes(signed.signature),
      pubkeyX: hexToBytes(signed.pubkeyX),
      pubkeyY: hexToBytes(signed.pubkeyY),
      signerPubkeyHash: hexToBytes(signed.signerPubkeyHash),
    };
    const configHash = opts.configHash ?? configHash0;
    const signerHashes = [signed.signerPubkeyHash.toLowerCase() as Hex];
    if (!opts.raw) {
      const bundle = await bundler.complianceSigned({
        score: 25,
        jurisdictionId,
        providerSetHash,
        configHash,
        timestamp: timestamp.toString(),
        submitter,
        signedBundle,
      });
      return {
        ...bundle,
        path: "ProofBundler",
        timestamp,
        chainId: bundle.chainId,
        oracle: bundle.oracleAddress,
        signerHashes,
      };
    }
    const inputs = buildComplianceSignedInputs({
      signals: [SIGNALS[0] as number],
      weights: [WEIGHTS[0] as number],
      providerIds: [String(providerId)],
      jurisdictionId: EU,
      providerSetHash,
      configHash,
      timestamp: timestamp.toString(),
      submitter,
      signedBundle,
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
    });
    // Built at EU; a strict jurisdiction is set back the way a non-SDK prover would.
    inputs.jurisdiction_id = String(jurisdictionId);
    const { proof, publicInputs } = await proveRaw("compliance_signed", inputs);
    return {
      proofType: PROOF_TYPES.COMPLIANCE_SIGNED,
      jurisdictionId,
      proof,
      publicInputs,
      providerSetHash,
      timestamp,
      chainId: signer.chainId,
      oracle: signer.oracle,
      path: "raw witness",
      signerHashes,
    };
  };

  const expectRevert = async (
    id: string,
    criterion: string,
    title: string,
    expected: string,
    bundle: Bundle,
    opts: {
      providerSetHash?: Hex;
      publicInputs?: Hex;
      chain?: Chain;
      oracle?: Address;
      path?: CaseResult["path"];
    } = {},
  ): Promise<void> => {
    const observed = await simulate(
      opts.chain ?? home,
      submitter,
      bundle,
      opts.providerSetHash,
      opts.publicInputs,
      opts.oracle,
    );
    record({
      id,
      criterion,
      title,
      expected,
      observed: `eth_call: ${observed}`,
      outcome: observed.startsWith(expected) ? "pass" : "FAIL",
      path: opts.path ?? bundle.path,
    });
  };

  const expectAccepted = async (
    id: string,
    criterion: string,
    title: string,
    bundle: Bundle,
  ): Promise<Hex> => {
    const preflight = await simulate(home, submitter, bundle);
    if (preflight !== "success") {
      record({
        id,
        criterion,
        title,
        expected: "accepted",
        observed: `eth_call: ${preflight}`,
        outcome: "FAIL",
        path: bundle.path,
      });
      return "0x";
    }
    const tx = await submit(cfg, home, submitter, bundle);
    record({
      id,
      criterion,
      title,
      expected: "accepted",
      observed: "status 1, attestation live",
      outcome: "pass",
      tx,
      path: bundle.path,
    });
    return tx;
  };

  const expectSimulatedSuccess = async (
    id: string,
    criterion: string,
    title: string,
    bundle: Bundle,
    chain: Chain = home,
  ): Promise<void> => {
    const observed = await simulate(chain, submitter, bundle);
    record({
      id,
      criterion,
      title,
      expected: "success (eth_call)",
      observed: `eth_call on ${String(chain.chainId)}: ${observed}`,
      outcome: observed === "success" ? "pass" : "FAIL",
      path: bundle.path,
    });
  };

  const expectRead = (
    id: string,
    criterion: string,
    title: string,
    expected: string,
    observed: string,
  ): void => {
    record({
      id,
      criterion,
      title,
      expected,
      observed,
      outcome: observed === expected ? "pass" : "FAIL",
      path: "read",
    });
  };

  const admin = (
    id: string,
    account: "registrar" | "guardian",
    title: string,
    args: string[],
  ): Hex => {
    const tx = castSend(cfg, home, cfg.keystores[account], oracle, args);
    record({
      id,
      criterion: "setup",
      title,
      expected: "status 1",
      observed: "status 1",
      outcome: "pass",
      tx,
      path: "admin",
    });
    return tx;
  };

  /** `eth_call` an admin function as `account`; returns "success" or the decoded revert. */
  const simulateAdmin = async (
    account: "registrar" | "guardian",
    functionName: string,
    args: unknown[],
  ): Promise<string> => {
    try {
      await home.client.simulateContract({
        address: oracle,
        abi: ABI,
        functionName,
        args,
        account: keystoreAddress(cfg.keystores[account]),
      });
      return "success";
    } catch (err) {
      if (err instanceof BaseError) {
        const reverted = err.walk((e) => e instanceof ContractFunctionRevertedError);
        if (reverted instanceof ContractFunctionRevertedError && reverted.data?.errorName) {
          const decoded = (reverted.data.args ?? []).map((a) =>
            typeof a === "bigint" ? a.toString() : String(a),
          );
          return `${reverted.data.errorName}(${decoded.join(", ")})`;
        }
      }
      throw err;
    }
  };

  const daemonRefusal = async (
    id: string,
    title: string,
    name: string,
    body: Record<string, unknown>,
    expectedCode: string,
  ): Promise<void> => {
    let observed: string;
    try {
      await callDaemon(name, signerOf(name), "/sign-multi", body);
      observed = "signed";
    } catch (err) {
      observed = err instanceof DaemonRefused ? err.body : String(err);
    }
    record({
      id,
      criterion: "binding",
      title,
      expected: expectedCode,
      observed: observed.slice(0, 160),
      outcome: observed.includes(expectedCode) ? "pass" : "FAIL",
      path: "daemon",
    });
  };

  // QUAL_SECTIONS reruns some sections (e.g. "FG" after a failure there); A needs a
  // submitter with no US/SG compliance attestation, the others do not.
  const sections = process.env.QUAL_SECTIONS ?? "ABCDEFGHO";
  const section = (name: string): boolean => sections.includes(name);
  const rotHash = hashes.p2rot as Hex;
  if ((await providerOf(rotHash)) !== 0n)
    throw new Error(`p2rot ${rotHash} is already registered; revoke it before the run`);

  // The rotation key is a throwaway key: whatever happens below, it must not stay
  // registered on the shared Oracle. The finally revokes it if it is still registered
  // and records the registry read either way.
  let rotationTouched = false;
  const registerRotationKey = async (id: string, providerId: number): Promise<void> => {
    rotationTouched = true;
    const current = await providerOf(rotHash);
    if (current === BigInt(providerId)) return;
    if (current !== 0n) throw new Error(`p2rot registered to ${current.toString()}`);
    admin(id, "registrar", `registerSignerPubkeyHash(p2rot ${rotHash}, ${String(providerId)})`, [
      "registerSignerPubkeyHash(bytes32,uint256)",
      rotHash,
      String(providerId),
    ]);
  };
  const revokeRotationKey = async (id: string): Promise<void> => {
    if (!rotationTouched) return;
    if ((await providerOf(rotHash)) !== 0n) {
      admin(id, "registrar", `revokeSignerPubkeyHash(p2rot ${rotHash})`, [
        "revokeSignerPubkeyHash(bytes32)",
        rotHash,
      ]);
    }
    rotationTouched = false;
  };

  try {
    // ---- A. 0x07 single provider -------------------------------------------

    if (section("A")) {
      if (await complianceSlotLive(home, submitter, US))
        throw new Error("submitter already compliant in US; use a fresh submitter");
      if (await complianceSlotLive(home, submitter, SG))
        throw new Error("submitter already compliant in SG; use a fresh submitter");

      const a1 = await single("p2", EU);
      await expectAccepted("A1", "single", "0x07 provider 2 alone, EU (floor 1)", a1);
      expectRead(
        "A1b",
        "single",
        "checkCompliance(EU) after A1",
        "true",
        String(await complianceSlotLive(home, submitter, EU)),
      );

      let sdkRefusal = "built";
      try {
        await single("p2", US);
      } catch (err) {
        sdkRefusal = err instanceof Error ? err.message : String(err);
      }
      record({
        id: "A2",
        criterion: "single",
        title: "0x07 provider 2 alone, US: ProofBundler",
        expected: "MultiProviderRequired",
        observed: sdkRefusal.slice(0, 160),
        outcome: sdkRefusal.includes(`at least ${String(US_FLOOR)} providers`) ? "pass" : "FAIL",
        path: "ProofBundler",
      });
      for (const [id, j, name, label] of [
        ["A3", US, "p2", "US"],
        ["A4", SG, "p3", "SG"],
      ] as const) {
        await expectRevert(
          id,
          "single",
          `0x07 ${name} alone, ${label}`,
          `MultiProviderRequired(${String(j)}, 7, ${String(US_FLOOR)})`,
          await single(name, j, { raw: true }),
        );
      }
      for (const [id, j, label] of [
        ["A5", US, "US"],
        ["A6", SG, "SG"],
      ] as const) {
        const [typed] = (await home.client.readContract({
          address: oracle,
          abi: ABI,
          functionName: "checkComplianceByType",
          args: [submitter, j, PROOF_TYPES.COMPLIANCE_SIGNED],
        })) as [boolean, unknown];
        const slot = await complianceSlotLive(home, submitter, j);
        expectRead(
          id,
          "single",
          `checkCompliance(${label}) / checkComplianceByType(${label}, 0x07) after the refusals`,
          "false/false",
          `${String(slot)}/${String(typed)}`,
        );
      }
      // Policy precedes verification, so an unsigned 0x01 needs no real proof to be refused.
      await expectRevert(
        "A7",
        "single",
        "unsigned 0x01, US (crafted inputs; policy check precedes the verifier)",
        `SignedSignalsRequired(${String(US)}, 1)`,
        {
          proofType: 1,
          jurisdictionId: US,
          proof: "0x00",
          publicInputs: pad("0x00", { size: 32 * 6 }),
          providerSetHash: SINGLE_SET_HASH,
          timestamp: 0n,
          chainId: HOME,
          oracle,
          path: "raw witness",
          signerHashes: [],
        },
        { path: "crafted" },
      );
    }

    // ---- B. 0x09 quorum -----------------------------------------------------

    if (section("B")) {
      const pairs: [string, string][] = [
        ["p1", "p2"],
        ["p1", "p3"],
        ["p2", "p3"],
      ];
      let n = 1;
      for (const [j, label] of [
        [US, "US"],
        [SG, "SG"],
      ] as const) {
        for (const pair of pairs) {
          const bundle = await multi({ jurisdictionId: j, signers: pair });
          await expectAccepted(
            `B${String(n++)}`,
            "quorum",
            `0x09 2-of-3 {${pair.join(",")}} ${label}`,
            bundle,
          );
        }
        expectRead(
          `B${String(n++)}`,
          "quorum",
          `checkCompliance(${label}) after the pairs`,
          "true",
          String(await complianceSlotLive(home, submitter, j)),
        );
      }
      await expectAccepted(
        "B9",
        "quorum",
        "0x09 all three active, M=2, US",
        await multi({ jurisdictionId: US, signers: ["p1", "p2", "p3"] }),
      );

      for (const [id, j, name, label] of [
        ["B10", US, "p1", "US"],
        ["B11", SG, "p2", "SG"],
      ] as const) {
        const bundle = await multi({
          jurisdictionId: j,
          signers: [name],
          thresholdM: 1,
          raw: true,
        });
        await expectRevert(
          id,
          "single",
          `0x09 ${name} alone, M=1, ${label}`,
          `BelowJurisdictionMinProviders(${String(j)}, 1, 2)`,
          bundle,
        );
      }
      await expectSimulatedSuccess(
        "B12",
        "single",
        "control: 0x09 p1 alone, M=1, EU (floor 1)",
        await multi({ jurisdictionId: EU, signers: ["p1"], thresholdM: 1, raw: true }),
      );
      {
        // M=2 with one active slot: the circuit refuses the witness.
        const timestamp = await chainNow(home);
        const signed = await signMulti("p1", 0, US, timestamp);
        const inputs = buildComplianceMultiSignedInputs({
          jurisdictionId: EU,
          thresholdM: 1,
          providerSetHash: CANONICAL_SET_HASH,
          configHash: configHash0,
          timestamp: timestamp.toString(),
          submitter,
          chainId: HOME,
          oracleAddress: oracle,
          slots: [slotFrom(signed), null, null, null, null],
        });
        inputs.jurisdiction_id = String(US);
        inputs.threshold_m = "2";
        const failure = await executeExpectingFailure("compliance_multi_signed", inputs);
        record({
          id: "B13",
          criterion: "single",
          title: "0x09 p1 alone claiming M=2, US: witness",
          expected: "fewer active signers than threshold_m",
          observed: failure ?? "witness generated",
          outcome: failure?.includes("fewer active signers") ? "pass" : "FAIL",
          path: "raw witness",
        });
      }
    }

    // ---- C. duplicates ------------------------------------------------------

    if (section("C")) {
      // A second provider-2 key (also the rotation vector's key).
      await registerRotationKey("S1", 2);
      await expectRevert(
        "C1",
        "duplicate",
        "0x09 provider 2 twice (registered key + second key), US",
        "DuplicateSignerProvider(2)",
        await multi({ jurisdictionId: US, signers: ["p2", "p2rot"], raw: true }),
      );

      {
        // Same signer id in two slots. The SDK refuses to build it ...
        const timestamp = await chainNow(home);
        const s0 = await signMulti("p2", 0, US, timestamp);
        const s1 = await signMulti("p2", 1, US, timestamp);
        let sdkRefusal = "built";
        try {
          buildComplianceMultiSignedInputs({
            jurisdictionId: US,
            thresholdM: 2,
            providerSetHash: CANONICAL_SET_HASH,
            configHash: configHash0,
            timestamp: timestamp.toString(),
            submitter,
            chainId: HOME,
            oracleAddress: oracle,
            slots: [slotFrom(s0), slotFrom(s1), null, null, null],
          });
        } catch (err) {
          sdkRefusal = err instanceof Error ? err.message : String(err);
        }
        record({
          id: "C2",
          criterion: "duplicate",
          title: "0x09 same signer id in slots 0 and 1: SDK builder",
          expected: "duplicate signerPubkeyHash",
          observed: sdkRefusal.slice(0, 160),
          outcome: sdkRefusal.includes("duplicate signerPubkeyHash") ? "pass" : "FAIL",
          path: "raw witness",
        });

        // ... the circuit refuses the witness (both slot signatures are valid) ...
        const inputs = buildComplianceMultiSignedInputs({
          jurisdictionId: EU,
          thresholdM: 1,
          providerSetHash: CANONICAL_SET_HASH,
          configHash: configHash0,
          timestamp: timestamp.toString(),
          submitter,
          chainId: HOME,
          oracleAddress: oracle,
          slots: [slotFrom(s0), null, null, null, null],
        });
        inputs.jurisdiction_id = String(US);
        inputs.threshold_m = "2";
        (inputs.signals as string[][])[1] = SIGNALS.map(String);
        (inputs.weights as string[][])[1] = WEIGHTS.map(String);
        (inputs.weight_sums as string[])[1] = "100";
        (inputs.pubkey_xs as string[][])[1] = byteStrings(s1.pubkeyX);
        (inputs.pubkey_ys as string[][])[1] = byteStrings(s1.pubkeyY);
        (inputs.signatures as string[][])[1] = byteStrings(s1.signature);
        inputs.signer_pubkey_hash_1 = s1.signerPubkeyHash;
        const failure = await executeExpectingFailure("compliance_multi_signed", inputs);
        record({
          id: "C3",
          criterion: "duplicate",
          title: "0x09 same signer id in slots 0 and 1: witness",
          expected: "duplicate signer across active slots",
          observed: failure ?? "witness generated",
          outcome: failure?.includes("duplicate signer") ? "pass" : "FAIL",
          path: "raw witness",
        });

        // ... and the Oracle refuses the public inputs before verifying the proof.
        const accepted = await multi({ jurisdictionId: US, signers: ["p2", "p3"] });
        const words = hexToBytes(accepted.publicInputs);
        words.set(words.slice(6 * 32, 7 * 32), 7 * 32);
        await expectRevert(
          "C4",
          "duplicate",
          "0x09 {p2, p3} proof with slot 1 hash set to slot 0's: Oracle",
          "DuplicateSigner(",
          accepted,
          { publicInputs: toHex(words), path: "crafted" },
        );
      }
    }

    // ---- D. rotation --------------------------------------------------------

    if (section("D")) {
      await registerRotationKey("S1", 2);
      await expectAccepted(
        "D1",
        "rotation",
        "0x09 {p1, p2rot} US with the rotation key registered",
        await multi({ jurisdictionId: US, signers: ["p1", "p2rot"], raw: true }),
      );
      const heldRot = await multi({ jurisdictionId: US, signers: ["p1", "p2rot"], raw: true });
      await expectSimulatedSuccess(
        "D2",
        "rotation",
        "0x09 {p1, p2rot} US, held, before revocation",
        heldRot,
      );
      await revokeRotationKey("S2");
      await expectRevert(
        "D3",
        "rotation",
        "0x09 held {p1, p2rot} proof after revocation",
        `InvalidSignerPubkeyHash(${rotHash}`,
        heldRot,
      );
      await expectRevert(
        "D4",
        "rotation",
        "0x09 fresh {p1, p2rot} proof after revocation",
        `InvalidSignerPubkeyHash(${rotHash}`,
        await multi({ jurisdictionId: US, signers: ["p1", "p2rot"], raw: true }),
      );
      await expectRevert(
        "D5",
        "rotation",
        "0x07 p2rot alone, EU, after revocation",
        `InvalidSignerPubkeyHash(${rotHash}`,
        await single("p2rot", EU, { raw: true }),
      );
      const p1old = hashes.p1old as Hex;
      await expectRevert(
        "D6",
        "rotation",
        "0x09 {p1old, p2} US: provider 1's pre-rotation key (never registered on the Oracle under test)",
        `InvalidSignerPubkeyHash(${p1old}`,
        await multi({ jurisdictionId: US, signers: ["p1old", "p2"], raw: true }),
      );
    }

    // ---- E. denial ----------------------------------------------------------

    if (section("E")) {
      const deny12 = await multi({ jurisdictionId: US, signers: ["p1", "p2"] });
      const deny23 = await multi({ jurisdictionId: US, signers: ["p2", "p3"] });
      const deny07 = await single("p2", EU);
      let denied = false;
      try {
        admin("S3", "guardian", "denyProvider(3)", ["denyProvider(uint256)", "3"]);
        denied = true;
        await expectRevert(
          "E1",
          "denial",
          "0x09 {p2, p3} US while provider 3 is denied",
          "ProviderDenied(3)",
          deny23,
        );
        await expectRevert(
          "E2",
          "denial",
          "0x09 {p1, p2} US while provider 3 is denied (config includes 3)",
          "ProviderDenied(3)",
          deny12,
        );
        await expectRevert(
          "E3",
          "denial",
          "0x07 p2 EU while provider 3 is denied (config includes 3)",
          "ProviderDenied(3)",
          deny07,
        );
      } finally {
        if (denied) admin("S4", "guardian", "undenyProvider(3)", ["undenyProvider(uint256)", "3"]);
      }
      await expectSimulatedSuccess(
        "E4",
        "denial",
        "0x09 {p2, p3} US after undeny (same proof as E1)",
        deny23,
      );
    }

    // ---- F. config and provider-set hash drift ----------------------------

    if (section("F")) {
      await expectRevert(
        "F1",
        "drift",
        "0x09 {p2, p3} US submitted with another providerSetHash argument",
        "PublicInputMismatch",
        await multi({ jurisdictionId: US, signers: ["p2", "p3"] }),
        { providerSetHash: DRIFT_PROVIDER_SET_HASH },
      );
      await expectRevert(
        "F2",
        "drift",
        "0x07 p2 EU submitted with another providerSetHash argument",
        "PublicInputMismatch",
        await single("p2", EU),
        { providerSetHash: DRIFT_PROVIDER_SET_HASH },
      );
      await expectRevert(
        "F3",
        "drift",
        "0x09 {p2, p3} US signed and proved over an unregistered config hash",
        `InvalidConfigHash(${DRIFT_CONFIG_HASH}`,
        await multi({ jurisdictionId: US, signers: ["p2", "p3"], configHash: DRIFT_CONFIG_HASH }),
      );
      {
        // 0x07 recomputes config_hash from the weights in-circuit, so a drifted config
        // cannot be proved at all: the witness fails before any Oracle sees it.
        const signer = signerOf("p2");
        const timestamp = await chainNow(home);
        const signed = await callDaemon("p2", signer, "/sign", {
          proofType: 7,
          chainId: signer.chainId,
          oracleAddress: signer.oracle,
          providerSetHash: SINGLE_SET_HASH,
          signals: SIGNALS,
          weights: WEIGHTS,
          timestamp: timestamp.toString(),
          submitter,
        });
        const inputs = buildComplianceSignedInputs({
          score: 25,
          jurisdictionId: EU,
          providerSetHash: SINGLE_SET_HASH,
          configHash: DRIFT_CONFIG_HASH,
          timestamp: timestamp.toString(),
          submitter,
          signedBundle: {
            signature: hexToBytes(signed.signature),
            pubkeyX: hexToBytes(signed.pubkeyX),
            pubkeyY: hexToBytes(signed.pubkeyY),
            signerPubkeyHash: hexToBytes(signed.signerPubkeyHash),
          },
          chainId: signer.chainId,
          oracleAddress: signer.oracle,
        });
        const failure = await executeExpectingFailure("compliance_signed", inputs);
        record({
          id: "F4",
          criterion: "drift",
          title: "0x07 p2 EU over an unregistered config hash: witness",
          expected: "Config hash mismatch",
          observed: failure ?? "witness generated",
          outcome: failure?.includes("Config hash mismatch") ? "pass" : "FAIL",
          path: "raw witness",
        });
      }
      await expectRevert(
        "F5",
        "drift",
        `0x09 {p2, p3} US signed and proved over unbound provider set ${UNBOUND_SET_HASH}, argument matching`,
        `InvalidProviderSetHash(${configHash0}, ${UNBOUND_SET_HASH})`,
        await multi({
          jurisdictionId: US,
          signers: ["p2", "p3"],
          providerSetHash: UNBOUND_SET_HASH,
          raw: true,
        }),
      );
      {
        const f6 = await single("p2", EU, { providerId: 2, raw: true });
        await expectRevert(
          "F6",
          "drift",
          `0x07 p2 EU proving provider_ids [2] (set ${f6.providerSetHash}, not bound to the config)`,
          `InvalidProviderSetHash(${configHash0}, ${f6.providerSetHash})`,
          f6,
        );
      }
      // Tombstone: register a throwaway set, prove over it, revoke it, try again.
      if (
        (await home.client.readContract({
          address: oracle,
          abi: ABI,
          functionName: "isRevokedProviderSetHash",
          args: [configHash0, tombstoneSetHash],
        })) as boolean
      )
        throw new Error(`${tombstoneSetHash} is already tombstoned; pick another`);
      admin("S5", "registrar", `registerProviderSetHash(config, ${tombstoneSetHash})`, [
        "registerProviderSetHash(bytes32,bytes32)",
        configHash0,
        tombstoneSetHash,
      ]);
      const held = await multi({
        jurisdictionId: US,
        signers: ["p2", "p3"],
        providerSetHash: tombstoneSetHash,
        raw: true,
      });
      await expectSimulatedSuccess(
        "F7",
        "drift",
        "0x09 {p2, p3} US over the registered throwaway set, held",
        held,
      );
      admin("S6", "registrar", `revokeProviderSetHash(config, ${tombstoneSetHash})`, [
        "revokeProviderSetHash(bytes32,bytes32)",
        configHash0,
        tombstoneSetHash,
      ]);
      await expectRevert(
        "F8",
        "drift",
        "the held F7 proof after the set is revoked",
        `InvalidProviderSetHash(${configHash0}, ${tombstoneSetHash})`,
        held,
      );
      const reRegister = await simulateAdmin("registrar", "registerProviderSetHash", [
        configHash0,
        tombstoneSetHash,
      ]);
      record({
        id: "F9",
        criterion: "drift",
        title: "REGISTRAR re-registers the revoked set",
        expected: `ProviderSetPermanentlyRevoked(${configHash0}, ${tombstoneSetHash})`,
        observed: `eth_call: ${reRegister}`,
        outcome: reRegister.startsWith("ProviderSetPermanentlyRevoked(") ? "pass" : "FAIL",
        path: "admin",
      });
    }

    // ---- G. chain and Oracle binding ---------------------------------------

    if (section("G")) {
      const otherBundle = await multi({
        jurisdictionId: US,
        signers: ["p2s", "p3s"],
        raw: true,
        chain: other,
      });
      await expectRevert(
        "G1",
        "binding",
        `0x09 {p2, p3} signed and proved for chain ${String(OTHER)}, submitted on ${String(HOME)}`,
        "PublicInputMismatch",
        otherBundle,
      );
      await expectSimulatedSuccess(
        "G2",
        "binding",
        `same G1 proof on its own chain (${String(OTHER)} Oracle)`,
        otherBundle,
        other,
      );
      await expectRevert(
        "G3",
        "binding",
        `0x07 p2 signed and proved for chain ${String(OTHER)}, submitted on ${String(HOME)}`,
        "PublicInputMismatch",
        await single("p2s", EU, { raw: true }),
      );
      await expectRevert(
        "G4",
        "binding",
        `0x09 {p2, p3} US bound to ${oracle}, submitted to ${ALT_ORACLE} (same keys registered there)`,
        "PublicInputMismatch",
        await multi({ jurisdictionId: US, signers: ["p2", "p3"], raw: true }),
        { oracle: ALT_ORACLE },
      );
      await expectRevert(
        "G5",
        "binding",
        `0x07 p2 EU bound to ${oracle}, submitted to ${ALT_ORACLE}`,
        "PublicInputMismatch",
        await single("p2", EU, { raw: true }),
        { oracle: ALT_ORACLE },
      );
      const now = (await chainNow(home)).toString();
      const refusalBody = (chainId: number, oracleAddress: Address): Record<string, unknown> => ({
        slotIndex: 0,
        chainId,
        oracleAddress,
        jurisdictionId: US,
        providerSetHash: CANONICAL_SET_HASH,
        configHash: configHash0,
        signals: SIGNALS,
        weights: WEIGHTS,
        timestamp: now,
        submitter,
      });
      await daemonRefusal(
        "G6",
        `provider 1 daemon (${String(HOME)}) asked to sign for chain ${String(OTHER)}`,
        "p1",
        refusalBody(OTHER, oracle),
        "CHAIN_MISMATCH",
      );
      await daemonRefusal(
        "G7",
        "provider 1 daemon asked to sign for the alternate Oracle",
        "p1",
        refusalBody(HOME, ALT_ORACLE),
        "ORACLE_MISMATCH",
      );
      await daemonRefusal(
        "G8",
        `provider 2 daemon (${String(HOME)}) asked to sign for chain ${String(OTHER)}`,
        "p2",
        refusalBody(OTHER, oracle),
        "CHAIN_MISMATCH",
      );
      await daemonRefusal(
        "G9",
        `provider 3 daemon (${String(HOME)}) asked to sign for the alternate Oracle`,
        "p3",
        refusalBody(HOME, ALT_ORACLE),
        "ORACLE_MISMATCH",
      );
      await expectAccepted(
        "G10",
        "binding",
        `0x09 {p1, p3} US bound to ${String(HOME)} and this Oracle`,
        await multi({ jurisdictionId: US, signers: ["p1", "p3"] }),
      );
    }

    // ---- H. signer outside the config's providers ---------------------------

    if (section("H")) {
      // The config expands to providers 1-3; a key registered to UNREGISTERED_PROVIDER is
      // valid in the registry but cannot sign under this config.
      await registerRotationKey("S7", UNREGISTERED_PROVIDER);
      await expectRevert(
        "H1",
        "provider",
        `0x07 EU signed by a key registered to provider ${String(UNREGISTERED_PROVIDER)}`,
        `SignerProviderNotInConfig(${String(UNREGISTERED_PROVIDER)}, ${configHash0})`,
        await single("p2rot", EU, { raw: true }),
      );
      await expectRevert(
        "H2",
        "provider",
        `0x09 {p2, provider-${String(UNREGISTERED_PROVIDER)} key} US`,
        `SignerProviderNotInConfig(${String(UNREGISTERED_PROVIDER)}, ${configHash0})`,
        await multi({ jurisdictionId: US, signers: ["p2", "p2rot"], raw: true }),
      );
      await revokeRotationKey("S8");
    }

    // ---- O. observations (no criterion) -------------------------------------

    if (section("O")) {
      // The Oracle binds (config, set) pairs the REGISTRAR attests; it cannot tie a set to
      // the slots that signed. Any registered set of the config is accepted.
      await expectSimulatedSuccess(
        "O1",
        "observation",
        `0x09 {p2, p3} US over registered set ${SINGLE_SET_HASH} (provider-1-single)`,
        await multi({
          jurisdictionId: US,
          signers: ["p2", "p3"],
          providerSetHash: SINGLE_SET_HASH,
          raw: true,
        }),
      );
    }
  } finally {
    await revokeRotationKey("S9");
    const after = await providerOf(rotHash);
    expectRead("S10", "setup", `p2rot ${rotHash} after the run: signerProvider`, "0", after.toString());
  }

  await prover.destroy();
  await bbApi?.destroy();

  // A partial rerun keeps the earlier results of the sections it did not run.
  const rerun = new Set(results.map((r) => r.id));
  const earlier: CaseResult[] =
    process.env.QUAL_SECTIONS && existsSync(outPath)
      ? (JSON.parse(readFileSync(outPath, "utf8")) as { results: CaseResult[] }).results.filter(
          (r) => !rerun.has(r.id),
        )
      : [];
  const all = [...earlier, ...results];
  const failed = all.filter((r) => r.outcome === "FAIL");
  const daemonRefs = Object.fromEntries(
    Object.entries(cfg.signers).map(([name, signer]) => [name, signer.daemonRef]),
  );
  const summary = {
    chainId: HOME,
    oracle,
    submitter,
    ercRef,
    xochiSdk: sdk,
    tombstoneSetHash,
    daemonRefs,
    signers: hashes,
    finishedAt: new Date().toISOString(),
    results: all,
  };
  writeFileSync(outPath, `${JSON.stringify(summary, null, 2)}\n`);
  log(`${String(all.length)} checks, ${String(failed.length)} failed; results in ${outPath}`);
  if (failed.length > 0) process.exitCode = 1;
}

main().catch((err: unknown) => {
  process.stderr.write(
    `qualify-quorum failed: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`,
  );
  if (results.length > 0) {
    process.stderr.write(`${JSON.stringify(results, null, 2)}\n`);
  }
  process.exit(1);
});
