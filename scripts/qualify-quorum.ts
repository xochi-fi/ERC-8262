/**
 * ERC-8262#29 qualification: signed 0x07 and 2-of-3 0x09 against a live testnet Oracle.
 *
 * Every case is a real proof over signatures from the providers' signing daemons
 * (`@xochi/provider`, one per provider and pinned chain/Oracle). Accepted cases are
 * submitted and their receipts and attestations read back; rejected cases are
 * simulated with `eth_call` from the submitter against the same Oracle and the
 * decoded revert is recorded. Admin steps (rotation key, denial) are sent with
 * `cast send` from Foundry keystores, so no key reaches this process.
 *
 *   node scripts/qualify-quorum.ts <signers.json> <results.json>
 *   QUAL_SECTIONS=FG node scripts/qualify-quorum.ts ...   # rerun sections, merge results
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
 * Signer names the cases use: p1 (provider 1, current key), p1old (provider 1,
 * pre-rotation key, still registered), p2, p3, p2rot (a provider-2 key this run
 * registers, uses and revokes; a `finally` revokes it whatever fails), p2s/p3s
 * (pinned to 11155111), p2alt/p3alt (pinned to an alternate Oracle on 84532).
 * The run needs the circuits compiled (`cd circuits && nargo compile --workspace`),
 * `forge build` for the error ABI, and `@xochi/sdk` at XOCHI_SDK_COMMIT.
 */

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";

import { Noir } from "@noir-lang/noir_js";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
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
  parseDeployment,
  type Deployment,
  type MultiSignedSlot,
} from "@xochi/sdk";
import { NodeCircuitLoader } from "@xochi/sdk/node";

type AbiError = Extract<Abi[number], { type: "error" }>;

const REPO_ROOT = resolve(import.meta.dirname, "..");
/**
 * xochi-sdk commit whose `@xochi/sdk` (ProofBundler, input builders) this script was
 * qualified with (xochi-sdk main after #320/#334). The run refuses any other checkout
 * unless QUAL_XOCHI_SDK_COMMIT names it, and records the commit it used.
 */
const XOCHI_SDK_COMMIT = "7f76420f2afaebde9f7628ecfb53c760c257b658";
const BASE = 84532;
const SEPOLIA = 11155111;
const EU = 0;
const US = 1;
const SG = 3;
/** Provider-set commitment the signed digests carry (SDK single-provider default). */
const PROVIDER_SET_HASH: Hex = "0x14b6becf762f80a24078e62fc9a7eca246b8e406d19962dda817b173f30a94b2";
/** A config hash the Oracle never registered (config drift). */
const DRIFT_CONFIG_HASH: Hex = "0x0000000000000000000000000000000000000000000000000000000000c0ff1e";
/** A provider-set hash other than the proof's (provider-set drift). */
const DRIFT_PROVIDER_SET_HASH: Hex =
  "0x0000000000000000000000000000000000000000000000000000000000005e7d";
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
}

function loadConfig(path: string): QualConfig {
  const raw = JSON.parse(readFileSync(path, "utf8")) as QualConfig;
  if (!raw.rpc?.[String(BASE)]) throw new Error(`${path}: rpc.${String(BASE)} required`);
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
  path: "ProofBundler" | "raw witness" | "daemon" | "admin";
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
): Promise<string> {
  try {
    await chain.client.simulateContract({
      address: chain.deployment.contracts.ERC8262Oracle,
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

/** The xochi-sdk commit `@xochi/sdk` resolves to; refuses one other than the pin. */
function checkSdkCommit(): string {
  const entry = realpathSync(createRequire(import.meta.url).resolve("@xochi/sdk"));
  // dist/ is a build output; the package root is the source it was built from.
  const pkg = resolve(dirname(entry), "..");
  const run = spawnSync("git", ["-C", pkg, "rev-parse", "HEAD"], { encoding: "utf8" });
  if (run.status !== 0) throw new Error(`@xochi/sdk at ${entry} is not in a git checkout`);
  const commit = run.stdout.trim();
  const dirty = spawnSync("git", ["-C", pkg, "status", "--porcelain", "--", "."], {
    encoding: "utf8",
  }).stdout.trim();
  const pinned = process.env.QUAL_XOCHI_SDK_COMMIT ?? XOCHI_SDK_COMMIT;
  if (commit !== pinned || dirty !== "") {
    throw new Error(
      `@xochi/sdk is xochi-sdk ${commit}${dirty ? " (modified)" : ""}, not the pinned ${pinned}; check out the pin or set QUAL_XOCHI_SDK_COMMIT`,
    );
  }
  return commit;
}

async function main(): Promise<void> {
  const [configPath, outPath] = process.argv.slice(2);
  if (!configPath || !outPath)
    throw new Error("usage: qualify-quorum.ts <signers.json> <results.json>");
  const cfg = loadConfig(configPath);
  const sdkCommit = checkSdkCommit();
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
  const base = loadChain(BASE);
  const sepolia = cfg.rpc[String(SEPOLIA)] ? loadChain(SEPOLIA) : undefined;
  if ((await base.client.getChainId()) !== BASE) throw new Error("rpc.84532 is not Base Sepolia");
  const oracle = base.deployment.contracts.ERC8262Oracle;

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
  log(`Oracle ${oracle} on ${String(BASE)}; submitter ${submitter}`);

  // The daemons report their own signer hash; each must resolve on-chain to its provider.
  const hashes: Record<string, Hex> = {};
  const signedHash = async (name: string): Promise<Hex> => {
    const signer = signerOf(name);
    const probe = await callDaemon(name, signer, "/sign-multi", {
      slotIndex: 0,
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
      jurisdictionId: EU,
      providerSetHash: PROVIDER_SET_HASH,
      configHash: base.deployment.providerConfig.configHash,
      signals: SIGNALS,
      weights: WEIGHTS,
      timestamp: (await chainNow(base)).toString(),
      submitter,
    });
    return probe.signerPubkeyHash.toLowerCase() as Hex;
  };
  for (const name of Object.keys(cfg.signers)) hashes[name] = await signedHash(name);
  const providerOf = async (hash: Hex): Promise<bigint> =>
    (await base.client.readContract({
      address: oracle,
      abi: ABI,
      functionName: "signerProvider",
      args: [hash],
    })) as bigint;

  // ProofBundler checks signers against the address file. Provider 1 rotated after the
  // file was recorded (docs/DEPLOYMENT.md "Provider 1 was rotated"), so its entry takes
  // the on-chain-verified current key.
  const p1Hash = hashes.p1 as Hex;
  if ((await providerOf(p1Hash)) !== 1n)
    throw new Error(`p1 hash ${p1Hash} is not provider 1 on-chain`);
  const baseDeployment: Deployment = {
    ...base.deployment,
    providers: base.deployment.providers.map((p) =>
      p.id === 1 ? { ...p, signerPubkeyHash: p1Hash } : p,
    ),
  };
  for (const p of baseDeployment.providers) {
    const onchain = await providerOf(p.signerPubkeyHash as Hex);
    if (onchain !== BigInt(p.id))
      throw new Error(`provider ${String(p.id)} hash not registered to it`);
  }
  const prover = new ERC8262Prover(loader);
  const bundler = new ProofBundler(prover, baseDeployment);

  // ---- builders -----------------------------------------------------------

  const signMulti = async (
    name: string,
    slotIndex: number,
    jurisdictionId: number,
    timestamp: bigint,
    configHash: Hex = baseDeployment.providerConfig.configHash as Hex,
  ): Promise<SignedResponse> => {
    const signer = signerOf(name);
    return callDaemon(name, signer, "/sign-multi", {
      slotIndex,
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
      jurisdictionId,
      providerSetHash: PROVIDER_SET_HASH,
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
    /** Bypass ProofBundler: unpublished keys, alternate deployments, sub-floor M. */
    raw?: boolean;
    chain?: Chain;
  }

  const multi = async (opts: MultiOptions): Promise<Bundle> => {
    const chain = opts.chain ?? base;
    const timestamp = await chainNow(chain);
    const first = signerOf(opts.signers[0] as string);
    const configHash = opts.configHash ?? (baseDeployment.providerConfig.configHash as Hex);
    const signed = await Promise.all(
      opts.signers.map((name, slot) =>
        signMulti(name, slot, opts.jurisdictionId, timestamp, configHash),
      ),
    );
    const slots = [...signed.map(slotFrom), ...Array<null>(5 - signed.length).fill(null)];
    const thresholdM = opts.thresholdM ?? 2;
    const signerHashes = signed.map((s) => s.signerPubkeyHash.toLowerCase() as Hex);
    if (!opts.raw) {
      const bundle = await bundler.complianceMultiSigned({
        jurisdictionId: opts.jurisdictionId as 0 | 1 | 2 | 3 | 4,
        thresholdM,
        providerSetHash: PROVIDER_SET_HASH,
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
      providerSetHash: PROVIDER_SET_HASH,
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
      providerSetHash: PROVIDER_SET_HASH,
      timestamp,
      chainId: first.chainId,
      oracle: first.oracle,
      path: "raw witness",
      signerHashes,
    };
  };

  const single = async (
    name: string,
    jurisdictionId: number,
    opts: { configHash?: Hex; raw?: boolean } = {},
  ): Promise<Bundle> => {
    const signer = signerOf(name);
    const timestamp = await chainNow(base);
    const signed = await callDaemon(name, signer, "/sign", {
      proofType: 7,
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
      providerSetHash: PROVIDER_SET_HASH,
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
    const configHash = opts.configHash ?? (baseDeployment.providerConfig.configHash as Hex);
    const signerHashes = [signed.signerPubkeyHash.toLowerCase() as Hex];
    if (!opts.raw) {
      const bundle = await bundler.complianceSigned({
        score: 25,
        jurisdictionId,
        providerSetHash: PROVIDER_SET_HASH,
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
      score: 25,
      jurisdictionId,
      providerSetHash: PROVIDER_SET_HASH,
      configHash,
      timestamp: timestamp.toString(),
      submitter,
      signedBundle,
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
    });
    const { proof, publicInputs } = await proveRaw("compliance_signed", inputs);
    return {
      proofType: PROOF_TYPES.COMPLIANCE_SIGNED,
      jurisdictionId,
      proof,
      publicInputs,
      providerSetHash: PROVIDER_SET_HASH,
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
    opts: { providerSetHash?: Hex; publicInputs?: Hex; chain?: Chain } = {},
  ): Promise<void> => {
    const observed = await simulate(
      opts.chain ?? base,
      submitter,
      bundle,
      opts.providerSetHash,
      opts.publicInputs,
    );
    record({
      id,
      criterion,
      title,
      expected,
      observed: `eth_call: ${observed}`,
      outcome: observed.startsWith(expected) ? "pass" : "FAIL",
      path: bundle.path,
    });
  };

  const expectAccepted = async (
    id: string,
    criterion: string,
    title: string,
    bundle: Bundle,
  ): Promise<Hex> => {
    const preflight = await simulate(base, submitter, bundle);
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
    const tx = await submit(cfg, base, submitter, bundle);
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
    chain: Chain = base,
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

  const admin = (
    id: string,
    account: "registrar" | "guardian",
    title: string,
    args: string[],
  ): Hex => {
    const tx = castSend(cfg, base, cfg.keystores[account], oracle, args);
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

  // QUAL_SECTIONS reruns some sections (e.g. "FG" after a failure there); A needs a fresh
  // submitter, the others do not.
  const sections = process.env.QUAL_SECTIONS ?? "ABCDEFG";
  const section = (name: string): boolean => sections.includes(name);
  const rotHash = hashes.p2rot as Hex;
  const registerRotationKey = async (): Promise<void> => {
    rotationTouched = true;
    if ((await providerOf(rotHash)) === 0n) {
      admin("S1", "registrar", `registerSignerPubkeyHash(p2rot ${rotHash}, 2)`, [
        "registerSignerPubkeyHash(bytes32,uint256)",
        rotHash,
        "2",
      ]);
    }
  };

  // The rotation key is a test key: whatever happens below, it must not stay registered
  // on the shared Oracle. The finally revokes it if it is still registered and records
  // the registry read either way.
  let rotationTouched = false;
  const revokeRotationKey = async (): Promise<void> => {
    if (!rotationTouched) return;
    if ((await providerOf(rotHash)) !== 0n) {
      admin("S2", "registrar", `revokeSignerPubkeyHash(p2rot ${rotHash})`, [
        "revokeSignerPubkeyHash(bytes32)",
        rotHash,
      ]);
    }
    const after = await providerOf(rotHash);
    record({
      id: "S2b",
      criterion: "setup",
      title: `p2rot ${rotHash} revoked at the end of the run: signerProvider`,
      expected: "0",
      observed: after.toString(),
      outcome: after === 0n ? "pass" : "FAIL",
      path: "admin",
    });
    rotationTouched = false;
  };

  try {
    // ---- A. 0x07 single provider -------------------------------------------

    if (section("A")) {
      if (await complianceSlotLive(base, submitter, US))
        throw new Error("submitter already compliant in US; use a fresh submitter");
      if (await complianceSlotLive(base, submitter, SG))
        throw new Error("submitter already compliant in SG; use a fresh submitter");

      const a1 = await single("p2", EU);
      await expectAccepted("A1", "single", "0x07 provider 2 alone, EU (floor 1)", a1);
      const euLive = await complianceSlotLive(base, submitter, EU);
      record({
        id: "A1b",
        criterion: "single",
        title: "checkCompliance(EU) after A1",
        expected: "true",
        observed: String(euLive),
        outcome: euLive ? "pass" : "FAIL",
        path: "ProofBundler",
      });

      for (const [id, j, name, label] of [
        ["A2", US, "p2", "US"],
        ["A3", SG, "p3", "SG"],
      ] as const) {
        const bundle = await single(name, j);
        await expectAccepted(id, "single", `0x07 ${name} alone, ${label}: typed slot only`, bundle);
        const live = await complianceSlotLive(base, submitter, j);
        record({
          id: `${id}b`,
          criterion: "single",
          title: `checkCompliance(${label}) after ${id} (one provider alone)`,
          expected: "false",
          observed: String(live),
          outcome: live ? "FAIL" : "pass",
          path: "ProofBundler",
        });
      }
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
        const live = await complianceSlotLive(base, submitter, j);
        record({
          id: `B${String(n++)}`,
          criterion: "quorum",
          title: `checkCompliance(${label}) after the pairs`,
          expected: "true",
          observed: String(live),
          outcome: live ? "pass" : "FAIL",
          path: "ProofBundler",
        });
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
        const timestamp = await chainNow(base);
        const signed = await signMulti("p1", 0, US, timestamp);
        // The SDK refuses M=1 in US and M above the active count; build at EU, M=1, then set
        // the signed jurisdiction and M=2 directly.
        const inputs = buildComplianceMultiSignedInputs({
          jurisdictionId: EU,
          thresholdM: 1,
          providerSetHash: PROVIDER_SET_HASH,
          configHash: baseDeployment.providerConfig.configHash,
          timestamp: timestamp.toString(),
          submitter,
          chainId: BASE,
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
      await expectRevert(
        "C1",
        "duplicate",
        "0x09 provider 1 twice (current + pre-rotation key), US",
        "DuplicateSignerProvider(1)",
        await multi({ jurisdictionId: US, signers: ["p1", "p1old"], raw: true }),
      );

      // Rotation key for provider 2 (also the second duplicate-domain vector).
      await registerRotationKey();
      await expectRevert(
        "C2",
        "duplicate",
        "0x09 provider 2 twice (registered key + rotation key), US",
        "DuplicateSignerProvider(2)",
        await multi({ jurisdictionId: US, signers: ["p2", "p2rot"], raw: true }),
      );

      {
        // Same signer id in two slots. The SDK refuses to build it ...
        const timestamp = await chainNow(base);
        const s0 = await signMulti("p2", 0, US, timestamp);
        const s1 = await signMulti("p2", 1, US, timestamp);
        let sdkRefusal = "built";
        try {
          buildComplianceMultiSignedInputs({
            jurisdictionId: US,
            thresholdM: 2,
            providerSetHash: PROVIDER_SET_HASH,
            configHash: baseDeployment.providerConfig.configHash,
            timestamp: timestamp.toString(),
            submitter,
            chainId: BASE,
            oracleAddress: oracle,
            slots: [slotFrom(s0), slotFrom(s1), null, null, null],
          });
        } catch (err) {
          sdkRefusal = err instanceof Error ? err.message : String(err);
        }
        record({
          id: "C3",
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
          providerSetHash: PROVIDER_SET_HASH,
          configHash: baseDeployment.providerConfig.configHash,
          timestamp: timestamp.toString(),
          submitter,
          chainId: BASE,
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
          id: "C4",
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
          "C5",
          "duplicate",
          "0x09 {p2, p3} proof with slot 1 hash set to slot 0's: Oracle",
          "DuplicateSigner(",
          accepted,
          { publicInputs: toHex(words) },
        );
      }
    }

    // ---- D. rotation --------------------------------------------------------

    if (section("D")) {
      await registerRotationKey();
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
      await revokeRotationKey();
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
      await expectSimulatedSuccess(
        "D6",
        "rotation",
        "observation: {p1old, p2} US (provider 1's pre-rotation key is not yet revoked)",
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
      const fresh23 = await multi({ jurisdictionId: US, signers: ["p2", "p3"] });
      await expectRevert(
        "F1",
        "drift",
        "0x09 {p2, p3} US submitted with another providerSetHash",
        "PublicInputMismatch",
        fresh23,
        { providerSetHash: DRIFT_PROVIDER_SET_HASH },
      );
      await expectRevert(
        "F2",
        "drift",
        "0x07 p2 EU submitted with another providerSetHash",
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
        const timestamp = await chainNow(base);
        const signed = await callDaemon("p2", signer, "/sign", {
          proofType: 7,
          chainId: signer.chainId,
          oracleAddress: signer.oracle,
          providerSetHash: PROVIDER_SET_HASH,
          signals: SIGNALS,
          weights: WEIGHTS,
          timestamp: timestamp.toString(),
          submitter,
        });
        const inputs = buildComplianceSignedInputs({
          score: 25,
          jurisdictionId: EU,
          providerSetHash: PROVIDER_SET_HASH,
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
    }

    // ---- G. chain and Oracle binding ---------------------------------------

    if (section("G")) {
      const sepoliaBundle = await multi({
        jurisdictionId: US,
        signers: ["p2s", "p3s"],
        raw: true,
        chain: sepolia ?? base,
      });
      await expectRevert(
        "G1",
        "binding",
        "0x09 {p2, p3} signed and proved for chain 11155111, submitted on 84532",
        "PublicInputMismatch",
        sepoliaBundle,
      );
      if (sepolia)
        await expectSimulatedSuccess(
          "G2",
          "binding",
          "same G1 proof on its own chain (Sepolia Oracle)",
          sepoliaBundle,
          sepolia,
        );
      await expectRevert(
        "G3",
        "binding",
        "0x07 p2 signed and proved for chain 11155111, submitted on 84532",
        "PublicInputMismatch",
        await single("p2s", EU, { raw: true }),
      );
      const altBundle = await multi({ jurisdictionId: US, signers: ["p2alt", "p3alt"], raw: true });
      await expectRevert(
        "G4",
        "binding",
        `0x09 {p2, p3} signed and proved for Oracle ${signerOf("p2alt").oracle}, submitted to ${oracle}`,
        "PublicInputMismatch",
        altBundle,
      );
      await expectRevert(
        "G5",
        "binding",
        "0x07 p2 signed and proved for the alternate Oracle",
        "PublicInputMismatch",
        await single("p2alt", EU, { raw: true }),
      );
      const now = (await chainNow(base)).toString();
      const refusalBody = (chainId: number, oracleAddress: Address): Record<string, unknown> => ({
        slotIndex: 0,
        chainId,
        oracleAddress,
        jurisdictionId: US,
        providerSetHash: PROVIDER_SET_HASH,
        configHash: baseDeployment.providerConfig.configHash,
        signals: SIGNALS,
        weights: WEIGHTS,
        timestamp: now,
        submitter,
      });
      await daemonRefusal(
        "G6",
        "provider 1 daemon (84532) asked to sign for chain 11155111",
        "p1",
        refusalBody(SEPOLIA, oracle),
        "CHAIN_MISMATCH",
      );
      await daemonRefusal(
        "G7",
        "provider 1 daemon asked to sign for the alternate Oracle",
        "p1",
        refusalBody(BASE, signerOf("p2alt").oracle),
        "ORACLE_MISMATCH",
      );
      await daemonRefusal(
        "G8",
        "provider 2 daemon (84532) asked to sign for chain 11155111",
        "p2",
        refusalBody(SEPOLIA, oracle),
        "CHAIN_MISMATCH",
      );
      await expectAccepted(
        "G9",
        "binding",
        "0x09 {p1, p3} US bound to 84532 and this Oracle",
        await multi({ jurisdictionId: US, signers: ["p1", "p3"] }),
      );
    }
  } finally {
    await revokeRotationKey();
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
    chainId: BASE,
    oracle,
    submitter,
    xochiSdkCommit: sdkCommit,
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
