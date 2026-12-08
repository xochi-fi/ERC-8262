/**
 * ERC-8262#30 soak drills (criterion 2) against a live testnet Oracle: rotation, pause,
 * stale proof, outage, duplicate/delayed delivery and verifier rollback. The runbook is
 * docs/qualification/30-soak-v4.md; each check id here is a row there.
 *
 *   SOAK_DRY_RUN=1 node scripts/soak-drills.ts <soak.json> <results.json>   # reads only
 *   node scripts/soak-drills.ts <soak.json> <results.json>                  # every section
 *   QUAL_SECTIONS=P node scripts/soak-drills.ts ...    # some sections, merged into results.json
 *   QUAL_CHAIN=11155111 node scripts/soak-drills.ts ...  # Sepolia instead of Base Sepolia
 *
 * Sections (QUAL_SECTIONS letters, default all; X always runs first):
 *   X  preflight: deployment record against the chain, roles, pause flags, verifier
 *      versions, provider registry, constants, and each drill's admin call `eth_call`ed
 *      from its role holder. Reads only.
 *   S  stale proof: past MAX_PROOF_AGE, expired attestation, expired credential root.
 *   P  pause: Oracle and router, global and per proof type (GUARDIAN, live).
 *   K  signer key rotation through an overlap (REGISTRAR + GUARDIAN, live; two daemons).
 *   R  credential signer and publisher rotation (REGISTRAR, live; the v4 issuer).
 *   C  provider config rotation (anvil fork: CONFIG, REGISTRAR, GUARDIAN impersonated).
 *   B  verifier upgrade, rollback and version revocation (anvil fork: CONFIG, GUARDIAN).
 *   O  outage: signal daemons, the credential-root daemon and the issuer stopped mid-flow.
 *   W  duplicate and delayed delivery: issuer nonces, daemon replay DB, Oracle replay keys.
 *
 * SOAK_DRY_RUN=1 reads chain state only: X, plus the parts of S and W that need no proof,
 * key or service (S1-S3, W1-W2, over the 28-v4 qualification's proof and transactions).
 * It needs only `rpc` in soak.json, sends nothing, starts no anvil and proves nothing.
 *
 * A live run sends admin transactions with `cast send` from Foundry keystores (no key
 * reaches this process), proves with `@xochi/sdk` (compiled circuits required: `cd
 * circuits && nargo compile --workspace`), forks with anvil for C, B and the clock-bound
 * parts of S and W, and stops and starts services through the `infra` commands. Every
 * section that changes live state restores it in a `finally` and records the read-back.
 *
 * soak.json (see docs/qualification/soak.example.json): the qualify-quorum signers file's
 * `rpc`, `keystores` (submitter, registrar, guardian) and `signers` (p2: provider 2's
 * registered key; p2new: a new key for provider 2, unregistered), plus `issuer` and
 * `issuerRef` (qualify-credential) and `infra`: { "<service>": { "stop": [argv], "start":
 * [argv] } } for services provider2, provider3, rootDaemon and issuer. Each section checks
 * only the entries it uses.
 *
 * `@xochi/sdk` must be at `.xochi-sdk-ref` (lib/sdk-commit.ts). The run refuses uncommitted
 * changes under scripts/, deployments/ or circuits/ unless QUAL_ALLOW_DIRTY=1 and records
 * `ercRef` (lib/erc-ref.ts). A QUAL_SECTIONS rerun merges into the results file only when
 * it records the same xochi-sdk and ERC-8262 commits, chain, Oracle, submitter and mode.
 * `forge build` provides the ABIs (out/).
 */

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";

import { Noir } from "@noir-lang/noir_js";
import { Barretenberg, UltraHonkBackend } from "@aztec-foundation/bb.js";
import {
  BaseError,
  ContractFunctionRevertedError,
  concat,
  createPublicClient,
  decodeFunctionData,
  encodeFunctionData,
  getAddress,
  hexToBytes,
  http,
  pad,
  parseAbiItem,
  parseEventLogs,
  toHex,
  keccak256,
  zeroAddress,
  type Abi,
  type Address,
  type Hex,
  type PublicClient,
  type TransactionReceipt,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  ERC8262Prover,
  PROOF_TYPES,
  ProofBundler,
  buildComplianceSignedInputs,
  parseDeployment,
  type Deployment,
  type IssuedCredential,
  type MultiSignedSlot,
} from "@xochi/sdk";
import { NodeCircuitLoader } from "@xochi/sdk/node";

import { checkErcRef, type ErcRef } from "./lib/erc-ref.ts";
import { checkSdkCommit, type SdkPin } from "./lib/sdk-commit.ts";

type AbiError = Extract<Abi[number], { type: "error" }>;

const REPO_ROOT = resolve(import.meta.dirname, "..");
const TEST_CHAINS = [84532, 11155111] as const;
const HOME = Number(process.env.QUAL_CHAIN ?? TEST_CHAINS[0]);
if (!(TEST_CHAINS as readonly number[]).includes(HOME))
  throw new Error(`QUAL_CHAIN must be one of ${TEST_CHAINS.join(", ")}`);
const DRY = process.env.SOAK_DRY_RUN === "1";
const ALL_SECTIONS = "SPKRCBOW";
const SECTIONS = process.env.QUAL_SECTIONS ?? ALL_SECTIONS;
for (const s of SECTIONS)
  if (!ALL_SECTIONS.includes(s)) throw new Error(`QUAL_SECTIONS: unknown section ${s}`);
const section = (name: string): boolean => SECTIONS.includes(name);
/** What runs: in a dry run only X and the read-only parts of S and W. */
const RAN = `X${DRY ? [...SECTIONS].filter((s) => "SW".includes(s)).join("") : SECTIONS}`;

/** First v4 Deploy block per chain (docs/DEPLOYMENT.md "v4"): log scans start here. */
const DEPLOY_BLOCK: Record<number, bigint> = { 84532: 68796619n, 11155111: 12291406n };
/** The 28-v4 qualification results: a held 0x04 proof and K1's submission, reused by S and W. */
const Q28_RESULTS: Record<number, string> = {
  84532: "docs/qualification/28-base-sepolia-v4-results.json",
  11155111: "docs/qualification/28-sepolia-v4-results.json",
};
const EU = 0;
const US = 1;
/** `H([1],[100])`: the provider set of the SDK's single-provider witness (bound by Bootstrap). */
const SINGLE_SET_HASH: Hex = "0x14b6becf762f80a24078e62fc9a7eca246b8e406d19962dda817b173f30a94b2";
/** A config hash never registered on v4; C registers it on a fork only. */
const FORK_CONFIG_HASH: Hex = "0x0000000000000000000000000000000000000000000000000000000050a4c0f1";
const SIGNALS = [25, 0, 0, 0, 0, 0, 0, 0];
const WEIGHTS = [100, 0, 0, 0, 0, 0, 0, 0];
const MAX_PROOF_AGE = 3600n;
const CREDENTIAL_ROOT_TTL = 48n * 3600n;
const ATTESTATION_TTL = 24n * 3600n;
const VERIFIER_TIMELOCK = 24n * 3600n;
const REVOCATION_TIMELOCK = 6n * 3600n;
/** `@xochi/provider` daemon defaults (SIGNER_MAX_TIMESTAMP_AGE_SECONDS / _SKEW_SECONDS). */
const DAEMON_MAX_AGE = 300n;
const DAEMON_MAX_SKEW = 30n;
/** Issuer request window (widget `request.ts`: 300 s old, 60 s ahead). */
const ISSUER_MAX_AGE = 300n;
const ISSUER_MAX_SKEW = 60n;
/** The issuer caches /healthz for 10 s. */
const HEALTH_CACHE_MS = 11_000;
const ANVIL_PORT = 8599;
const LOG_CHUNK = 5000n;
const BYTES32_ZERO = pad("0x00", { size: 32 });

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

interface SignerConfig {
  providerId: number;
  /** xochi-sdk commit the daemon runs; recorded with the results. */
  daemonRef: string;
  chainId: number;
  oracle: Address;
  http?: string;
  apiKeyFile?: string;
  command?: string[];
}

interface Service {
  stop: string[];
  start: string[];
}

interface SoakConfig {
  rpc: Record<string, string>;
  keystores?: {
    dir: string;
    passwordFile: string;
    submitter: string;
    registrar?: string;
    guardian?: string;
  };
  signers?: Record<string, SignerConfig>;
  issuer?: string;
  issuerRef?: string;
  infra?: Record<string, Service>;
}

function loadConfig(path: string): SoakConfig {
  const cfg = JSON.parse(readFileSync(path, "utf8")) as SoakConfig;
  if (!cfg.rpc?.[String(HOME)]) throw new Error(`${path}: rpc.${String(HOME)} required`);
  if (DRY) return cfg;
  const need = (ok: boolean, what: string, sections: string): void => {
    if (!ok && [...sections].some(section))
      throw new Error(`${path}: ${what} required for ${sections}`);
  };
  need(!!cfg.keystores?.submitter, "keystores.submitter", "PKROW");
  need(!!cfg.keystores?.guardian, "keystores.guardian", "PK");
  need(!!cfg.keystores?.registrar, "keystores.registrar", "KR");
  need(!!cfg.signers?.p2, "signers.p2", "KW");
  need(!!cfg.signers?.p2new, "signers.p2new", "K");
  need(!!cfg.issuer, "issuer", "ROW");
  need(/^[0-9a-f]{40}$/.test(cfg.issuerRef ?? ""), "issuerRef (40-hex xochi-sdk commit)", "ROW");
  for (const service of ["provider2", "provider3", "rootDaemon", "issuer"]) {
    const entry = cfg.infra?.[service];
    const argv = (a: unknown): boolean =>
      Array.isArray(a) && a.length > 0 && a.every((x) => typeof x === "string" && x !== "");
    need(!!entry && argv(entry.stop) && argv(entry.start), `infra.${service}.stop/start`, "O");
  }
  for (const [name, signer] of Object.entries(cfg.signers ?? {})) {
    if (!signer.http === !signer.command)
      throw new Error(`${path}: signer ${name} needs exactly one of http or command`);
    if (signer.http && !signer.apiKeyFile)
      throw new Error(`${path}: signer ${name} needs apiKeyFile`);
    if (!/^[0-9a-f]{40}$/.test(signer.daemonRef ?? ""))
      throw new Error(`${path}: signer ${name} needs daemonRef (40-hex xochi-sdk commit)`);
    if (signer.chainId !== HOME)
      throw new Error(`${path}: signer ${name} is not pinned to ${String(HOME)}`);
  }
  return cfg;
}

// ---------------------------------------------------------------------------
// Results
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
  path:
    | "read"
    | "admin"
    | "prover"
    | "ProofBundler"
    | "raw witness"
    | "crafted"
    | "daemon"
    | "issuer"
    | "infra"
    | "anvil fork";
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
// ABIs and calls
// ---------------------------------------------------------------------------

/** `contract`'s ABI plus every error any compiled contract declares (libraries, verifiers). */
function loadAbi(contract: string): Abi {
  const own = JSON.parse(
    readFileSync(resolve(REPO_ROOT, `out/${contract}.sol/${contract}.json`), "utf8"),
  ) as { abi: Abi };
  const seen = new Set(
    own.abi.filter((item) => item.type === "error").map((item) => (item as AbiError).name),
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
  return [...own.abi, ...extra];
}

const ORACLE_ABI = loadAbi("ERC8262Oracle");
const ROUTER_ABI = loadAbi("ERC8262Verifier");
const ROOT_PUBLISHED = parseAbiItem(
  "event CredentialRootPublished(uint256 indexed providerId, bytes32 indexed root, string cid, uint256 registeredAt)",
);

function decodeRevert(err: unknown): string {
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

/** `eth_call` `functionName` as `from`; "success" or the decoded revert. */
async function callAs(
  client: PublicClient,
  address: Address,
  abi: Abi,
  functionName: string,
  args: unknown[],
  from: Address,
  blockNumber?: bigint,
): Promise<string> {
  try {
    await client.simulateContract({ address, abi, functionName, args, account: from, blockNumber });
    return "success";
  } catch (err) {
    return decodeRevert(err);
  }
}

async function read<T>(
  client: PublicClient,
  address: Address,
  abi: Abi,
  functionName: string,
  args: unknown[] = [],
  blockNumber?: bigint,
): Promise<T> {
  return (await client.readContract({ address, abi, functionName, args, blockNumber })) as T;
}

/** Poll `fn` (2 s apart) until `ok`; a load-balanced RPC can trail the block a send landed in. */
async function eventually<T>(fn: () => Promise<T>, ok: (v: T) => boolean, tries = 15): Promise<T> {
  let value = await fn();
  for (let i = 1; i < tries && !ok(value); i += 1) {
    await sleep(2000);
    value = await fn();
  }
  return value;
}

function cast(args: string[]): string {
  const run = spawnSync("cast", args, {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, MISE_QUIET: "1" },
  });
  if (run.status !== 0)
    throw new Error(`cast ${args[0] ?? ""} failed: ${run.stderr.slice(0, 500)}`);
  return run.stdout.trim();
}

/** Run an operator command (infra stop/start); throws on a non-zero exit. */
function runArgv(argv: string[], what: string): string {
  const [bin, ...args] = argv;
  if (!bin) throw new Error(`${what}: empty command`);
  const run = spawnSync(bin, args, { encoding: "utf8", timeout: 180_000 });
  if (run.error) throw new Error(`${what}: ${run.error.message}`);
  if (run.status !== 0)
    throw new Error(`${what} exited ${String(run.status)}: ${run.stderr.slice(0, 300)}`);
  return run.stdout.trim();
}

// ---------------------------------------------------------------------------
// Signing daemons (qualify-quorum's client)
// ---------------------------------------------------------------------------

interface SignedResponse {
  signature: Hex;
  pubkeyX: Hex;
  pubkeyY: Hex;
  signerPubkeyHash: Hex;
  payloadHash: Hex;
}

class DaemonRefused extends Error {
  readonly body: string;

  constructor(signer: string, body: string) {
    super(`${signer} refused: ${body}`);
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
    if (run.status !== 0)
      throw new Error(
        `${name}: signer command exited ${String(run.status)}: ${run.stderr.slice(0, 300)}`,
      );
    text = run.stdout.trim();
  }
  const parsed = JSON.parse(text) as Partial<SignedResponse> & { error?: string };
  if (parsed.error !== undefined || !parsed.signature)
    throw new DaemonRefused(name, text.slice(0, 300));
  return parsed as SignedResponse;
}

// ---------------------------------------------------------------------------
// Proofs
// ---------------------------------------------------------------------------

interface Held {
  proofType: number;
  jurisdictionId: number;
  proof: Hex;
  publicInputs: Hex;
  providerSetHash: Hex;
  timestamp: bigint;
  path: CaseResult["path"];
}

const submitArgs = (held: Held, publicInputs: Hex = held.publicInputs): unknown[] => [
  held.jurisdictionId,
  held.proofType,
  held.proof,
  publicInputs,
  held.providerSetHash,
];

/** The proof hash a receipt's `ComplianceVerified` carries. */
function proofHashOf(receipt: TransactionReceipt): Hex {
  const [event] = parseEventLogs({
    abi: ORACLE_ABI,
    eventName: "ComplianceVerified",
    logs: receipt.logs,
  });
  const args: unknown = event?.args;
  if (args && typeof args === "object" && "proofHash" in args && typeof args.proofHash === "string")
    return args.proofHash as Hex;
  throw new Error(`${receipt.transactionHash}: no ComplianceVerified`);
}

/** Replace 32-byte word `index` of `publicInputs`. */
function withWord(publicInputs: Hex, index: number, word: Hex): Hex {
  const bytes = hexToBytes(publicInputs);
  bytes.set(hexToBytes(pad(word, { size: 32 })), index * 32);
  return toHex(bytes);
}

// ---------------------------------------------------------------------------
// anvil fork (auto-impersonating: role holders send without their keys)
// ---------------------------------------------------------------------------

interface Fork {
  client: PublicClient;
  now(): Promise<bigint>;
  warp(seconds: bigint): Promise<bigint>;
  send(from: Address, to: Address, data: Hex): Promise<TransactionReceipt>;
  /** Raw JSON-RPC (anvil_* methods viem does not type). */
  rpc(method: string, params: unknown[]): Promise<unknown>;
  stop(): void;
}

async function openFork(rpc: string, block: bigint): Promise<Fork> {
  const anvil: ChildProcess = spawn(
    "anvil",
    [
      "--fork-url",
      rpc,
      "--fork-block-number",
      block.toString(),
      "--port",
      String(ANVIL_PORT),
      "--auto-impersonate",
      "--silent",
    ],
    { stdio: "ignore", env: { ...process.env, MISE_QUIET: "1" } },
  );
  const url = `http://127.0.0.1:${String(ANVIL_PORT)}`;
  const client = createPublicClient({ transport: http(url) }) as PublicClient;
  const rpcCall = async (method: string, params: unknown[]): Promise<unknown> => {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const body: unknown = await response.json();
    if (body && typeof body === "object" && "error" in body)
      throw new Error(`anvil ${method}: ${JSON.stringify(body.error)}`);
    return body && typeof body === "object" && "result" in body ? body.result : undefined;
  };
  for (let i = 0; ; i += 1) {
    try {
      await client.getChainId();
      break;
    } catch {
      if (i >= 60) {
        anvil.kill();
        throw new Error(`anvil at ${url} did not start`);
      }
      await sleep(500);
    }
  }
  const funded = new Set<string>();
  const now = async (): Promise<bigint> =>
    (await client.getBlock({ blockTag: "latest" })).timestamp;
  return {
    client,
    now,
    rpc: rpcCall,
    async warp(seconds) {
      await rpcCall("evm_increaseTime", [toHex(seconds)]);
      await rpcCall("evm_mine", []);
      return now();
    },
    async send(from, to, data) {
      if (!funded.has(from)) {
        await rpcCall("anvil_setBalance", [from, toHex(10n ** 20n)]);
        funded.add(from);
      }
      const hash = (await rpcCall("eth_sendTransaction", [{ from, to, data }])) as Hex;
      const receipt = await client.waitForTransactionReceipt({ hash });
      if (receipt.status !== "success") throw new Error(`fork tx ${hash} reverted`);
      return receipt;
    },
    stop() {
      anvil.kill();
    },
  };
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  const [configPath, outPath] = process.argv.slice(2);
  if (!configPath || !outPath) throw new Error("usage: soak-drills.ts <soak.json> <results.json>");
  const cfg = loadConfig(configPath);
  const ercRef = checkErcRef();
  const sdk = checkSdkCommit();
  const rpcUrl = cfg.rpc[String(HOME)] as string;
  const client = createPublicClient({ transport: http(rpcUrl) }) as PublicClient;
  if ((await client.getChainId()) !== HOME)
    throw new Error(`rpc.${String(HOME)} is not chain ${String(HOME)}`);
  const deployment: Deployment = parseDeployment(
    JSON.parse(readFileSync(resolve(REPO_ROOT, `deployments/${String(HOME)}.json`), "utf8")),
    HOME,
  );
  const roles = {
    owner: getAddress(deployment.roles.owner),
    registrar: getAddress(deployment.roles.registrar),
    config: getAddress(deployment.roles.config),
    guardian: getAddress(deployment.roles.guardian),
  };
  const oracle = getAddress(deployment.contracts.ERC8262Oracle);
  const router = getAddress(deployment.contracts.ERC8262Verifier);
  const configHash0 = deployment.providerConfig.configHash as Hex;
  const provider1 = deployment.providers.find((p) => p.id === 1);
  if (!provider1) throw new Error("deployment has no provider 1");

  const keystoreOf = (name: string): string[] => {
    const ks = cfg.keystores;
    if (!ks) throw new Error("keystores required");
    return ["--keystore", resolve(ks.dir, name), "--password-file", ks.passwordFile];
  };
  const keystoreAddress = (name: string): Address =>
    getAddress(cast(["wallet", "address", ...keystoreOf(name)]));
  const submitter: Address | null =
    !DRY && cfg.keystores?.submitter ? keystoreAddress(cfg.keystores.submitter) : null;
  const needSubmitter = (): Address => {
    if (!submitter) throw new Error("keystores.submitter required");
    return submitter;
  };
  if (!DRY) {
    for (const [role, name] of [
      ["registrar", cfg.keystores?.registrar],
      ["guardian", cfg.keystores?.guardian],
    ] as const) {
      if (name && keystoreAddress(name) !== roles[role])
        throw new Error(`keystores.${role} is not the recorded ${role} ${roles[role]}`);
    }
  }
  log(
    `${DRY ? "DRY RUN (reads only): " : ""}Oracle ${oracle}, router ${router} on ${String(HOME)}; sections ${RAN}`,
  );

  // A partial rerun merges into outPath's results, which must come from the same setup.
  if (process.env.QUAL_SECTIONS && existsSync(outPath)) {
    const prev = JSON.parse(readFileSync(outPath, "utf8")) as {
      chainId?: number;
      oracle?: string;
      submitter?: string | null;
      dryRun?: boolean;
      ercRef?: ErcRef;
      xochiSdk?: SdkPin;
    };
    const mismatch =
      prev.xochiSdk?.commit !== sdk.commit
        ? `xochi-sdk ${String(prev.xochiSdk?.commit)}, not ${sdk.commit}`
        : prev.ercRef?.commit !== ercRef.commit || prev.ercRef.dirty !== ercRef.dirty
          ? `ERC-8262 ${String(prev.ercRef?.commit)}${prev.ercRef?.dirty ? " (dirty)" : ""}, not ${ercRef.commit}${ercRef.dirty ? " (dirty)" : ""}`
          : prev.chainId !== HOME
            ? `chain ${String(prev.chainId)}, not ${String(HOME)}`
            : !prev.oracle || getAddress(prev.oracle) !== oracle
              ? `Oracle ${String(prev.oracle)}, not ${oracle}`
              : (prev.submitter ?? null) !== submitter
                ? `submitter ${String(prev.submitter)}, not ${String(submitter)}`
                : prev.dryRun !== DRY
                  ? `dryRun ${String(prev.dryRun)}, not ${String(DRY)}`
                  : undefined;
    if (mismatch) throw new Error(`${outPath} ran on ${mismatch}; rerun all sections`);
  }

  // ---- shared helpers -------------------------------------------------------------

  const chainNow = async (): Promise<bigint> =>
    (await client.getBlock({ blockTag: "latest" })).timestamp;
  const oracleRead = <T>(fn: string, args: unknown[] = [], blockNumber?: bigint): Promise<T> =>
    read<T>(client, oracle, ORACLE_ABI, fn, args, blockNumber);
  const routerRead = <T>(fn: string, args: unknown[] = [], blockNumber?: bigint): Promise<T> =>
    read<T>(client, router, ROUTER_ABI, fn, args, blockNumber);

  const check = (
    id: string,
    criterion: string,
    title: string,
    expected: string,
    observed: string,
    path: CaseResult["path"] = "read",
    tx?: Hex,
  ): void => {
    record({
      id,
      criterion,
      title,
      expected,
      observed,
      outcome: observed === expected ? "pass" : "FAIL",
      path,
      tx,
    });
  };
  /** Pass when the decoded `eth_call` result starts with `expected` ("success" for none). */
  const checkCall = (
    id: string,
    criterion: string,
    title: string,
    expected: string,
    observed: string,
    path: CaseResult["path"],
  ): void => {
    record({
      id,
      criterion,
      title,
      expected,
      observed: `eth_call: ${observed}`,
      outcome: observed.startsWith(expected) ? "pass" : "FAIL",
      path,
    });
  };

  /** Live admin transaction from a role keystore. */
  const admin = async (
    id: string,
    criterion: string,
    role: "registrar" | "guardian",
    target: Address,
    title: string,
    args: string[],
  ): Promise<TransactionReceipt> => {
    const name = cfg.keystores?.[role];
    if (!name) throw new Error(`keystores.${role} required`);
    const sent = JSON.parse(
      cast(["send", target, ...args, "--rpc-url", rpcUrl, ...keystoreOf(name), "--json"]),
    ) as { transactionHash: Hex };
    const receipt = await client.waitForTransactionReceipt({ hash: sent.transactionHash });
    record({
      id,
      criterion,
      title: `${role} ${title}`,
      expected: "status 1",
      observed: `status ${receipt.status === "success" ? "1" : "0"}, from ${receipt.from}`,
      outcome:
        receipt.status === "success" && getAddress(receipt.from) === roles[role] ? "pass" : "FAIL",
      tx: sent.transactionHash,
      path: "admin",
    });
    if (receipt.status !== "success") throw new Error(`${id}: ${sent.transactionHash} reverted`);
    return receipt;
  };

  /** Submit a held proof from the submitter keystore; returns its proof hash. */
  const submitLive = async (
    id: string,
    criterion: string,
    title: string,
    held: Held,
  ): Promise<Hex | undefined> => {
    const from = needSubmitter();
    const pre = await callAs(
      client,
      oracle,
      ORACLE_ABI,
      "submitCompliance",
      submitArgs(held),
      from,
    );
    if (pre !== "success") {
      record({
        id,
        criterion,
        title,
        expected: "accepted",
        observed: `eth_call: ${pre}`,
        outcome: "FAIL",
        path: held.path,
      });
      return undefined;
    }
    const sent = JSON.parse(
      cast([
        "send",
        oracle,
        "submitCompliance(uint8,uint8,bytes,bytes,bytes32)",
        String(held.jurisdictionId),
        String(held.proofType),
        held.proof,
        held.publicInputs,
        held.providerSetHash,
        "--rpc-url",
        rpcUrl,
        ...keystoreOf(cfg.keystores?.submitter as string),
        "--json",
      ]),
    ) as { transactionHash: Hex };
    const receipt = await client.waitForTransactionReceipt({ hash: sent.transactionHash });
    const proofHash = receipt.status === "success" ? proofHashOf(receipt) : undefined;
    const valid = proofHash
      ? await eventually(
          () => oracleRead<boolean>("isAttestationValid", [proofHash]),
          (v) => v,
        )
      : false;
    record({
      id,
      criterion,
      title,
      expected: "accepted, attestation valid",
      observed: `status ${receipt.status}, isAttestationValid ${String(valid)}`,
      outcome: receipt.status === "success" && valid ? "pass" : "FAIL",
      tx: sent.transactionHash,
      path: held.path,
    });
    return proofHash;
  };

  /** Submit on a fork as `from` (impersonated); returns the proof hash. */
  const submitFork = async (fork: Fork, from: Address, held: Held): Promise<Hex> => {
    const receipt = await fork.send(
      from,
      oracle,
      encodeFunctionData({
        abi: ORACLE_ABI,
        functionName: "submitCompliance",
        args: submitArgs(held),
      }),
    );
    return proofHashOf(receipt);
  };

  /** Admin call on a fork from an impersonated role holder; recorded. */
  const forkAdmin = async (
    fork: Fork,
    id: string,
    criterion: string,
    role: keyof typeof roles,
    target: Address,
    functionName: string,
    args: unknown[],
  ): Promise<void> => {
    const abi = target === router ? ROUTER_ABI : ORACLE_ABI;
    const receipt = await fork.send(
      roles[role],
      target,
      encodeFunctionData({ abi, functionName, args }),
    );
    record({
      id,
      criterion,
      title: `fork: ${role} ${target === router ? "router" : "Oracle"}.${functionName}(${args.map(String).join(", ")})`,
      expected: "status 1",
      observed: `status ${receipt.status}`,
      outcome: receipt.status === "success" ? "pass" : "FAIL",
      path: "anvil fork",
    });
  };

  // Proving (live sections only).
  const loader = new NodeCircuitLoader(REPO_ROOT);
  let prover: ERC8262Prover | undefined;
  let bbApi: Barretenberg | undefined;
  const getProver = (): ERC8262Prover => (prover ??= new ERC8262Prover(loader));
  const getBundler = (): ProofBundler => new ProofBundler(getProver(), deployment);

  /** 0x01 (unsigned, EU, provider 1 alone): needs no daemon, so pause/stale/rollback use it. */
  const prove01 = async (subject: Address, timestamp: bigint): Promise<Held> => {
    const result = await getProver().proveCompliance({
      score: SIGNALS[0] as number,
      jurisdictionId: EU,
      providerSetHash: SINGLE_SET_HASH,
      configHash: configHash0,
      timestamp: timestamp.toString(),
      submitter: subject,
    });
    return {
      proofType: PROOF_TYPES.COMPLIANCE,
      jurisdictionId: EU,
      proof: result.proofHex,
      publicInputs: result.publicInputsHex,
      providerSetHash: SINGLE_SET_HASH,
      timestamp,
      path: "prover",
    };
  };

  /** 0x07 (EU) over `name`'s daemon signature, raw witness (works for keys outside the record). */
  const prove07 = async (
    name: string,
    subject: Address,
  ): Promise<{ held: Held; signerHash: Hex }> => {
    const signer = cfg.signers?.[name];
    if (!signer) throw new Error(`signers.${name} required`);
    const timestamp = await chainNow();
    const signed = await callDaemon(name, signer, "/sign", {
      proofType: 7,
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
      providerSetHash: SINGLE_SET_HASH,
      signals: SIGNALS,
      weights: WEIGHTS,
      timestamp: timestamp.toString(),
      submitter: subject,
    });
    const inputs = buildComplianceSignedInputs({
      signals: [SIGNALS[0] as number],
      weights: [WEIGHTS[0] as number],
      providerIds: ["1"],
      jurisdictionId: EU,
      providerSetHash: SINGLE_SET_HASH,
      configHash: configHash0,
      timestamp: timestamp.toString(),
      submitter: subject,
      signedBundle: {
        signature: hexToBytes(signed.signature),
        pubkeyX: hexToBytes(signed.pubkeyX),
        pubkeyY: hexToBytes(signed.pubkeyY),
        signerPubkeyHash: hexToBytes(signed.signerPubkeyHash),
      },
      chainId: signer.chainId,
      oracleAddress: signer.oracle,
    });
    const circuit = await loader.load("compliance_signed");
    bbApi ??= await Barretenberg.new();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const { witness } = await new Noir(circuit as any).execute(inputs as any);
    const data = await new UltraHonkBackend(circuit.bytecode, bbApi).generateProof(witness, {
      verifierTarget: "evm",
    });
    return {
      held: {
        proofType: PROOF_TYPES.COMPLIANCE_SIGNED,
        jurisdictionId: EU,
        proof: toHex(data.proof),
        publicInputs: concat(data.publicInputs.map((w) => pad(w as Hex, { size: 32 }))),
        providerSetHash: SINGLE_SET_HASH,
        timestamp,
        path: "raw witness",
      },
      signerHash: signed.signerPubkeyHash.toLowerCase() as Hex,
    };
  };

  const prove04 = async (credential: IssuedCredential, timestamp: bigint): Promise<Held> => {
    const bundle = await getBundler().attestation({
      credential,
      jurisdictionId: EU,
      currentTimestamp: Number(timestamp),
    });
    return {
      proofType: PROOF_TYPES.ATTESTATION,
      jurisdictionId: EU,
      proof: bundle.proof,
      publicInputs: bundle.publicInputs,
      providerSetHash: BYTES32_ZERO,
      timestamp,
      path: "ProofBundler",
    };
  };

  // Credential root publications on the Oracle under test.
  interface Publication {
    providerId: bigint;
    root: Hex;
    registeredAt: bigint;
    tx: Hex;
    blockNumber: bigint;
  }
  // Public RPCs cap eth_getLogs ranges (sepolia.base.org: 200 blocks); shrink to the cap.
  let logChunk = LOG_CHUNK;
  const publications = async (
    fromBlock: bigint,
    root?: Hex,
    toBlock?: bigint,
  ): Promise<Publication[]> => {
    const head = toBlock ?? (await client.getBlockNumber());
    const found: Publication[] = [];
    for (let start = fromBlock; start <= head; ) {
      const end = start + logChunk - 1n < head ? start + logChunk - 1n : head;
      let logs;
      try {
        logs = await client.getLogs({
          address: oracle,
          event: ROOT_PUBLISHED,
          args: root ? { root } : undefined,
          fromBlock: start,
          toBlock: end,
        });
      } catch (err) {
        const text = err instanceof Error ? err.message : String(err);
        const cap = /limited to a (\d+) range/.exec(text)?.[1];
        if (!/range/i.test(text) || logChunk === 1n) throw err;
        logChunk = cap ? BigInt(cap) : logChunk / 2n;
        continue;
      }
      for (const l of logs) {
        found.push({
          providerId: l.args.providerId as bigint,
          root: l.args.root as Hex,
          registeredAt: l.args.registeredAt as bigint,
          tx: l.transactionHash as Hex,
          blockNumber: l.blockNumber as bigint,
        });
      }
      start = end + 1n;
    }
    return found;
  };

  /** The publication of `root`, found from its registeredAt (binary search on block time). */
  const publicationOf = async (root: Hex): Promise<Publication> => {
    const { registeredAt } = await oracleRead<{ registeredAt: bigint }>("getCredentialRoot", [
      root,
    ]);
    let lo = DEPLOY_BLOCK[HOME] as bigint;
    let hi = await client.getBlockNumber();
    while (lo < hi) {
      const mid = (lo + hi) / 2n;
      if ((await client.getBlock({ blockNumber: mid })).timestamp < registeredAt) lo = mid + 1n;
      else hi = mid;
    }
    const [pub] = await publications(lo, root, lo + logChunk - 1n);
    if (!pub) throw new Error(`no CredentialRootPublished for ${root} from block ${lo.toString()}`);
    return pub;
  };

  /** `eth_call` a publication transaction again from its sender. */
  const replayPublication = async (
    pub: Publication,
  ): Promise<{ observed: string; window: [bigint, bigint]; from: Address }> => {
    const tx = await client.getTransaction({ hash: pub.tx });
    if (!tx.to || getAddress(tx.to) !== oracle)
      throw new Error(`${pub.tx} is not a direct call to the Oracle`);
    const decoded = decodeFunctionData({ abi: ORACLE_ABI, data: tx.input });
    if (decoded.functionName !== "publishCredentialRoot")
      throw new Error(`${pub.tx} is ${decoded.functionName}`);
    const args = decoded.args as readonly unknown[];
    const observed = await callAs(
      client,
      oracle,
      ORACLE_ABI,
      "publishCredentialRoot",
      [...args],
      getAddress(tx.from),
    );
    return { observed, window: [args[3] as bigint, args[4] as bigint], from: getAddress(tx.from) };
  };

  // Issuer client (the widget wire format, signed by the submitter keystore).
  interface HttpResult {
    status: number;
    body: string;
    json: Record<string, unknown> | undefined;
    retryAfter: string | null;
  }
  const issuerOrigin = cfg.issuer ? new URL(cfg.issuer).origin : "";
  const httpCall = async (
    method: "GET" | "POST",
    path: string,
    body?: unknown,
  ): Promise<HttpResult> => {
    try {
      const response = await fetch(new URL(path, issuerOrigin), {
        method,
        headers: body === undefined ? undefined : { "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const text = await response.text();
      let json: Record<string, unknown> | undefined;
      try {
        json = JSON.parse(text) as Record<string, unknown>;
      } catch {
        json = undefined;
      }
      return {
        status: response.status,
        body: text,
        json,
        retryAfter: response.headers.get("retry-after"),
      };
    } catch (err) {
      return {
        status: 0,
        body: err instanceof Error ? err.message : String(err),
        json: undefined,
        retryAfter: null,
      };
    }
  };
  const httpSummary = (r: HttpResult): string =>
    r.status === 0
      ? `no answer (${r.body.slice(0, 120)})`
      : `${String(r.status)} ${String(r.json?.code ?? "")}`.trim();
  const signedRequest = async (
    kind: "credential" | "signals",
    opts: { jurisdictionId?: number; issuedAt?: bigint } = {},
  ): Promise<Record<string, unknown>> => {
    const holder = needSubmitter();
    const issuedAt = opts.issuedAt ?? (await chainNow());
    const nonce = toHex(randomBytes(32));
    const request: Record<string, unknown> = {
      issuer: issuerOrigin,
      chainId: HOME,
      oracle,
      holder,
      ...(kind === "signals" ? { jurisdictionId: opts.jurisdictionId ?? EU } : {}),
      nonce,
      issuedAt: Number(issuedAt),
    };
    const message = [
      kind === "credential" ? "Xochi credential request" : "Xochi compliance signals request",
      `Issuer: ${issuerOrigin}`,
      `Chain: ${String(HOME)}`,
      `Oracle: ${oracle}`,
      `Holder: ${holder}`,
      ...(kind === "signals" ? [`Jurisdiction: ${String(opts.jurisdictionId ?? EU)}`] : []),
      `Nonce: ${nonce}`,
      `Issued at: ${String(issuedAt)}`,
    ].join("\n");
    const signature = cast([
      "wallet",
      "sign",
      ...keystoreOf(cfg.keystores?.submitter as string),
      message,
    ]);
    return { ...request, signature };
  };
  const toCredential = (json: Record<string, unknown>): IssuedCredential => {
    const issued = json as {
      providerId: string;
      submitter: string;
      credentialType: number;
      credentialAttribute: string;
      expiryTimestamp: string;
      credentialRoot: Hex;
      merkleIndex: string;
      merklePath: Hex[];
    };
    return {
      providerId: BigInt(issued.providerId),
      submitter: getAddress(issued.submitter),
      credentialType: issued.credentialType,
      credentialAttribute: BigInt(issued.credentialAttribute),
      expiryTimestamp: BigInt(issued.expiryTimestamp),
      credentialRoot: issued.credentialRoot,
      merkleIndex: BigInt(issued.merkleIndex),
      merklePath: issued.merklePath,
    };
  };
  /** Request a credential; the issuer publishes a new root. Throws unless 200. */
  const issue = async (): Promise<{
    credential: IssuedCredential;
    request: Record<string, unknown>;
  }> => {
    const request = await signedRequest("credential");
    const r = await httpCall("POST", "/credentials", request);
    if (r.status !== 200 || !r.json)
      throw new Error(`issuer /credentials: ${httpSummary(r)} ${r.body.slice(0, 200)}`);
    const credential = toCredential(r.json);
    // The issuer may use another RPC than this run; wait until the root reads back.
    await eventually(
      () => oracleRead<boolean>("isValidCredentialRoot", [credential.credentialRoot]),
      (v) => v,
    );
    return { credential, request };
  };
  const healthz = (): Promise<HttpResult> => httpCall("GET", "/healthz");
  const slotsOf = (r: HttpResult): string =>
    ((r.json?.slots as { providerId: string }[] | undefined) ?? [])
      .map((s) => s.providerId)
      .join(",");

  // ======================================================================================
  // X. Preflight (reads; also the dry run)
  // ======================================================================================

  const recordedVerifier = await oracleRead<Address>("verifier");
  check(
    "X1",
    "record",
    "Oracle.verifier() is the recorded router",
    router,
    getAddress(recordedVerifier),
  );
  {
    const roleIds = {
      GUARDIAN: await oracleRead<Hex>("GUARDIAN_ROLE"),
      REGISTRAR: await oracleRead<Hex>("REGISTRAR_ROLE"),
      CONFIG: await oracleRead<Hex>("CONFIG_ROLE"),
    };
    check(
      "X2a",
      "roles",
      "Oracle.owner() and router.owner() are the recorded owner",
      `${roles.owner} ${roles.owner}`,
      `${getAddress(await oracleRead<Address>("owner"))} ${getAddress(await routerRead<Address>("owner"))}`,
    );
    const held = async (
      target: "Oracle" | "router",
      role: keyof typeof roleIds,
      who: Address,
    ): Promise<string> =>
      String(
        target === "Oracle"
          ? await oracleRead<boolean>("hasRole", [roleIds[role], who])
          : await routerRead<boolean>("hasRole", [roleIds[role], who]),
      );
    check(
      "X2b",
      "roles",
      `GUARDIAN ${roles.guardian} on Oracle and router`,
      "true true",
      `${await held("Oracle", "GUARDIAN", roles.guardian)} ${await held("router", "GUARDIAN", roles.guardian)}`,
    );
    check(
      "X2c",
      "roles",
      `CONFIG ${roles.config} on Oracle and router`,
      "true true",
      `${await held("Oracle", "CONFIG", roles.config)} ${await held("router", "CONFIG", roles.config)}`,
    );
    check(
      "X2d",
      "roles",
      `REGISTRAR ${roles.registrar} on the Oracle`,
      "true",
      await held("Oracle", "REGISTRAR", roles.registrar),
    );
  }
  {
    const paused: string[] = [];
    if (await oracleRead<boolean>("paused")) paused.push("Oracle");
    if (await routerRead<boolean>("paused")) paused.push("router");
    for (let t = 1; t <= 9; t += 1) {
      if (await oracleRead<boolean>("isProofTypePaused", [t]))
        paused.push(`Oracle type ${String(t)}`);
      if (await routerRead<boolean>("isProofTypePaused", [t]))
        paused.push(`router type ${String(t)}`);
    }
    check(
      "X3",
      "pause",
      "pause flags (global and types 1-9, Oracle and router)",
      "none",
      paused.length ? paused.join(", ") : "none",
    );
  }
  {
    const recorded = deployment.contracts.proofTypeVerifiers;
    const typeNames = Object.entries(PROOF_TYPES) as [keyof typeof recorded, number][];
    const issues: string[] = [];
    const versions: string[] = [];
    for (const [name, t] of typeNames) {
      const current = getAddress(await routerRead<Address>("getVerifier", [t]));
      const version = await routerRead<bigint>("getVerifierVersion", [t]);
      const [pending] = await routerRead<[Address, bigint, Hex]>("getPendingVerifier", [t]);
      versions.push(`${String(t)}:v${version.toString()}`);
      if (getAddress(recorded[name]) !== current)
        issues.push(`${name} current ${current} not recorded`);
      if (pending !== zeroAddress) issues.push(`${name} proposal pending (${pending})`);
      for (let v = 1n; v <= version; v += 1n)
        if (await routerRead<boolean>("isVersionRevoked", [t, v]))
          issues.push(`${name} v${v.toString()} revoked`);
    }
    check(
      "X4",
      "verifiers",
      `router verifiers = record, none pending or revoked (${versions.join(" ")})`,
      "ok",
      issues.length ? issues.join("; ") : "ok",
    );
  }
  {
    const issues: string[] = [];
    const cur = await oracleRead<Hex>("providerConfigHash");
    if (cur !== configHash0) issues.push(`providerConfigHash ${cur}`);
    for (const { hash } of deployment.providerConfig.providerSetHashes ?? []) {
      if (!(await oracleRead<boolean>("isValidProviderSetHash", [configHash0, hash])))
        issues.push(`set ${hash} unbound`);
    }
    for (const p of deployment.providers) {
      const sp = await oracleRead<bigint>("signerProvider", [p.signerPubkeyHash]);
      if (sp !== BigInt(p.id)) issues.push(`provider ${String(p.id)} signer -> ${sp.toString()}`);
      const cs = getAddress(await oracleRead<Address>("getCredentialSigner", [BigInt(p.id)]));
      if (cs !== getAddress(p.credentialSigner))
        issues.push(`provider ${String(p.id)} credential signer ${cs}`);
      const pub = getAddress(await oracleRead<Address>("getProviderPublisher", [BigInt(p.id)]));
      if (pub !== getAddress(p.publisher)) issues.push(`provider ${String(p.id)} publisher ${pub}`);
    }
    check(
      "X5",
      "registry",
      "config, provider sets, signer keys, credential signers, publishers = record",
      "ok",
      issues.length ? issues.join("; ") : "ok",
    );
  }
  check(
    "X6",
    "constants",
    "MAX_PROOF_AGE CREDENTIAL_ROOT_TTL attestationTTL VERIFIER_TIMELOCK REVOCATION_TIMELOCK",
    `${MAX_PROOF_AGE.toString()} ${CREDENTIAL_ROOT_TTL.toString()} ${ATTESTATION_TTL.toString()} ${VERIFIER_TIMELOCK.toString()} ${REVOCATION_TIMELOCK.toString()}`,
    [
      await oracleRead<bigint>("MAX_PROOF_AGE"),
      await oracleRead<bigint>("CREDENTIAL_ROOT_TTL"),
      await oracleRead<bigint>("attestationTTL"),
      await routerRead<bigint>("VERIFIER_TIMELOCK"),
      await routerRead<bigint>("REVOCATION_TIMELOCK"),
    ]
      .map(String)
      .join(" "),
  );
  {
    // Each drill's admin call, `eth_call`ed from its holder: proves the role, sends nothing.
    const p1Signer = getAddress(provider1.credentialSigner);
    const p1Publisher = getAddress(provider1.publisher);
    const v1 = getAddress(await routerRead<Address>("getVerifier", [1]));
    const v1Version = await routerRead<bigint>("getVerifierVersion", [1]);
    const v1Code = await client.getCode({ address: v1 });
    if (!v1Code) throw new Error(`no code at the 0x01 verifier ${v1}`);
    const sims: [string, string, Address, Address, Abi, string, unknown[], string][] = [
      [
        "X7a",
        "GUARDIAN Oracle.pause()",
        oracle,
        roles.guardian,
        ORACLE_ABI,
        "pause",
        [],
        "success",
      ],
      [
        "X7b",
        "GUARDIAN Oracle.pauseProofType(1)",
        oracle,
        roles.guardian,
        ORACLE_ABI,
        "pauseProofType",
        [1],
        "success",
      ],
      [
        "X7c",
        "GUARDIAN router.pause()",
        router,
        roles.guardian,
        ROUTER_ABI,
        "pause",
        [],
        "success",
      ],
      [
        "X7d",
        "GUARDIAN router.pauseProofType(1)",
        router,
        roles.guardian,
        ROUTER_ABI,
        "pauseProofType",
        [1],
        "success",
      ],
      [
        "X7e",
        `GUARDIAN router.revokeVerifierVersion(1, ${v1Version.toString()}): the current version`,
        router,
        roles.guardian,
        ROUTER_ABI,
        "revokeVerifierVersion",
        [1, v1Version],
        "CannotRevokeCurrentVersion(1)",
      ],
      [
        "X7f",
        "REGISTRAR setCredentialSigner(1, current)",
        oracle,
        roles.registrar,
        ORACLE_ABI,
        "setCredentialSigner",
        [1n, p1Signer],
        "success",
      ],
      [
        "X7g",
        "REGISTRAR setProviderPublisher(1, current)",
        oracle,
        roles.registrar,
        ORACLE_ABI,
        "setProviderPublisher",
        [1n, p1Publisher],
        "success",
      ],
      [
        "X7h",
        "REGISTRAR registerSignerPubkeyHash(provider 1's key, 1)",
        oracle,
        roles.registrar,
        ORACLE_ABI,
        "registerSignerPubkeyHash",
        [provider1.signerPubkeyHash, 1n],
        "AlreadyRegistered()",
      ],
      [
        "X7i",
        "CONFIG updateAttestationTTL(24 h)",
        oracle,
        roles.config,
        ORACLE_ABI,
        "updateAttestationTTL",
        [ATTESTATION_TTL],
        "success",
      ],
      [
        "X7j",
        "CONFIG router.proposeVerifier(1, current, its codehash)",
        router,
        roles.config,
        ROUTER_ABI,
        "proposeVerifier",
        [1, v1, keccak256(v1Code)],
        "success",
      ],
      [
        "X7k",
        "REGISTRAR Oracle.pause() (wrong role)",
        oracle,
        roles.registrar,
        ORACLE_ABI,
        "pause",
        [],
        "NotRole(",
      ],
    ];
    for (const [id, title, target, from, abi, fn, args, expected] of sims) {
      checkCall(
        id,
        "role readiness",
        title,
        expected,
        await callAs(client, target, abi, fn, args, from),
        "read",
      );
    }
    const balances: string[] = [];
    let unfunded = false;
    for (const role of ["guardian", "registrar", "config"] as const) {
      const wei = await client.getBalance({ address: roles[role] });
      balances.push(`${role} ${wei.toString()}`);
      if (role !== "config" && wei === 0n) unfunded = true;
    }
    record({
      id: "X8",
      criterion: "role readiness",
      title: "GUARDIAN and REGISTRAR hold gas for the live drills (CONFIG acts only on forks)",
      expected: "guardian > 0, registrar > 0",
      observed: `wei: ${balances.join(", ")}`,
      outcome: unfunded ? "FAIL" : "pass",
      path: "read",
    });
  }

  // ======================================================================================
  // S. Stale proof
  // ======================================================================================

  if (section("S")) {
    const q28 = JSON.parse(
      readFileSync(resolve(REPO_ROOT, Q28_RESULTS[HOME] as string), "utf8"),
    ) as {
      holder: Address;
      heldProof: { proof: Hex; publicInputs: Hex; liveExpiryCheckAfter: string; expected: string };
      credentialRoot: Hex;
      revokedRoot: Hex;
      results: { id: string; tx?: Hex }[];
    };
    const pinned = await client.getBlock({ blockTag: "latest" });
    const now = pinned.timestamp;
    // S1: a real 0x04 proof made on 2026-12-07: stale now, its root expired after 48 h.
    {
      const after = BigInt(q28.heldProof.liveExpiryCheckAfter);
      const expected = now >= after ? q28.heldProof.expected : "ProofTimestampStale(";
      const observed = await callAs(
        client,
        oracle,
        ORACLE_ABI,
        "submitCompliance",
        [
          EU,
          PROOF_TYPES.ATTESTATION,
          q28.heldProof.proof,
          q28.heldProof.publicInputs,
          BYTES32_ZERO,
        ],
        q28.holder,
        pinned.number,
      );
      checkCall(
        "S1",
        "stale proof",
        `28-v4 held 0x04 proof from ${q28.holder} at block ${pinned.number.toString()} (root expiry check after ${after.toString()})`,
        expected,
        observed,
        "read",
      );
    }
    // S2: 28-v4 K1's attestation: live until expiresAt, then invalid but not revoked.
    {
      const k1 = q28.results.find((r) => r.id === "K1")?.tx;
      if (!k1) throw new Error(`${Q28_RESULTS[HOME] as string}: no K1 tx`);
      const receipt = await client.getTransactionReceipt({ hash: k1 });
      const proofHash = proofHashOf(receipt);
      const att = await oracleRead<{ expiresAt: bigint }>(
        "getHistoricalProof",
        [proofHash],
        pinned.number,
      );
      const valid = await oracleRead<boolean>("isAttestationValid", [proofHash], pinned.number);
      const revoked = await oracleRead<boolean>("isAttestationRevoked", [proofHash], pinned.number);
      check(
        "S2",
        "expired attestation",
        `28-v4 K1 attestation ${proofHash} (expiresAt ${att.expiresAt.toString()}, block time ${now.toString()}): isAttestationValid, isAttestationRevoked`,
        `${String(now <= att.expiresAt)} false`,
        `${String(valid)} ${String(revoked)}`,
      );
    }
    // S3: 28-v4's roots A (unrevoked) and B (revoked): valid only while unrevoked and inside 48 h.
    {
      const reads: string[] = [];
      const wants: string[] = [];
      for (const root of [q28.credentialRoot, q28.revokedRoot]) {
        const info = await oracleRead<{ revoked: boolean; registeredAt: bigint }>(
          "getCredentialRoot",
          [root],
          pinned.number,
        );
        wants.push(String(!info.revoked && now <= info.registeredAt + CREDENTIAL_ROOT_TTL));
        reads.push(
          String(await oracleRead<boolean>("isValidCredentialRoot", [root], pinned.number)),
        );
      }
      check(
        "S3",
        "expired credential root",
        `isValidCredentialRoot of 28-v4 root A ${q28.credentialRoot} (expires 48 h after registeredAt) and revoked root B ${q28.revokedRoot}, block time ${now.toString()}`,
        wants.join(" "),
        reads.join(" "),
      );
    }
    if (!DRY) {
      // A throwaway subject: eth_call and impersonated fork sends need no key.
      const subject = privateKeyToAccount(generatePrivateKey()).address;
      const stale = await prove01(subject, (await chainNow()) - MAX_PROOF_AGE - 60n);
      checkCall(
        "S4",
        "stale proof",
        "0x01 proof dated MAX_PROOF_AGE + 60 s before the head",
        "ProofTimestampStale(",
        await callAs(client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(stale), subject),
        "prover",
      );
      const fork = await openFork(rpcUrl, await client.getBlockNumber());
      try {
        const t0 = await fork.now();
        const first = await prove01(subject, t0);
        const held = await prove01(subject, t0);
        checkCall(
          "S5",
          "stale proof",
          "fork: fresh held 0x01 proof (control)",
          "success",
          await callAs(
            fork.client,
            oracle,
            ORACLE_ABI,
            "submitCompliance",
            submitArgs(held),
            subject,
          ),
          "anvil fork",
        );
        const hash = await submitFork(fork, subject, first);
        const t1 = await fork.warp(MAX_PROOF_AGE + 1n);
        checkCall(
          "S6",
          "stale proof",
          `fork: the held proof delivered MAX_PROOF_AGE + 1 s later (block time ${t1.toString()})`,
          "ProofTimestampStale(",
          await callAs(
            fork.client,
            oracle,
            ORACLE_ABI,
            "submitCompliance",
            submitArgs(held),
            subject,
          ),
          "anvil fork",
        );
        const before = await read<boolean>(fork.client, oracle, ORACLE_ABI, "isAttestationValid", [
          hash,
        ]);
        const att = await read<{ expiresAt: bigint }>(
          fork.client,
          oracle,
          ORACLE_ABI,
          "getHistoricalProof",
          [hash],
        );
        await fork.warp(att.expiresAt - (await fork.now()) + 1n);
        const [slot] = await read<[boolean, unknown]>(
          fork.client,
          oracle,
          ORACLE_ABI,
          "checkCompliance",
          [subject, EU],
        );
        check(
          "S7",
          "expired attestation",
          "fork: attestation submitted at t0, then the clock moved past expiresAt: isAttestationValid before, after; isAttestationRevoked; checkCompliance(subject, EU)",
          "true false false false",
          `${String(before)} ${String(await read<boolean>(fork.client, oracle, ORACLE_ABI, "isAttestationValid", [hash]))} ${String(await read<boolean>(fork.client, oracle, ORACLE_ABI, "isAttestationRevoked", [hash]))} ${String(slot)}`,
          "anvil fork",
        );
      } finally {
        fork.stop();
      }
    }
  }

  // ======================================================================================
  // P. Pause (GUARDIAN, live)
  // ======================================================================================

  if (section("P") && !DRY) {
    const from = needSubmitter();
    const pausedState = async (): Promise<string> =>
      [
        await oracleRead<boolean>("paused"),
        await oracleRead<boolean>("isProofTypePaused", [1]),
        await routerRead<boolean>("paused"),
        await routerRead<boolean>("isProofTypePaused", [1]),
      ]
        .map(String)
        .join(" ");
    if ((await pausedState()) !== "false false false false")
      throw new Error("P: something is already paused; unpause before the drill");
    const a = await prove01(from, await chainNow());
    const hashA = await submitLive("P1", "setup", "0x01 attestation A before any pause", a);
    if (!hashA) throw new Error("P1 failed");
    const b = await prove01(from, await chainNow());
    const callB = (): Promise<string> =>
      callAs(client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(b), from);
    const expectB = async (id: string, title: string, expected: string): Promise<void> => {
      const observed = await eventually(callB, (o) => o.startsWith(expected));
      checkCall(id, "pause", title, expected, observed, "prover");
    };
    const readsStayCorrect = async (id: string, routerPaused: boolean): Promise<void> => {
      const [slot, att] = await oracleRead<[boolean, { proofHash: Hex }]>("checkCompliance", [
        from,
        EU,
      ]);
      const valid = await oracleRead<boolean>("isAttestationValid", [hashA]);
      let verify: string;
      try {
        verify = String(await routerRead<boolean>("verifyProof", [1, b.proof, b.publicInputs]));
      } catch (err) {
        verify = decodeRevert(err);
      }
      check(
        id,
        "reads during pause",
        "checkCompliance(submitter, EU) valid and holds A; isAttestationValid(A); router.verifyProof(B)",
        `true ${hashA} true ${routerPaused ? "ContractPaused()" : "true"}`,
        `${String(slot)} ${att.proofHash} ${String(valid)} ${verify}`,
      );
    };
    let restoreNeeded = true;
    try {
      await expectB("P2", "held proof B before the drill (control)", "success");
      await admin("P3", "pause", "guardian", oracle, "Oracle.pause()", ["pause()"]);
      await expectB("P4", "B while the Oracle is paused", "ContractPaused()");
      checkCall(
        "P5",
        "pause",
        "submitComplianceBatch([B]) while the Oracle is paused",
        "ContractPaused()",
        await callAs(
          client,
          oracle,
          ORACLE_ABI,
          "submitComplianceBatch",
          [EU, [b.proofType], [b.proof], [b.publicInputs], [b.providerSetHash]],
          from,
        ),
        "prover",
      );
      await readsStayCorrect("P6", false);
      await admin("P7", "pause", "guardian", oracle, "Oracle.unpause()", ["unpause()"]);
      await expectB("P8", "B after Oracle.unpause()", "success");
      await admin("P9", "pause", "guardian", oracle, "Oracle.pauseProofType(1)", [
        "pauseProofType(uint8)",
        "1",
      ]);
      await expectB("P10", "B while the Oracle pauses type 1", "ProofTypePaused(1)");
      // Another type passes the pause gate and fails later on its (empty) inputs.
      checkCall(
        "P11",
        "pause",
        "0x02 with empty inputs while type 1 is paused: refused by input validation, not the pause",
        "InvalidPublicInputLength(2,",
        await callAs(
          client,
          oracle,
          ORACLE_ABI,
          "submitCompliance",
          [EU, PROOF_TYPES.RISK_SCORE, "0x", "0x", BYTES32_ZERO],
          from,
        ),
        "crafted",
      );
      await readsStayCorrect("P12", false);
      await admin("P13", "pause", "guardian", oracle, "Oracle.unpauseProofType(1)", [
        "unpauseProofType(uint8)",
        "1",
      ]);
      await expectB("P14", "B after Oracle.unpauseProofType(1)", "success");
      await admin("P15", "pause", "guardian", router, "router.pause()", ["pause()"]);
      await expectB(
        "P16",
        "B while the router is paused (resolveVerifier refuses)",
        "ContractPaused()",
      );
      await readsStayCorrect("P17", true);
      await admin("P18", "pause", "guardian", router, "router.unpause()", ["unpause()"]);
      await expectB("P19", "B after router.unpause()", "success");
      await admin("P20", "pause", "guardian", router, "router.pauseProofType(1)", [
        "pauseProofType(uint8)",
        "1",
      ]);
      await expectB("P21", "B while the router pauses type 1", "ProofTypePaused(1)");
      await admin("P22", "pause", "guardian", router, "router.unpauseProofType(1)", [
        "unpauseProofType(uint8)",
        "1",
      ]);
      await expectB("P23", "B after router.unpauseProofType(1)", "success");
      checkCall(
        "P24",
        "pause",
        "Oracle.pause() from the submitter (no role)",
        "NotRole(",
        await callAs(client, oracle, ORACLE_ABI, "pause", [], from),
        "crafted",
      );
      await submitLive("P25", "pause", "B submitted after every pause is lifted", b);
      restoreNeeded = false;
    } finally {
      if (restoreNeeded) {
        if (await oracleRead<boolean>("paused"))
          await admin("P90", "restore", "guardian", oracle, "Oracle.unpause()", ["unpause()"]);
        if (await oracleRead<boolean>("isProofTypePaused", [1]))
          await admin("P91", "restore", "guardian", oracle, "Oracle.unpauseProofType(1)", [
            "unpauseProofType(uint8)",
            "1",
          ]);
        if (await routerRead<boolean>("paused"))
          await admin("P92", "restore", "guardian", router, "router.unpause()", ["unpause()"]);
        if (await routerRead<boolean>("isProofTypePaused", [1]))
          await admin("P93", "restore", "guardian", router, "router.unpauseProofType(1)", [
            "unpauseProofType(uint8)",
            "1",
          ]);
      }
      check(
        "P99",
        "restore",
        "paused: Oracle, Oracle type 1, router, router type 1",
        "false false false false",
        await eventually(pausedState, (s) => s === "false false false false"),
      );
    }
  }

  // ======================================================================================
  // K. Signer key rotation through an overlap (REGISTRAR, GUARDIAN; daemons p2, p2new)
  // ======================================================================================

  if (section("K") && !DRY) {
    const from = needSubmitter();
    const p2 = deployment.providers.find((p) => p.id === 2);
    if (!p2) throw new Error("deployment has no provider 2");
    const oldHash = p2.signerPubkeyHash.toLowerCase() as Hex;
    const providerOf = (hash: Hex): Promise<bigint> => oracleRead<bigint>("signerProvider", [hash]);
    if ((await providerOf(oldHash)) !== 2n)
      throw new Error(`provider 2's key ${oldHash} is not registered to 2`);
    // The daemons report their keys: p2 must be the recorded key, p2new an unregistered one.
    // Four proofs, stamped in the order they are submitted (the EU slot ratchets on them).
    const old1 = await prove07("p2", from);
    if (old1.signerHash !== oldHash)
      throw new Error(`p2 daemon key ${old1.signerHash} is not provider 2's ${oldHash}`);
    const new0 = await prove07("p2new", from);
    const newHash = new0.signerHash;
    if (newHash === oldHash) throw new Error("p2new signs with provider 2's registered key");
    if ((await providerOf(newHash)) !== 0n)
      throw new Error(`p2new ${newHash} is already registered; revoke it first`);
    const settled = (hash: Hex, want: bigint): Promise<bigint> =>
      eventually(
        () => providerOf(hash),
        (v) => v === want,
      );
    const callHeld = (held: Held): Promise<string> =>
      callAs(client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held), from);
    try {
      checkCall(
        "K1",
        "rotation",
        `0x07 by p2new ${newHash} before registration`,
        `InvalidSignerPubkeyHash(${newHash})`,
        await callHeld(new0.held),
        "raw witness",
      );
      await admin(
        "K2",
        "rotation",
        "registrar",
        oracle,
        `registerSignerPubkeyHash(p2new ${newHash}, 2)`,
        ["registerSignerPubkeyHash(bytes32,uint256)", newHash, "2"],
      );
      check(
        "K3",
        "rotation",
        "signerProvider(p2new) after registration",
        "2",
        (await settled(newHash, 2n)).toString(),
      );
      // Overlap: both keys sign for provider 2. The old key's attestation is minted now.
      const oldAtt = await submitLive(
        "K4",
        "rotation",
        "0x07 by the old key during the overlap",
        old1.held,
      );
      const heldNew = (await prove07("p2new", from)).held;
      const heldOld = (await prove07("p2", from)).held;
      checkCall(
        "K5",
        "rotation",
        "0x07 by p2new during the overlap",
        "success",
        await eventually(
          () => callHeld(heldNew),
          (o) => o === "success",
        ),
        "raw witness",
      );
      await admin("K6", "rotation", "registrar", oracle, `revokeSignerPubkeyHash(old ${oldHash})`, [
        "revokeSignerPubkeyHash(bytes32)",
        oldHash,
      ]);
      check(
        "K7",
        "rotation",
        "signerProvider(old) after revocation",
        "0",
        (await settled(oldHash, 0n)).toString(),
      );
      checkCall(
        "K8",
        "rotation",
        "held 0x07 by the old key after its revocation",
        `InvalidSignerPubkeyHash(${oldHash})`,
        await eventually(
          () => callHeld(heldOld),
          (o) => o.startsWith("InvalidSignerPubkeyHash"),
        ),
        "raw witness",
      );
      const newAtt = await submitLive(
        "K9",
        "rotation",
        "held 0x07 by p2new after the old key's revocation",
        heldNew,
      );
      if (oldAtt)
        check(
          "K10",
          "rotation",
          "isAttestationValid(K4's attestation, old key) after revocation (blocks new submissions only)",
          "true",
          String(await oracleRead<boolean>("isAttestationValid", [oldAtt])),
        );
      // Restore: the old key back, the new one out.
      await admin(
        "K11",
        "restore",
        "registrar",
        oracle,
        `registerSignerPubkeyHash(old ${oldHash}, 2)`,
        ["registerSignerPubkeyHash(bytes32,uint256)", oldHash, "2"],
      );
      check(
        "K12",
        "restore",
        "signerProvider(old) after re-registration",
        "2",
        (await settled(oldHash, 2n)).toString(),
      );
      checkCall(
        "K13",
        "restore",
        "K8's held proof by the old key after re-registration",
        "success",
        await eventually(
          () => callHeld(heldOld),
          (o) => o === "success",
        ),
        "raw witness",
      );
      await admin(
        "K14",
        "restore",
        "registrar",
        oracle,
        `revokeSignerPubkeyHash(p2new ${newHash})`,
        ["revokeSignerPubkeyHash(bytes32)", newHash],
      );
      check(
        "K15",
        "restore",
        "signerProvider(p2new) after revocation",
        "0",
        (await settled(newHash, 0n)).toString(),
      );
      checkCall(
        "K16",
        "restore",
        "K9's p2new proof replayed after p2new's revocation (validation precedes the replay key)",
        `InvalidSignerPubkeyHash(${newHash})`,
        await eventually(
          () => callHeld(heldNew),
          (o) => o.startsWith("InvalidSignerPubkeyHash"),
        ),
        "raw witness",
      );
      if (newAtt) {
        check(
          "K17",
          "compromise",
          "isAttestationValid(K9's attestation, p2new) after p2new's revocation",
          "true",
          String(await oracleRead<boolean>("isAttestationValid", [newAtt])),
        );
        await admin("K18", "compromise", "guardian", oracle, `invalidateAttestation(${newAtt})`, [
          "invalidateAttestation(bytes32)",
          newAtt,
        ]);
        const after = await eventually(
          async () =>
            `${String(await oracleRead<boolean>("isAttestationValid", [newAtt]))} ${String(await oracleRead<boolean>("isAttestationRevoked", [newAtt]))}`,
          (s) => s === "false true",
        );
        check(
          "K19",
          "compromise",
          "isAttestationValid, isAttestationRevoked of K9's attestation after invalidateAttestation",
          "false true",
          after,
        );
      }
    } finally {
      if ((await providerOf(oldHash)) === 0n)
        await admin(
          "K90",
          "restore",
          "registrar",
          oracle,
          `registerSignerPubkeyHash(old ${oldHash}, 2)`,
          ["registerSignerPubkeyHash(bytes32,uint256)", oldHash, "2"],
        );
      if ((await providerOf(newHash)) !== 0n)
        await admin(
          "K91",
          "restore",
          "registrar",
          oracle,
          `revokeSignerPubkeyHash(p2new ${newHash})`,
          ["revokeSignerPubkeyHash(bytes32)", newHash],
        );
      check(
        "K99",
        "restore",
        "signerProvider(old), signerProvider(p2new) after the drill",
        "2 0",
        `${(await settled(oldHash, 2n)).toString()} ${(await settled(newHash, 0n)).toString()}`,
      );
    }
  }

  // ======================================================================================
  // R. Credential signer and publisher rotation (REGISTRAR; the v4 issuer)
  // ======================================================================================

  if (section("R") && !DRY) {
    const from = needSubmitter();
    const signer0 = getAddress(await oracleRead<Address>("getCredentialSigner", [1n]));
    const publisher0 = getAddress(await oracleRead<Address>("getProviderPublisher", [1n]));
    // A throwaway address no key is kept for: the rotation's "new key" that nothing holds.
    const stranger = privateKeyToAccount(generatePrivateKey()).address;
    const healthCheck = async (
      id: string,
      title: string,
      wantStatus: number,
      field: string,
      want: string,
    ): Promise<void> => {
      await sleep(HEALTH_CACHE_MS);
      const h = await healthz();
      const checks = (h.json?.checks ?? {}) as Record<string, string>;
      check(
        id,
        "issuer",
        title,
        `${String(wantStatus)} ${field}=${want}`,
        `${String(h.status)} ${field}=${String(checks[field])}`,
        "issuer",
      );
    };
    const noPublication = async (id: string, title: string, since: bigint): Promise<void> => {
      const pubs = (await publications(since)).filter((p) => p.providerId === 1n);
      check(
        id,
        "fail closed",
        title,
        "none",
        pubs.length ? pubs.map((p) => p.root).join(", ") : "none",
      );
    };
    try {
      await healthCheck("R1", "issuer /healthz before the drill", 200, "credentialSigner", "ok");
      const { credential } = await issue();
      const root0 = credential.credentialRoot;
      const pub0 = await publicationOf(root0);
      const held0 = await prove04(credential, await chainNow());
      checkCall(
        "R2",
        "control",
        `held 0x04 proof over the issuer's new root ${root0}`,
        "success",
        await callAs(client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held0), from),
        "ProofBundler",
      );

      // Credential signer.
      const r3 = await admin(
        "R3",
        "rotation",
        "registrar",
        oracle,
        `setCredentialSigner(1, ${stranger})`,
        ["setCredentialSigner(uint256,address)", "1", stranger],
      );
      check(
        "R4",
        "rotation",
        "getCredentialSigner(1)",
        stranger,
        getAddress(
          await eventually(
            () => oracleRead<Address>("getCredentialSigner", [1n]),
            (a) => getAddress(a) === stranger,
          ),
        ),
      );
      await healthCheck(
        "R5",
        "issuer /healthz with the daemon key no longer the Oracle's signer",
        503,
        "credentialSigner",
        "not the Oracle's signer",
      );
      {
        const r = await httpCall("POST", "/credentials", await signedRequest("credential"));
        check(
          "R6",
          "fail closed",
          "POST /credentials while the signer is rotated away",
          "503 UNAVAILABLE",
          httpSummary(r),
          "issuer",
        );
      }
      await noPublication("R7", "provider 1 roots published since R3", r3.blockNumber);
      checkCall(
        "R8",
        "rotation",
        "R2's held proof after the signer rotation (published roots stay provable)",
        "success",
        await callAs(client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held0), from),
        "ProofBundler",
      );
      {
        const replay = await replayPublication(pub0);
        checkCall(
          "R9",
          "rotation",
          `root ${root0}'s publication (old key's signature) replayed by ${replay.from}`,
          "InvalidCredentialSignature()",
          replay.observed,
          "read",
        );
      }
      await admin("R10", "restore", "registrar", oracle, `setCredentialSigner(1, ${signer0})`, [
        "setCredentialSigner(uint256,address)",
        "1",
        signer0,
      ]);
      await eventually(
        () => oracleRead<Address>("getCredentialSigner", [1n]),
        (a) => getAddress(a) === signer0,
      );
      await healthCheck(
        "R11",
        "issuer /healthz after the signer is restored",
        200,
        "credentialSigner",
        "ok",
      );
      const { credential: cred1 } = await issue();
      check(
        "R12",
        "restore",
        "POST /credentials after the restore publishes a new root",
        "true",
        String(await oracleRead<boolean>("isValidCredentialRoot", [cred1.credentialRoot])),
        "issuer",
      );

      // Publisher.
      const r13 = await admin(
        "R13",
        "rotation",
        "registrar",
        oracle,
        `setProviderPublisher(1, ${stranger})`,
        ["setProviderPublisher(uint256,address)", "1", stranger],
      );
      check(
        "R14",
        "rotation",
        "getProviderPublisher(1)",
        stranger,
        getAddress(
          await eventually(
            () => oracleRead<Address>("getProviderPublisher", [1n]),
            (a) => getAddress(a) === stranger,
          ),
        ),
      );
      await healthCheck(
        "R15",
        "issuer /healthz with its publisher no longer the Oracle's",
        503,
        "publisher",
        "not the Oracle's publisher",
      );
      {
        const r = await httpCall("POST", "/credentials", await signedRequest("credential"));
        record({
          id: "R16",
          criterion: "fail closed",
          title: "POST /credentials while the publisher is rotated away",
          expected: "refused (5xx), no witness",
          observed: httpSummary(r),
          outcome: r.status >= 500 && r.json?.credentialRoot === undefined ? "pass" : "FAIL",
          path: "issuer",
        });
      }
      await noPublication("R17", "provider 1 roots published since R13", r13.blockNumber);
      const held1 = await prove04(cred1, await chainNow());
      checkCall(
        "R18",
        "rotation",
        "held 0x04 proof over R12's root after the publisher rotation",
        "success",
        await callAs(client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held1), from),
        "ProofBundler",
      );
      checkCall(
        "R19",
        "rotation",
        `revokeCredentialRoot(R12's root) from the old publisher ${publisher0}`,
        `NotProviderPublisher(1, ${publisher0})`,
        await callAs(
          client,
          oracle,
          ORACLE_ABI,
          "revokeCredentialRoot",
          [cred1.credentialRoot],
          publisher0,
        ),
        "read",
      );
      await admin("R20", "restore", "registrar", oracle, `setProviderPublisher(1, ${publisher0})`, [
        "setProviderPublisher(uint256,address)",
        "1",
        publisher0,
      ]);
      await eventually(
        () => oracleRead<Address>("getProviderPublisher", [1n]),
        (a) => getAddress(a) === publisher0,
      );
      await healthCheck(
        "R21",
        "issuer /healthz after the publisher is restored",
        200,
        "publisher",
        "ok",
      );
      const { credential: cred2 } = await issue();
      check(
        "R22",
        "restore",
        "POST /credentials after the restore publishes a new root",
        "true",
        String(await oracleRead<boolean>("isValidCredentialRoot", [cred2.credentialRoot])),
        "issuer",
      );
    } finally {
      if (getAddress(await oracleRead<Address>("getCredentialSigner", [1n])) !== signer0)
        await admin("R90", "restore", "registrar", oracle, `setCredentialSigner(1, ${signer0})`, [
          "setCredentialSigner(uint256,address)",
          "1",
          signer0,
        ]);
      if (getAddress(await oracleRead<Address>("getProviderPublisher", [1n])) !== publisher0)
        await admin(
          "R91",
          "restore",
          "registrar",
          oracle,
          `setProviderPublisher(1, ${publisher0})`,
          ["setProviderPublisher(uint256,address)", "1", publisher0],
        );
      check(
        "R99",
        "restore",
        "getCredentialSigner(1), getProviderPublisher(1) after the drill",
        `${signer0} ${publisher0}`,
        await eventually(
          async () =>
            `${getAddress(await oracleRead<Address>("getCredentialSigner", [1n]))} ${getAddress(await oracleRead<Address>("getProviderPublisher", [1n]))}`,
          (s) => s === `${signer0} ${publisher0}`,
        ),
      );
    }
  }

  // ======================================================================================
  // C. Provider config rotation (fork; CONFIG, REGISTRAR, GUARDIAN impersonated)
  // ======================================================================================

  if (section("C") && !DRY) {
    const subject = privateKeyToAccount(generatePrivateKey()).address;
    const fork = await openFork(rpcUrl, await client.getBlockNumber());
    const fr = <T>(fn: string, args: unknown[] = []): Promise<T> =>
      read<T>(fork.client, oracle, ORACLE_ABI, fn, args);
    const fcall = (held: Held, publicInputs?: Hex): Promise<string> =>
      callAs(
        fork.client,
        oracle,
        ORACLE_ABI,
        "submitCompliance",
        submitArgs(held, publicInputs),
        subject,
      );
    try {
      if (
        (await fr<boolean>("isValidConfig", [FORK_CONFIG_HASH])) ||
        (await fr<boolean>("isRevokedConfig", [FORK_CONFIG_HASH]))
      )
        throw new Error(`${FORK_CONFIG_HASH} is already known to the Oracle`);
      const t0 = await fork.now();
      const a = await prove01(subject, t0);
      const held = await prove01(subject, t0);
      const hashA = await submitFork(fork, subject, a);
      checkCall(
        "C1",
        "control",
        "fork: held 0x01 proof under the current config",
        "success",
        await fcall(held),
        "anvil fork",
      );
      checkCall(
        "C2",
        "rollback",
        "fork: CONFIG updateProviderConfig(current config) (re-registering is refused)",
        "ConfigAlreadyCurrent()",
        await callAs(
          fork.client,
          oracle,
          ORACLE_ABI,
          "updateProviderConfig",
          [configHash0, "soak", [1n, 2n, 3n]],
          roles.config,
        ),
        "anvil fork",
      );
      await forkAdmin(fork, "C3", "rotation", "config", oracle, "updateProviderConfig", [
        FORK_CONFIG_HASH,
        "soak",
        [1n, 2n, 3n],
      ]);
      check(
        "C4",
        "rotation",
        "fork: providerConfigHash(), isValidConfig(old)",
        `${FORK_CONFIG_HASH} true`,
        `${await fr<Hex>("providerConfigHash")} ${String(await fr<boolean>("isValidConfig", [configHash0]))}`,
        "anvil fork",
      );
      checkCall(
        "C5",
        "rotation",
        "fork: held proof under the old config after the rotation (still accepted)",
        "success",
        await fcall(held),
        "anvil fork",
      );
      const crafted = withWord(held.publicInputs, 2, FORK_CONFIG_HASH);
      checkCall(
        "C6",
        "rotation",
        "fork: held proof with config_hash set to the new config, no provider set bound yet (crafted)",
        `InvalidProviderSetHash(${FORK_CONFIG_HASH}, ${SINGLE_SET_HASH})`,
        await fcall(held, crafted),
        "crafted",
      );
      checkCall(
        "C7",
        "rollback",
        "fork: CONFIG updateProviderConfig(old config) (a registered hash is refused)",
        "AlreadyRegistered()",
        await callAs(
          fork.client,
          oracle,
          ORACLE_ABI,
          "updateProviderConfig",
          [configHash0, "soak", [1n, 2n, 3n]],
          roles.config,
        ),
        "anvil fork",
      );
      await forkAdmin(fork, "C8", "rotation", "registrar", oracle, "registerProviderSetHash", [
        FORK_CONFIG_HASH,
        SINGLE_SET_HASH,
      ]);
      {
        const observed = await fcall(held, crafted);
        record({
          id: "C9",
          criterion: "rotation",
          title:
            "fork: the crafted proof once the set is bound: past input validation, refused by the verifier",
          expected: "a verifier refusal, not InvalidProviderSetHash",
          observed: `eth_call: ${observed}`,
          outcome:
            observed !== "success" &&
            !observed.startsWith("InvalidProviderSetHash") &&
            !observed.startsWith("InvalidConfigHash")
              ? "pass"
              : "FAIL",
          path: "crafted",
        });
      }
      await forkAdmin(fork, "C10", "rotation", "guardian", oracle, "revokeConfig", [configHash0]);
      checkCall(
        "C11",
        "rotation",
        "fork: held proof under the revoked old config",
        `InvalidConfigHash(${configHash0})`,
        await fcall(held),
        "anvil fork",
      );
      const [slot] = await read<[boolean, unknown]>(
        fork.client,
        oracle,
        ORACLE_ABI,
        "checkCompliance",
        [subject, EU],
      );
      check(
        "C12",
        "rotation",
        "fork: attestation A (old config) after revokeConfig: isAttestationValid, checkCompliance",
        "true true",
        `${String(await fr<boolean>("isAttestationValid", [hashA]))} ${String(slot)}`,
        "anvil fork",
      );
      checkCall(
        "C13",
        "rollback",
        "fork: CONFIG updateProviderConfig(old config) after its revocation",
        `ConfigPermanentlyRevoked(${configHash0})`,
        await callAs(
          fork.client,
          oracle,
          ORACLE_ABI,
          "updateProviderConfig",
          [configHash0, "soak", [1n, 2n, 3n]],
          roles.config,
        ),
        "anvil fork",
      );
      checkCall(
        "C14",
        "rollback",
        "fork: GUARDIAN revokeConfig(current config)",
        "CannotRevokeCurrentConfig()",
        await callAs(
          fork.client,
          oracle,
          ORACLE_ABI,
          "revokeConfig",
          [FORK_CONFIG_HASH],
          roles.guardian,
        ),
        "anvil fork",
      );
    } finally {
      fork.stop();
    }
  }

  // ======================================================================================
  // B. Verifier upgrade, rollback, version revocation (fork; CONFIG, GUARDIAN impersonated)
  // ======================================================================================

  if (section("B") && !DRY) {
    const subject = privateKeyToAccount(generatePrivateKey()).address;
    const fork = await openFork(rpcUrl, await client.getBlockNumber());
    const rr = <T>(fn: string, args: unknown[] = []): Promise<T> =>
      read<T>(fork.client, router, ROUTER_ABI, fn, args);
    const fr = <T>(fn: string, args: unknown[] = []): Promise<T> =>
      read<T>(fork.client, oracle, ORACLE_ABI, fn, args);
    const t = PROOF_TYPES.COMPLIANCE;
    const fcall = (held: Held): Promise<string> =>
      callAs(fork.client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held), subject);
    try {
      const v1 = getAddress(await rr<Address>("getVerifier", [t]));
      const version0 = await rr<bigint>("getVerifierVersion", [t]);
      // The "bad" v2: v1's runtime code at a fresh address (same codehash, linked libraries intact).
      const v2 = privateKeyToAccount(generatePrivateKey()).address;
      const code = await fork.client.getCode({ address: v1 });
      if (!code) throw new Error(`no code at ${v1}`);
      await fork.rpc("anvil_setCode", [v2, code]);
      const codehash = keccak256(code);
      // Keep attestations live across the 48 h of timelocks this drill skips.
      await forkAdmin(fork, "B1", "setup", "config", oracle, "updateAttestationTTL", [
        30n * 24n * 3600n,
      ]);
      const h1 = await submitFork(fork, subject, await prove01(subject, await fork.now()));
      check(
        "B2",
        "setup",
        `fork: attestation A1 verified by v1 ${v1}`,
        v1,
        getAddress((await fr<{ verifierUsed: Address }>("getHistoricalProof", [h1])).verifierUsed),
        "anvil fork",
      );
      await forkAdmin(fork, "B3", "upgrade", "config", router, "proposeVerifier", [
        t,
        v2,
        codehash,
      ]);
      checkCall(
        "B4",
        "upgrade",
        "fork: executeVerifierUpdate(1) before VERIFIER_TIMELOCK",
        "TimelockNotElapsed(1,",
        await callAs(fork.client, router, ROUTER_ABI, "executeVerifierUpdate", [t], roles.config),
        "anvil fork",
      );
      await fork.warp(VERIFIER_TIMELOCK + 1n);
      await forkAdmin(fork, "B5", "upgrade", "config", router, "executeVerifierUpdate", [t]);
      check(
        "B6",
        "upgrade",
        "fork: getVerifier(1), getVerifierVersion(1)",
        `${v2} ${(version0 + 1n).toString()}`,
        `${getAddress(await rr<Address>("getVerifier", [t]))} ${(await rr<bigint>("getVerifierVersion", [t])).toString()}`,
        "anvil fork",
      );
      const h2 = await submitFork(fork, subject, await prove01(subject, await fork.now()));
      check(
        "B7",
        "upgrade",
        "fork: attestation A2 verified by v2",
        v2,
        getAddress((await fr<{ verifierUsed: Address }>("getHistoricalProof", [h2])).verifierUsed),
        "anvil fork",
      );
      // Incident: v2 is found unsound. Stop new submissions of the type first.
      await forkAdmin(fork, "B8", "incident", "guardian", router, "pauseProofType", [t]);
      const held = await prove01(subject, await fork.now());
      checkCall(
        "B9",
        "incident",
        "fork: fresh 0x01 while the router pauses type 1",
        "ProofTypePaused(1)",
        await fcall(held),
        "anvil fork",
      );
      checkCall(
        "B10",
        "incident",
        "fork: GUARDIAN revokeVerifierVersion(1, v2's version) while v2 is current",
        "CannotRevokeCurrentVersion(1)",
        await callAs(
          fork.client,
          router,
          ROUTER_ABI,
          "revokeVerifierVersion",
          [t, version0 + 1n],
          roles.guardian,
        ),
        "anvil fork",
      );
      // Roll back: re-propose v1 (not revoked) and wait out the timelock.
      await forkAdmin(fork, "B11", "rollback", "config", router, "proposeVerifier", [
        t,
        v1,
        codehash,
      ]);
      await fork.warp(VERIFIER_TIMELOCK + 1n);
      await forkAdmin(fork, "B12", "rollback", "config", router, "executeVerifierUpdate", [t]);
      check(
        "B13",
        "rollback",
        "fork: getVerifier(1), getVerifierVersion(1) after the rollback",
        `${v1} ${(version0 + 2n).toString()}`,
        `${getAddress(await rr<Address>("getVerifier", [t]))} ${(await rr<bigint>("getVerifierVersion", [t])).toString()}`,
        "anvil fork",
      );
      check(
        "B14",
        "rollback",
        "fork: isAttestationValid(A1), isAttestationValid(A2) before v2 is revoked",
        "true true",
        `${String(await fr<boolean>("isAttestationValid", [h1]))} ${String(await fr<boolean>("isAttestationValid", [h2]))}`,
        "anvil fork",
      );
      await forkAdmin(fork, "B15", "revoke", "guardian", router, "revokeVerifierVersion", [
        t,
        version0 + 1n,
      ]);
      check(
        "B16",
        "revoke",
        "fork: isVersionRevoked(1, v2's version), isVerifierRevoked(1, v2), isVerifierRevoked(1, v1)",
        "true true false",
        `${String(await rr<boolean>("isVersionRevoked", [t, version0 + 1n]))} ${String(await rr<boolean>("isVerifierRevoked", [t, v2]))} ${String(await rr<boolean>("isVerifierRevoked", [t, v1]))}`,
        "anvil fork",
      );
      const [slot] = await read<[boolean, unknown]>(
        fork.client,
        oracle,
        ORACLE_ABI,
        "checkCompliance",
        [subject, EU],
      );
      check(
        "B17",
        "revoke",
        "fork: A2 (minted by v2): isAttestationValid, isAttestationRevoked; checkCompliance(subject, EU) (slot holds A2)",
        "false true false",
        `${String(await fr<boolean>("isAttestationValid", [h2]))} ${String(await fr<boolean>("isAttestationRevoked", [h2]))} ${String(slot)}`,
        "anvil fork",
      );
      check(
        "B18",
        "revoke",
        "fork: A1 (minted by v1): isAttestationValid, isAttestationRevoked",
        "true false",
        `${String(await fr<boolean>("isAttestationValid", [h1]))} ${String(await fr<boolean>("isAttestationRevoked", [h1]))}`,
        "anvil fork",
      );
      await forkAdmin(fork, "B19", "restore", "guardian", router, "unpauseProofType", [t]);
      checkCall(
        "B20",
        "revoke",
        "fork: verifyProofAtVersion(1, v2's version, B9's proof) once type 1 is unpaused",
        `VersionRevoked(1, ${(version0 + 1n).toString()})`,
        await callAs(
          fork.client,
          router,
          ROUTER_ABI,
          "verifyProofAtVersion",
          [t, version0 + 1n, held.proof, held.publicInputs],
          subject,
        ),
        "anvil fork",
      );
      checkCall(
        "B21",
        "revoke",
        "fork: CONFIG proposeVerifier(1, v2) after its revocation",
        `VerifierAddressRevoked(1, ${v2})`,
        await callAs(
          fork.client,
          router,
          ROUTER_ABI,
          "proposeVerifier",
          [t, v2, codehash],
          roles.config,
        ),
        "anvil fork",
      );
      const fresh = await prove01(subject, await fork.now());
      const h3 = await submitFork(fork, subject, fresh);
      const [slot3] = await read<[boolean, unknown]>(
        fork.client,
        oracle,
        ORACLE_ABI,
        "checkCompliance",
        [subject, EU],
      );
      check(
        "B22",
        "restore",
        "fork: the subject re-proves after the rollback: verifierUsed, checkCompliance",
        `${v1} true`,
        `${getAddress((await fr<{ verifierUsed: Address }>("getHistoricalProof", [h3])).verifierUsed)} ${String(slot3)}`,
        "anvil fork",
      );
    } finally {
      fork.stop();
    }
  }

  // ======================================================================================
  // O. Outage (infra commands; no role key)
  // ======================================================================================

  if (section("O") && !DRY) {
    const from = needSubmitter();
    const infra = (service: string, action: "stop" | "start", id: string): void => {
      const argv = cfg.infra?.[service]?.[action] as string[];
      runArgv(argv, `infra.${service}.${action}`);
      record({
        id,
        criterion: "infra",
        title: `${action} ${service}`,
        expected: "exit 0",
        observed: "exit 0",
        outcome: "pass",
        path: "infra",
      });
    };
    const signals = (
      jurisdictionId: number,
      body?: Record<string, unknown>,
    ): Promise<{ r: HttpResult; body: Record<string, unknown> }> =>
      (async () => {
        const request = body ?? (await signedRequest("signals", { jurisdictionId }));
        return { r: await httpCall("POST", "/compliance-signals", request), body: request };
      })();
    const providerHealth = async (id: string): Promise<string> => {
      const h = await healthz();
      return String(((h.json?.signalProviders ?? {}) as Record<string, string>)[id]);
    };
    const stopped = new Set<string>();
    try {
      {
        const h = await healthz();
        check(
          "O1",
          "baseline",
          "issuer /healthz, signalProviders 1-3",
          "200 ok ok ok",
          `${String(h.status)} ${["1", "2", "3"].map((p) => String(((h.json?.signalProviders ?? {}) as Record<string, string>)[p])).join(" ")}`,
          "issuer",
        );
        const { r } = await signals(US);
        check(
          "O2",
          "baseline",
          "POST /compliance-signals US: status, M, signing providers",
          "200 2 1,2,3",
          `${httpSummary(r)} ${String(r.json?.thresholdM)} ${slotsOf(r)}`,
          "issuer",
        );
      }
      infra("provider3", "stop", "O3");
      stopped.add("provider3");
      {
        const state = await eventually(
          () => providerHealth("3"),
          (s) => s !== "ok",
        );
        record({
          id: "O4",
          criterion: "outage",
          title: "issuer /healthz signalProviders.3 once provider 3 is down",
          expected: "unreachable or unavailable",
          observed: state,
          outcome: state === "unreachable" || state === "unavailable" ? "pass" : "FAIL",
          path: "issuer",
        });
      }
      {
        const { r } = await signals(US);
        check(
          "O5",
          "outage",
          "US with provider 3 down: status, M, signing providers",
          "200 2 1,2",
          `${httpSummary(r)} ${String(r.json?.thresholdM)} ${slotsOf(r)}`,
          "issuer",
        );
        if (r.status === 200 && r.json) {
          // The 2-of-3 bundle still proves: degraded, not failed open.
          const response = r.json as {
            thresholdM: number;
            providerSetHash: Hex;
            configHash: Hex;
            timestamp: string;
            slots: {
              slotIndex: number;
              signals: number[];
              weights: number[];
              pubkeyX: Hex;
              pubkeyY: Hex;
              signature: Hex;
              signerPubkeyHash: Hex;
            }[];
          };
          const slots: (MultiSignedSlot | null)[] = [null, null, null, null, null];
          for (const s of response.slots) {
            slots[s.slotIndex] = {
              signals: s.signals,
              weights: s.weights,
              pubkeyX: hexToBytes(s.pubkeyX),
              pubkeyY: hexToBytes(s.pubkeyY),
              signature: hexToBytes(s.signature),
              signerPubkeyHash: hexToBytes(s.signerPubkeyHash),
            };
          }
          const bundle = await getBundler().complianceMultiSigned({
            jurisdictionId: US,
            thresholdM: response.thresholdM,
            providerSetHash: response.providerSetHash,
            configHash: response.configHash,
            timestamp: response.timestamp,
            submitter: from,
            slots,
          });
          checkCall(
            "O6",
            "outage",
            "0x09 proof from O5's two slots (US, M = 2)",
            "success",
            await callAs(
              client,
              oracle,
              ORACLE_ABI,
              "submitCompliance",
              [
                US,
                PROOF_TYPES.COMPLIANCE_MULTI_SIGNED,
                bundle.proof,
                bundle.publicInputs,
                bundle.providerSetHash,
              ],
              from,
            ),
            "ProofBundler",
          );
        }
      }
      infra("provider2", "stop", "O7");
      stopped.add("provider2");
      await eventually(
        () => providerHealth("2"),
        (s) => s !== "ok",
      );
      {
        const { r, body } = await signals(US);
        check(
          "O8",
          "fail closed",
          "US with providers 2 and 3 down: status, Retry-After",
          "503 PROVIDER_UNAVAILABLE 30",
          `${httpSummary(r)} ${String(r.retryAfter)}`,
          "issuer",
        );
        const again = await signals(US, body);
        check(
          "O9",
          "fail closed",
          "O8's request sent again (the nonce stays spent)",
          "409 NONCE_REPLAYED",
          httpSummary(again.r),
          "issuer",
        );
        const eu = await signals(EU);
        check(
          "O10",
          "outage",
          "EU (floor 1) with providers 2 and 3 down: status, M, signing providers",
          "200 1 1",
          `${httpSummary(eu.r)} ${String(eu.r.json?.thresholdM)} ${slotsOf(eu.r)}`,
          "issuer",
        );
      }
      infra("provider2", "start", "O11");
      stopped.delete("provider2");
      infra("provider3", "start", "O12");
      stopped.delete("provider3");
      await eventually(
        async () => `${await providerHealth("2")} ${await providerHealth("3")}`,
        (s) => s === "ok ok",
        30,
      );
      {
        const { r } = await signals(US);
        check(
          "O13",
          "recovery",
          "US after providers 2 and 3 restart",
          "200 2 1,2,3",
          `${httpSummary(r)} ${String(r.json?.thresholdM)} ${slotsOf(r)}`,
          "issuer",
        );
      }

      // Credential-root daemon (provider 1's, the issuer's signer) down mid-flow.
      const before = await client.getBlockNumber();
      infra("rootDaemon", "stop", "O14");
      stopped.add("rootDaemon");
      {
        await sleep(HEALTH_CACHE_MS);
        const h = await healthz();
        record({
          id: "O15",
          criterion: "fail closed",
          title: "issuer /healthz with the credential-root daemon down",
          expected: "not 200",
          observed: `${httpSummary(h)} daemon=${String(((h.json?.checks ?? {}) as Record<string, string>).daemon)}`,
          outcome: h.status !== 200 ? "pass" : "FAIL",
          path: "issuer",
        });
        const r = await httpCall("POST", "/credentials", await signedRequest("credential"));
        record({
          id: "O16",
          criterion: "fail closed",
          title: "POST /credentials with the credential-root daemon down",
          expected: "refused or no answer, no witness",
          observed: httpSummary(r),
          outcome: r.status !== 200 && r.json?.credentialRoot === undefined ? "pass" : "FAIL",
          path: "issuer",
        });
      }
      infra("rootDaemon", "start", "O17");
      stopped.delete("rootDaemon");
      check(
        "O18",
        "fail closed",
        "provider 1 roots published while the daemon was down",
        "none",
        (await publications(before))
          .filter((p) => p.providerId === 1n)
          .map((p) => p.root)
          .join(", ") || "none",
      );
      check(
        "O19",
        "recovery",
        "issuer /healthz after the daemon restarts",
        "200",
        String((await eventually(healthz, (h) => h.status === 200, 30)).status),
        "issuer",
      );

      // Issuer down mid-flow: the holder already holds its witness and proof. A request
      // spends its nonce just before the outage; the replay after restart must still be
      // inside the issuer's 300 s window to reach the nonce check.
      const { credential } = await issue();
      const held = await prove04(credential, await chainNow());
      const spent = await signedRequest("signals", { jurisdictionId: EU });
      const spentAnswer = await httpCall("POST", "/compliance-signals", spent);
      if (spentAnswer.status === 0 || spentAnswer.status === 404)
        throw new Error(`O: /compliance-signals ${httpSummary(spentAnswer)}`);
      infra("issuer", "stop", "O20");
      stopped.add("issuer");
      {
        const r = await httpCall("POST", "/credentials", await signedRequest("credential"));
        record({
          id: "O21",
          criterion: "fail closed",
          title: "POST /credentials with the issuer down",
          expected: "refused or no answer, no witness",
          observed: httpSummary(r),
          outcome: r.status !== 200 && r.json?.credentialRoot === undefined ? "pass" : "FAIL",
          path: "issuer",
        });
        checkCall(
          "O22",
          "outage",
          "0x04 proof over the credential issued before the outage (no issuer needed to submit)",
          "success",
          await callAs(client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held), from),
          "ProofBundler",
        );
      }
      infra("issuer", "start", "O23");
      stopped.delete("issuer");
      check(
        "O24",
        "recovery",
        "issuer /healthz after restart",
        "200",
        String((await eventually(healthz, (h) => h.status === 200, 30)).status),
        "issuer",
      );
      check(
        "O25",
        "recovery",
        `a request answered ${httpSummary(spentAnswer)} before the outage, sent again ${String((await chainNow()) - BigInt(spent.issuedAt as number))} s after it was signed (nonces survive the restart)`,
        "409 NONCE_REPLAYED",
        httpSummary(await httpCall("POST", "/compliance-signals", spent)),
        "issuer",
      );
    } finally {
      let n = 90;
      for (const service of stopped) infra(service, "start", `O${String(n++)}`);
    }
  }

  // ======================================================================================
  // W. Duplicate and delayed delivery
  // ======================================================================================

  if (section("W")) {
    const q28 = JSON.parse(
      readFileSync(resolve(REPO_ROOT, Q28_RESULTS[HOME] as string), "utf8"),
    ) as {
      holder: Address;
      heldProof: { liveExpiryCheckAfter: string; expected: string };
      credentialRoot: Hex;
      results: { id: string; tx?: Hex }[];
    };
    // W1: the publication of 28-v4's root A sent again by its publisher, long after.
    {
      const pubA = await publicationOf(q28.credentialRoot);
      const replay = await replayPublication(pubA);
      const now = await chainNow();
      const [nb, na] = replay.window;
      const expected =
        now <= na
          ? `CredentialRootAlreadyPublished(${pubA.root})`
          : `CredentialSignatureOutOfWindow(${nb.toString()}, ${na.toString()})`;
      checkCall(
        "W1",
        now <= na ? "duplicate" : "delayed",
        `28-v4 root A's publication (tx ${pubA.tx}) sent again by ${replay.from}, window ${nb.toString()}-${na.toString()}`,
        expected,
        replay.observed,
        "read",
      );
    }
    // W2: 28-v4 K1's submission sent again by its holder.
    {
      const k1 = q28.results.find((r) => r.id === "K1")?.tx as Hex;
      const tx = await client.getTransaction({ hash: k1 });
      const decoded = decodeFunctionData({ abi: ORACLE_ABI, data: tx.input });
      const args = [...(decoded.args as readonly unknown[])];
      const proofTs = BigInt(`0x${(args[3] as Hex).slice(2 + 4 * 64, 2 + 5 * 64)}`);
      const now = await chainNow();
      const expected =
        now >= BigInt(q28.heldProof.liveExpiryCheckAfter)
          ? "CredentialRootExpired("
          : now - proofTs > MAX_PROOF_AGE
            ? "ProofTimestampStale("
            : "ProofAlreadyUsed(";
      checkCall(
        "W2",
        "duplicate",
        `28-v4 K1 submission ${k1} sent again by ${q28.holder} (proof timestamp ${proofTs.toString()})`,
        expected,
        await callAs(client, oracle, ORACLE_ABI, "submitCompliance", args, getAddress(tx.from)),
        "read",
      );
    }
    if (!DRY) {
      const from = needSubmitter();
      const p2 = cfg.signers?.p2 as SignerConfig;
      const signBody = (timestamp: bigint): Record<string, unknown> => ({
        proofType: 7,
        chainId: p2.chainId,
        oracleAddress: p2.oracle,
        providerSetHash: SINGLE_SET_HASH,
        signals: SIGNALS,
        weights: WEIGHTS,
        timestamp: timestamp.toString(),
        submitter: from,
      });
      {
        const body = signBody(await chainNow());
        const first = await callDaemon("p2", p2, "/sign", body);
        const second = await callDaemon("p2", p2, "/sign", body);
        check(
          "W3",
          "duplicate",
          "identical /sign request twice (daemon replay DB): same signature",
          "true",
          String(
            first.signature === second.signature &&
              first.signerPubkeyHash === second.signerPubkeyHash,
          ),
          "daemon",
        );
      }
      const refusal = async (body: Record<string, unknown>): Promise<string> => {
        try {
          await callDaemon("p2", p2, "/sign", body);
          return "signed";
        } catch (err) {
          return err instanceof DaemonRefused ? err.body : String(err);
        }
      };
      for (const [id, offset, title] of [
        [
          "W4",
          -(DAEMON_MAX_AGE + 30n),
          `/sign dated ${(DAEMON_MAX_AGE + 30n).toString()} s before the head (delayed)`,
        ],
        [
          "W5",
          DAEMON_MAX_SKEW + 30n,
          `/sign dated ${(DAEMON_MAX_SKEW + 30n).toString()} s after the head`,
        ],
      ] as const) {
        const observed = await refusal(signBody((await chainNow()) + offset));
        record({
          id,
          criterion: "delayed",
          title,
          expected: "403 TIMESTAMP_OUT_OF_WINDOW",
          observed: observed.slice(0, 160),
          outcome: observed.includes("TIMESTAMP_OUT_OF_WINDOW") ? "pass" : "FAIL",
          path: "daemon",
        });
      }
      // Issuer: one signed request delivered twice.
      const { credential, request } = await issue();
      check(
        "W6",
        "duplicate",
        "the same signed /credentials request again",
        "409 NONCE_REPLAYED",
        httpSummary(await httpCall("POST", "/credentials", request)),
        "issuer",
      );
      {
        const pub = await publicationOf(credential.credentialRoot);
        const replay = await replayPublication(pub);
        checkCall(
          "W7",
          "duplicate",
          `the publication of W6's root sent again by ${replay.from} inside its window`,
          `CredentialRootAlreadyPublished(${credential.credentialRoot})`,
          replay.observed,
          "read",
        );
      }
      for (const [id, offset, title] of [
        [
          "W8",
          -(ISSUER_MAX_AGE + 30n),
          `/credentials issued ${(ISSUER_MAX_AGE + 30n).toString()} s before the head (delayed)`,
        ],
        [
          "W9",
          ISSUER_MAX_SKEW + 30n,
          `/credentials issued ${(ISSUER_MAX_SKEW + 30n).toString()} s after the head`,
        ],
      ] as const) {
        const r = await httpCall(
          "POST",
          "/credentials",
          await signedRequest("credential", { issuedAt: (await chainNow()) + offset }),
        );
        check(id, "delayed", title, "403 REQUEST_EXPIRED", httpSummary(r), "issuer");
      }
      {
        const body = await signedRequest("signals", { jurisdictionId: EU });
        const first = await httpCall("POST", "/compliance-signals", body);
        const second = await httpCall("POST", "/compliance-signals", body);
        check(
          "W10",
          "duplicate",
          "the same signed /compliance-signals request twice",
          "200 409 NONCE_REPLAYED",
          `${String(first.status)} ${httpSummary(second)}`,
          "issuer",
        );
      }
      // On-chain replay keys and freshness, on a fork so nothing lands live.
      const fork = await openFork(rpcUrl, await client.getBlockNumber());
      try {
        const t0 = await fork.now();
        const first = await prove04(credential, t0);
        const second = await prove04(credential, t0);
        const hash = await submitFork(fork, from, first);
        checkCall(
          "W11",
          "duplicate",
          `fork: the accepted 0x04 proof (${hash}) delivered again`,
          `ProofAlreadyUsed(${hash})`,
          await callAs(
            fork.client,
            oracle,
            ORACLE_ABI,
            "submitCompliance",
            submitArgs(first),
            from,
          ),
          "anvil fork",
        );
        checkCall(
          "W12",
          "duplicate",
          "fork: a second proof over the same credential and timestamp (new proof bytes)",
          "success",
          await callAs(
            fork.client,
            oracle,
            ORACLE_ABI,
            "submitCompliance",
            submitArgs(second),
            from,
          ),
          "anvil fork",
        );
        await fork.warp(MAX_PROOF_AGE + 1n);
        checkCall(
          "W13",
          "delayed",
          "fork: that second proof delivered MAX_PROOF_AGE + 1 s later",
          "ProofTimestampStale(",
          await callAs(
            fork.client,
            oracle,
            ORACLE_ABI,
            "submitCompliance",
            submitArgs(second),
            from,
          ),
          "anvil fork",
        );
      } finally {
        fork.stop();
      }
    }
  }

  await prover?.destroy();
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
  const summary = {
    chainId: HOME,
    oracle,
    router,
    submitter,
    dryRun: DRY,
    ercRef,
    xochiSdk: sdk,
    issuer: cfg.issuer ? issuerOrigin : null,
    issuerRef: cfg.issuerRef ?? null,
    daemonRefs: Object.fromEntries(
      Object.entries(cfg.signers ?? {}).map(([name, s]) => [name, s.daemonRef]),
    ),
    sections: RAN,
    finishedAt: new Date().toISOString(),
    results: all,
  };
  writeFileSync(outPath, `${JSON.stringify(summary, null, 2)}\n`);
  log(`${String(all.length)} checks, ${String(failed.length)} failed; results in ${outPath}`);
  if (failed.length > 0) process.exitCode = 1;
}

main().catch((err: unknown) => {
  process.stderr.write(
    `soak-drills failed: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`,
  );
  if (results.length > 0) process.stderr.write(`${JSON.stringify(results, null, 2)}\n`);
  process.exit(1);
});
