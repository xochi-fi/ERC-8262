/**
 * ERC-8262#30 soak drills (criterion 2) against a live testnet Oracle: rotation, pause,
 * provider denial, stale proof, outage, duplicate/delayed delivery and verifier rollback.
 * The runbook is docs/qualification/30-soak-v4.md; each check id here is a row there.
 *
 *   SOAK_DRY_RUN=1 node scripts/soak-drills.ts <soak.json> <results.json>   # reads only
 *   QUAL_SECTIONS=P node scripts/soak-drills.ts <soak.json> <results.json>  # one section
 *   QUAL_CHAIN=11155111 node scripts/soak-drills.ts ...  # Sepolia instead of Base Sepolia
 *
 * Sections (QUAL_SECTIONS letters, default all; X always runs first):
 *   X  preflight: the deployed code matches the pinned v4 build, the record matches the chain
 *      (roles, pause flags, denials, verifier versions, registry), no drill key is left
 *      registered, each admin call `eth_call`s from its role holder, and the role holders
 *      hold gas for the sections asked for. A live run refuses to start when the chain
 *      holds state a previous run left behind.
 *   S  stale proof: past MAX_PROOF_AGE, expired attestation, expired credential root.
 *   P  pause: Oracle and router, global and per proof type (GUARDIAN, live).
 *   D  provider denial: denyProvider / undenyProvider (GUARDIAN, live).
 *   K  signer key rotation through an overlap (REGISTRAR + GUARDIAN, live; two daemons).
 *   R  credential signer and publisher rotation (REGISTRAR, live; the v4 issuer).
 *   C  provider config rotation (anvil fork only: roles impersonated).
 *   B  verifier upgrade, rollback and version revocation (anvil fork only: roles impersonated).
 *   O  outage: signal daemons, the credential-root daemon and the issuer stopped mid-flow.
 *   W  duplicate and delayed delivery: issuer nonces, daemon replay DB, Oracle replay keys.
 *
 * SOAK_DRY_RUN=1 runs X and the read-only parts of S and W (S1-S3, W1-W2, over the 28-v4
 * qualification's proof and transactions). It needs only `rpc` in soak.json, sends
 * nothing, starts no anvil and proves nothing.
 *
 * A live run sends admin transactions with `cast send` from Foundry keystores (no key
 * reaches this process), proves with `@xochi/sdk` (compiled circuits required), forks with
 * anvil for C, B and the clock-bound parts of S and W, and stops and starts services
 * through the `infra` commands.
 *
 * Abort: SIGINT, SIGTERM or SIGHUP stops the run after the current step, then each live
 * section attempts cleanup after settlement, records available read-backs and writes
 * `aborted: true`. A second signal exits at once without restoring. Signal the node
 * process (`kill -INT <pid>`): a terminal Ctrl-C also interrupts a running `cast send`.
 * The results file is written before each drill key is registered, so a killed run still
 * leaves the key for the next preflight to check.
 *
 * soak.json (docs/qualification/soak.example.json): `rpc`, `keystores` (submitter,
 * registrar, guardian), `signers` (p2: provider 2's registered key; p2new: a new
 * provider-2 key, unregistered), `issuer` + `issuerRef`, and `infra` stop/start commands
 * for provider2, provider3, rootDaemon and issuer. All supplied signers are validated.
 *
 * Run the current script with SOAK_BUILD_ROOT pointing at the clean v4 deploy
 * checkout (contracts and circuits). Qualification requires the v4 SDK pin. Partial
 * reruns require identical build, runner, SDK, services, chain, Oracle, submitter
 * and mode. Never resume an aborted run.
 */

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";

import { Noir } from "@noir-lang/noir_js";
import { Barretenberg, UltraHonkBackend } from "@aztec-foundation/bb.js";
import {
  concat,
  createPublicClient,
  decodeFunctionData,
  encodeFunctionData,
  encodePacked,
  getAddress,
  hexToBytes,
  http,
  keccak256,
  pad,
  parseAbiItem,
  parseEventLogs,
  toHex,
  zeroAddress,
  type Abi,
  type AbiEvent,
  type Address,
  type Hex,
  type Log,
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

import { decodeRevert, loadAbi } from "./lib/abi.ts";
import { cast } from "./lib/cast.ts";
import { DaemonRefused, callDaemon, type SignedResponse, type SignerConfig } from "./lib/daemon.ts";
import { checkErcRef, type ErcRef } from "./lib/erc-ref.ts";
import { outagePublications, writeCheckpoint, type Publication } from "./lib/soak-evidence.ts";
import { openFork, type Fork } from "./lib/fork.ts";
import {
  ensureRevoked,
  guardianCalls,
  requireFunding,
  confirmed,
  requireBuild,
  requireSameServices,
  requireTestIssuer,
  V4_BUILD,
  V4_SDK,
  type ServiceRefs,
} from "./lib/soak-safety.ts";
import { checkSdkCommit, type SdkPin } from "./lib/sdk-commit.ts";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const TEST_CHAINS = [84532, 11155111] as const;
const HOME = Number(process.env.QUAL_CHAIN ?? TEST_CHAINS[0]);
if (!(TEST_CHAINS as readonly number[]).includes(HOME))
  throw new Error(`QUAL_CHAIN must be one of ${TEST_CHAINS.join(", ")}`);
const DRY = process.env.SOAK_DRY_RUN === "1";
const BUILD_ROOT = resolve(process.env.SOAK_BUILD_ROOT ?? REPO_ROOT);
requireBuild(BUILD_ROOT);
const ALL_SECTIONS = "SPDKRCBOW";
const SECTIONS = process.env.QUAL_SECTIONS ?? ALL_SECTIONS;
for (const s of SECTIONS)
  if (!ALL_SECTIONS.includes(s)) throw new Error(`QUAL_SECTIONS: unknown section ${s}`);
const section = (name: string): boolean => SECTIONS.includes(name);
/** What runs, as recorded: a dry run runs X and the read-only parts of S and W. */
const RAN = [
  "X",
  ...[...SECTIONS].flatMap((s) => (!DRY ? [s] : "SW".includes(s) ? [`${s}(read)`] : [])),
];

/** First v4 Deploy block per chain (docs/DEPLOYMENT.md "v4"). */
const DEPLOY_BLOCK: Record<number, bigint> = { 84532: 68796619n, 11155111: 12291406n };
/** The 28-v4 qualification results: a held 0x04 proof, its roots and K1's submission. */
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
/** Provider ids X checks for denial: the config's 1-3 and provider 4 (0x04 only), plus 5. */
const DENY_CHECK_IDS = [1n, 2n, 3n, 4n, 5n];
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
const LOG_CHUNK = 5000n;
const BYTES32_ZERO = pad("0x00", { size: 32 });
/** Submitter of X9's key probe: a signature nobody can use (no key holds the address). */
const PROBE_SUBMITTER: Address = "0x000000000000000000000000000000000000dEaD";
/** The verifier's refusals of a proof whose public inputs were edited (C9). */
const VERIFIER_REFUSALS = [
  "ProofVerificationFailed()",
  "SumcheckFailed()",
  "ShpleminiFailed()",
  "ConsistencyCheckFailed()",
];
/**
 * Live transactions per role and section, the restores included, for X8's gas check.
 * Admin calls cost under 150k gas (pause about 132k on Sepolia); a proof submission
 * under 8M.
 */
const TX_PLAN: Record<string, { guardian?: number; registrar?: number; submitter?: number }> = {
  P: { guardian: 12, submitter: 2 },
  D: { guardian: 6, submitter: 1 },
  K: { guardian: guardianCalls(process.env.SOAK_EXTRA_INVALIDATIONS), registrar: 6, submitter: 2 },
  R: { registrar: 6 },
};
const ADMIN_GAS = 150_000n;
const SUBMIT_GAS = 8_000_000n;

const ORACLE_ABI = loadAbi("ERC8262Oracle", resolve(BUILD_ROOT, "out"));
const ROUTER_ABI = loadAbi("ERC8262Verifier", resolve(BUILD_ROOT, "out"));
const ROOT_PUBLISHED = parseAbiItem(
  "event CredentialRootPublished(uint256 indexed providerId, bytes32 indexed root, string cid, uint256 registeredAt)",
);
const COMPLIANCE_VERIFIED = parseAbiItem(
  "event ComplianceVerified(address indexed subject, uint8 indexed jurisdictionId, bool meetsThreshold, bytes32 indexed proofHash, uint256 expiresAt, uint256 previousExpiresAt, uint8 proofType)",
);

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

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
  if (DRY) return { rpc: cfg.rpc };
  const need = (ok: boolean, what: string, sections: string): void => {
    if (!ok && [...sections].some(section))
      throw new Error(`${path}: ${what} required for ${sections}`);
  };
  need(!!cfg.keystores?.submitter, "keystores.submitter", "PDKROW");
  need(!!cfg.keystores?.guardian, "keystores.guardian", "PDK");
  need(!!cfg.keystores?.registrar, "keystores.registrar", "KR");
  need(!!cfg.signers?.p2, "signers.p2", "KW");
  need(!!cfg.signers?.p2new, "signers.p2new", "K");
  need(!!cfg.issuer, "issuer", "ROW");
  if (cfg.issuer && !["https:", "http:"].includes(new URL(cfg.issuer).protocol))
    throw new Error(`${path}: issuer must be an HTTP(S) URL`);
  if ((cfg.issuer || cfg.issuerRef) && (!cfg.issuer || cfg.issuerRef !== V4_SDK))
    throw new Error(
      `${path}: provider 1 synchronous issuer and issuerRef ${V4_SDK} required together`,
    );
  const argv = (a: unknown): boolean =>
    Array.isArray(a) && a.length > 0 && a.every((x) => typeof x === "string" && x !== "");
  for (const service of ["provider2", "provider3", "rootDaemon", "issuer"]) {
    const entry = cfg.infra?.[service];
    need(!!entry && argv(entry.stop) && argv(entry.start), `infra.${service}.stop/start`, "O");
  }
  for (const [name, signer] of Object.entries(cfg.signers ?? {})) {
    if (!signer.http === !signer.command || (signer.command && !argv(signer.command)))
      throw new Error(`${path}: signer ${name} needs exactly one of http or command`);
    if (signer.http && !signer.apiKeyFile)
      throw new Error(`${path}: signer ${name} needs apiKeyFile`);
    if (signer.daemonRef !== V4_SDK)
      throw new Error(`${path}: signer ${name} needs daemonRef ${V4_SDK}`);
    if (signer.chainId !== HOME)
      throw new Error(
        `${path}: signer ${name} is pinned to ${String(signer.chainId)}, not ${String(HOME)}; use one soak.json per chain`,
      );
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

function serviceRefs(cfg: SoakConfig): ServiceRefs {
  return {
    issuer: cfg.issuer ? new URL(cfg.issuer).origin : null,
    issuerRef: cfg.issuerRef ?? null,
    daemonRefs: Object.fromEntries(
      Object.entries(cfg.signers ?? {}).map(([name, signer]) => [name, signer.daemonRef]),
    ),
  };
}

interface ResultsFile extends Partial<ServiceRefs> {
  buildRef?: string;
  chainId?: number;
  oracle?: string;
  submitter?: string | null;
  dryRun?: boolean;
  aborted?: boolean;
  ercRef?: ErcRef;
  xochiSdk?: SdkPin;
  sections?: string[];
  drillKeys?: Hex[];
  drillAttestations?: Hex[];
  results?: CaseResult[];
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

/** Pass when `observed` equals `expected`. */
function check(
  id: string,
  criterion: string,
  title: string,
  expected: string,
  observed: string,
  path: CaseResult["path"] = "read",
  tx?: Hex,
): void {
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
}

/** Pass when the decoded `eth_call` result starts with `expected` ("success" for none). */
function checkCall(
  id: string,
  criterion: string,
  title: string,
  expected: string,
  observed: string,
  path: CaseResult["path"],
): void {
  record({
    id,
    criterion,
    title,
    expected,
    observed: `eth_call: ${observed}`,
    outcome: observed.startsWith(expected) ? "pass" : "FAIL",
    path,
  });
}

// ---------------------------------------------------------------------------
// Abort
// ---------------------------------------------------------------------------

class Abort extends Error {}

let abortSignal: string | undefined;

function installSignalHandlers(): void {
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
    process.on(signal, () => {
      if (abortSignal) {
        process.stderr.write(`${signal} again: exiting without restoring\n`);
        process.exit(130);
      }
      abortSignal = signal;
      log(`${signal}: stopping after the current step, then restoring`);
    });
  }
}

/** Throw between steps once a signal asked to stop; restores never call it. */
function checkAbort(): void {
  if (abortSignal) throw new Abort(`aborted by ${abortSignal}`);
}

/** Run each restore step on its own; one failure does not skip the rest. */
async function restoreEach(steps: [string, () => Promise<unknown>][]): Promise<unknown[]> {
  const errors: unknown[] = [];
  for (const [what, step] of steps) {
    try {
      await step();
    } catch (err) {
      errors.push(err);
      log(`restore ${what} failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return errors;
}

function rethrowRestore(section: string, errors: unknown[]): void {
  const failed = results.filter(
    (r) => r.id.startsWith(section) && r.criterion === "restore" && r.outcome === "FAIL",
  );
  if (errors.length || failed.length)
    throw new AggregateError(
      errors,
      `${section}: restore failed: ${[...errors.map(String), ...failed.map((r) => r.id)].join(", ")}`,
    );
}

// ---------------------------------------------------------------------------
// Calls
// ---------------------------------------------------------------------------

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

/** Unlike a diagnostic poll, a prerequisite must actually converge. */
function waitFor<T>(
  fn: () => Promise<T>,
  ok: (v: T) => boolean,
  what: string,
  tries = 15,
): Promise<T> {
  return confirmed(() => eventually(fn, ok, tries), ok, what);
}

/** Run an operator command (infra stop/start); exit status and the last stdout line. */
function runArgv(argv: string[]): { status: number | null; detail: string } {
  const [bin, ...args] = argv;
  if (!bin) return { status: null, detail: "empty command" };
  const run = spawnSync(bin, args, { encoding: "utf8", timeout: 180_000 });
  if (run.error) return { status: null, detail: run.error.message };
  const last = run.stdout.trim().split("\n").at(-1) ?? "";
  return { status: run.status, detail: run.status === 0 ? last : run.stderr.slice(0, 300) };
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
    abi: [COMPLIANCE_VERIFIED],
    eventName: "ComplianceVerified",
    logs: receipt.logs,
  });
  if (!event) throw new Error(`${receipt.transactionHash}: no ComplianceVerified`);
  return event.args.proofHash;
}

/** Replace 32-byte word `index` of `publicInputs`. */
function withWord(publicInputs: Hex, index: number, word: Hex): Hex {
  const bytes = hexToBytes(publicInputs);
  bytes.set(hexToBytes(pad(word, { size: 32 })), index * 32);
  return toHex(bytes);
}

/** 32-byte word `index` of `publicInputs`. */
function wordAt(publicInputs: Hex, index: number): Hex {
  return `0x${publicInputs.slice(2 + index * 64, 2 + (index + 1) * 64)}`;
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

type Role = "owner" | "registrar" | "config" | "guardian";

interface Ctx {
  cfg: SoakConfig;
  outPath: string;
  rpcUrl: string;
  client: PublicClient;
  deployment: Deployment;
  oracle: Address;
  router: Address;
  roles: Record<Role, Address>;
  configHash0: Hex;
  submitter: Address | null;
  ercRef: ErcRef;
  sdk: SdkPin;
  /** Signer keys a drill registered on the live Oracle; persisted for later preflights. */
  drillKeys: Set<Hex>;
  drillAttestations: Set<Hex>;
  /** Earlier records kept by a QUAL_SECTIONS merge, and the sections they ran. */
  earlier: CaseResult[];
  earlierSections: string[];
  /** Block of the newest live transaction this run sent. */
  lastBlock: bigint;
  logChunk: bigint;
  /** False until preflight allows writing outPath (a refused run leaves it alone). */
  writable: boolean;
}

function writeResults(ctx: Ctx, aborted: boolean, error?: string): void {
  if (!ctx.writable) return;
  const all = [...ctx.earlier, ...results];
  const summary = {
    chainId: HOME,
    oracle: ctx.oracle,
    router: ctx.router,
    submitter: ctx.submitter,
    dryRun: DRY,
    aborted,
    ...(error ? { error } : {}),
    ercRef: ctx.ercRef,
    xochiSdk: ctx.sdk,
    buildRef: V4_BUILD,
    ...serviceRefs(ctx.cfg),
    sections: [...new Set([...ctx.earlierSections, ...RAN])],
    drillKeys: [...ctx.drillKeys],
    drillAttestations: [...ctx.drillAttestations],
    finishedAt: new Date().toISOString(),
    results: all,
  };
  writeCheckpoint(ctx.outPath, summary);
}

const needSubmitter = (ctx: Ctx): Address => {
  if (!ctx.submitter) throw new Error("keystores.submitter required");
  return ctx.submitter;
};

function keystoreArgs(ctx: Ctx, name: string): string[] {
  const ks = ctx.cfg.keystores;
  if (!ks) throw new Error("keystores required");
  return ["--keystore", resolve(ks.dir, name), "--password-file", ks.passwordFile];
}

const oracleRead = <T>(ctx: Ctx, fn: string, args: unknown[] = [], blockNumber?: bigint) =>
  read<T>(ctx.client, ctx.oracle, ORACLE_ABI, fn, args, blockNumber);
const routerRead = <T>(ctx: Ctx, fn: string, args: unknown[] = [], blockNumber?: bigint) =>
  read<T>(ctx.client, ctx.router, ROUTER_ABI, fn, args, blockNumber);
const chainNow = async (ctx: Ctx): Promise<bigint> =>
  (await ctx.client.getBlock({ blockTag: "latest" })).timestamp;

/** Live admin transaction from a role keystore. Steps check for an abort; restores do not. */
async function admin(
  ctx: Ctx,
  id: string,
  criterion: string,
  role: "registrar" | "guardian",
  target: Address,
  title: string,
  args: string[],
  opts: { restore?: boolean } = {},
): Promise<TransactionReceipt> {
  if (!opts.restore) checkAbort();
  const name = ctx.cfg.keystores?.[role];
  if (!name) throw new Error(`keystores.${role} required`);
  let hash: Hex;
  try {
    hash = (
      JSON.parse(
        cast([
          "send",
          target,
          ...args,
          "--rpc-url",
          ctx.rpcUrl,
          ...keystoreArgs(ctx, name),
          "--json",
        ]),
      ) as { transactionHash: Hex }
    ).transactionHash;
  } catch (err) {
    record({
      id,
      criterion,
      title: `${role} ${title}`,
      expected: "status 1",
      observed: err instanceof Error ? err.message.slice(0, 200) : String(err),
      outcome: "FAIL",
      path: "admin",
    });
    throw err;
  }
  const receipt = await ctx.client.waitForTransactionReceipt({ hash });
  if (receipt.blockNumber > ctx.lastBlock) ctx.lastBlock = receipt.blockNumber;
  record({
    id,
    criterion,
    title: `${role} ${title}`,
    expected: "status 1",
    observed: `status ${receipt.status === "success" ? "1" : "0"}, from ${receipt.from}`,
    outcome:
      receipt.status === "success" && getAddress(receipt.from) === ctx.roles[role]
        ? "pass"
        : "FAIL",
    tx: hash,
    path: "admin",
  });
  if (receipt.status !== "success") throw new Error(`${id}: ${hash} reverted`);
  if (getAddress(receipt.from) !== ctx.roles[role])
    throw new Error(`${id}: unexpected sender ${receipt.from}`);
  return receipt;
}

/**
 * Before a restore decides from a read: the role's broadcast transactions are mined
 * (pending nonce = latest), and the RPC has reached this run's newest admin block.
 */
async function settle(ctx: Ctx, role: "registrar" | "guardian" | "submitter"): Promise<bigint> {
  const address = role === "submitter" ? needSubmitter(ctx) : ctx.roles[role];
  await waitFor(
    async () =>
      (await ctx.client.getTransactionCount({ address, blockTag: "pending" })) ===
      (await ctx.client.getTransactionCount({ address, blockTag: "latest" })),
    (v) => v,
    `${role} pending nonce to settle`,
    60,
  );
  return waitFor(
    () => ctx.client.getBlockNumber({ cacheTime: 0 }),
    (head) => head >= ctx.lastBlock,
    `RPC head >= ${ctx.lastBlock}`,
    30,
  );
}

/** Submit a held proof from the submitter keystore; returns its proof hash. */
async function submitLive(
  ctx: Ctx,
  id: string,
  criterion: string,
  title: string,
  held: Held,
  onMined?: (hash: Hex) => void,
): Promise<Hex | undefined> {
  checkAbort();
  const from = needSubmitter(ctx);
  const pre = await callAs(
    ctx.client,
    ctx.oracle,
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
      ctx.oracle,
      "submitCompliance(uint8,uint8,bytes,bytes,bytes32)",
      String(held.jurisdictionId),
      String(held.proofType),
      held.proof,
      held.publicInputs,
      held.providerSetHash,
      "--rpc-url",
      ctx.rpcUrl,
      ...keystoreArgs(ctx, ctx.cfg.keystores?.submitter as string),
      "--json",
    ]),
  ) as { transactionHash: Hex };
  const receipt = await ctx.client.waitForTransactionReceipt({ hash: sent.transactionHash });
  if (receipt.blockNumber > ctx.lastBlock) ctx.lastBlock = receipt.blockNumber;
  const proofHash = receipt.status === "success" ? proofHashOf(receipt) : undefined;
  if (proofHash) onMined?.(proofHash);
  const valid = proofHash
    ? await eventually(
        () => oracleRead<boolean>(ctx, "isAttestationValid", [proofHash]),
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
}

/** Submit on a fork as `from` (impersonated); returns the proof hash. */
async function submitFork(ctx: Ctx, fork: Fork, from: Address, held: Held): Promise<Hex> {
  const receipt = await fork.send(
    from,
    ctx.oracle,
    encodeFunctionData({
      abi: ORACLE_ABI,
      functionName: "submitCompliance",
      args: submitArgs(held),
    }),
  );
  return proofHashOf(receipt);
}

/** Admin call on a fork from an impersonated role holder; recorded. */
async function forkAdmin(
  ctx: Ctx,
  fork: Fork,
  id: string,
  criterion: string,
  role: Role,
  target: Address,
  functionName: string,
  args: unknown[],
): Promise<void> {
  checkAbort();
  const abi = target === ctx.router ? ROUTER_ABI : ORACLE_ABI;
  const receipt = await fork.send(
    ctx.roles[role],
    target,
    encodeFunctionData({ abi, functionName, args }),
  );
  record({
    id,
    criterion,
    title: `fork: ${role} ${target === ctx.router ? "router" : "Oracle"}.${functionName}(${args.map(String).join(", ")})`,
    expected: "status 1",
    observed: `status ${receipt.status}`,
    outcome: receipt.status === "success" ? "pass" : "FAIL",
    path: "anvil fork",
  });
}

/** Fork the chain at its head. */
async function forkHead(ctx: Ctx): Promise<Fork> {
  return openFork(ctx.rpcUrl, ctx.client, await ctx.client.getBlockNumber());
}

// Proving (live sections only).
const loader = new NodeCircuitLoader(BUILD_ROOT);
let prover: ERC8262Prover | undefined;
let bbApi: Barretenberg | undefined;
const getProver = (): ERC8262Prover => (prover ??= new ERC8262Prover(loader));

/** 0x01 (unsigned, EU, provider 1 alone): needs no daemon. */
async function prove01(ctx: Ctx, subject: Address, timestamp: bigint): Promise<Held> {
  checkAbort();
  const result = await getProver().proveCompliance({
    score: SIGNALS[0] as number,
    jurisdictionId: EU,
    providerSetHash: SINGLE_SET_HASH,
    configHash: ctx.configHash0,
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
}

interface Signed07 {
  signer: SignerConfig;
  signed: SignedResponse;
  subject: Address;
  timestamp: bigint;
}

/** One 0x07 (EU) signature from daemon `name`. */
async function sign07(
  ctx: Ctx,
  name: string,
  subject: Address,
  timestamp?: bigint,
): Promise<Signed07> {
  checkAbort();
  const signer = ctx.cfg.signers?.[name];
  if (!signer) throw new Error(`signers.${name} required`);
  const ts = timestamp ?? (await chainNow(ctx));
  const signed = await callDaemon(name, signer, "/sign", {
    proofType: 7,
    chainId: signer.chainId,
    oracleAddress: signer.oracle,
    providerSetHash: SINGLE_SET_HASH,
    signals: SIGNALS,
    weights: WEIGHTS,
    timestamp: ts.toString(),
    submitter: subject,
  });
  return { signer, signed, subject, timestamp: ts };
}

/** A 0x07 proof over one daemon signature, raw witness (works for keys outside the record). */
async function prove07From(ctx: Ctx, s: Signed07): Promise<Held> {
  checkAbort();
  const inputs = buildComplianceSignedInputs({
    signals: [SIGNALS[0] as number],
    weights: [WEIGHTS[0] as number],
    providerIds: ["1"],
    jurisdictionId: EU,
    providerSetHash: SINGLE_SET_HASH,
    configHash: ctx.configHash0,
    timestamp: s.timestamp.toString(),
    submitter: s.subject,
    signedBundle: {
      signature: hexToBytes(s.signed.signature),
      pubkeyX: hexToBytes(s.signed.pubkeyX),
      pubkeyY: hexToBytes(s.signed.pubkeyY),
      signerPubkeyHash: hexToBytes(s.signed.signerPubkeyHash),
    },
    chainId: s.signer.chainId,
    oracleAddress: s.signer.oracle,
  });
  const circuit = await loader.load("compliance_signed");
  bbApi ??= await Barretenberg.new();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const { witness } = await new Noir(circuit as any).execute(inputs as any);
  const data = await new UltraHonkBackend(circuit.bytecode, bbApi).generateProof(witness, {
    verifierTarget: "evm",
  });
  return {
    proofType: PROOF_TYPES.COMPLIANCE_SIGNED,
    jurisdictionId: EU,
    proof: toHex(data.proof),
    publicInputs: concat(data.publicInputs.map((w) => pad(w as Hex, { size: 32 }))),
    providerSetHash: SINGLE_SET_HASH,
    timestamp: s.timestamp,
    path: "raw witness",
  };
}

async function prove07(
  ctx: Ctx,
  name: string,
  subject: Address,
): Promise<{ held: Held; signerHash: Hex }> {
  const s = await sign07(ctx, name, subject);
  return {
    held: await prove07From(ctx, s),
    signerHash: s.signed.signerPubkeyHash.toLowerCase() as Hex,
  };
}

async function prove04(ctx: Ctx, credential: IssuedCredential, timestamp: bigint): Promise<Held> {
  checkAbort();
  const bundle = await new ProofBundler(getProver(), ctx.deployment).attestation({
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
}

interface SignalsResponse {
  jurisdictionId: number;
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
}

/** A 0x09 proof over an issuer `/compliance-signals` answer (ProofBundler). */
async function prove09(ctx: Ctx, response: SignalsResponse, subject: Address): Promise<Held> {
  checkAbort();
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
  const bundle = await new ProofBundler(getProver(), ctx.deployment).complianceMultiSigned({
    jurisdictionId: response.jurisdictionId as 0 | 1 | 2 | 3 | 4,
    thresholdM: response.thresholdM,
    providerSetHash: response.providerSetHash,
    configHash: response.configHash,
    timestamp: response.timestamp,
    submitter: subject,
    slots,
  });
  return {
    proofType: PROOF_TYPES.COMPLIANCE_MULTI_SIGNED,
    jurisdictionId: response.jurisdictionId,
    proof: bundle.proof,
    publicInputs: bundle.publicInputs,
    providerSetHash: bundle.providerSetHash,
    timestamp: BigInt(response.timestamp),
    path: "ProofBundler",
  };
}

// ---------------------------------------------------------------------------
// Logs and publications
// ---------------------------------------------------------------------------

/** Logs of `event` on the Oracle in [from, to], in chunks under the RPC's range cap. */
async function scanLogs<E extends AbiEvent>(
  ctx: Ctx,
  event: E,
  fromBlock: bigint,
  toBlock: bigint,
  args?: Record<string, unknown>,
): Promise<Log<bigint, number, false, E, true>[]> {
  const found: Log<bigint, number, false, E, true>[] = [];
  for (let start = fromBlock; start <= toBlock; ) {
    const end = start + ctx.logChunk - 1n < toBlock ? start + ctx.logChunk - 1n : toBlock;
    let logs: Log<bigint, number, false, E, true>[];
    try {
      logs = (await ctx.client.getLogs({
        address: ctx.oracle,
        event,
        args,
        fromBlock: start,
        toBlock: end,
        strict: true,
      } as Parameters<PublicClient["getLogs"]>[0])) as unknown as Log<
        bigint,
        number,
        false,
        E,
        true
      >[];
    } catch (err) {
      // Public RPCs cap eth_getLogs ranges (sepolia.base.org: 200 blocks); shrink to the cap.
      const text = err instanceof Error ? err.message : String(err);
      const cap = /limited to a (\d+) range/.exec(text)?.[1];
      if (!/range/i.test(text) || ctx.logChunk === 1n) throw err;
      ctx.logChunk = cap ? BigInt(cap) : ctx.logChunk / 2n;
      continue;
    }
    found.push(...logs);
    start = end + 1n;
  }
  return found;
}

async function publications(
  ctx: Ctx,
  fromBlock: bigint,
  root?: Hex,
  toBlock?: bigint,
): Promise<Publication[]> {
  const logs = await scanLogs(
    ctx,
    ROOT_PUBLISHED,
    fromBlock,
    toBlock ?? (await ctx.client.getBlockNumber()),
    root ? { root } : undefined,
  );
  return logs.map((l) => ({
    providerId: l.args.providerId,
    root: l.args.root,
    tx: l.transactionHash,
    blockNumber: l.blockNumber,
    blockHash: l.blockHash,
    logIndex: l.logIndex,
  }));
}

/** The publication of `root`, found from its registeredAt (binary search on block time). */
async function publicationOf(ctx: Ctx, root: Hex): Promise<Publication> {
  const { registeredAt } = await oracleRead<{ registeredAt: bigint }>(ctx, "getCredentialRoot", [
    root,
  ]);
  let lo = DEPLOY_BLOCK[HOME] as bigint;
  const head = await ctx.client.getBlockNumber({ cacheTime: 0 });
  let hi = head;
  while (lo < hi) {
    const mid = (lo + hi) / 2n;
    if ((await ctx.client.getBlock({ blockNumber: mid })).timestamp < registeredAt) lo = mid + 1n;
    else hi = mid;
  }
  const end = lo + ctx.logChunk - 1n;
  const [pub] = await publications(ctx, lo, root, end < head ? end : head);
  if (!pub) throw new Error(`no CredentialRootPublished for ${root} from block ${lo.toString()}`);
  return pub;
}

/** `eth_call` a publication transaction again from its sender. */
async function replayPublication(
  ctx: Ctx,
  pub: Publication,
): Promise<{ observed: string; window: [bigint, bigint]; from: Address }> {
  const tx = await ctx.client.getTransaction({ hash: pub.tx });
  if (!tx.to || getAddress(tx.to) !== ctx.oracle)
    throw new Error(`${pub.tx} is not a direct call to the Oracle`);
  const decoded = decodeFunctionData({ abi: ORACLE_ABI, data: tx.input });
  if (decoded.functionName !== "publishCredentialRoot")
    throw new Error(`${pub.tx} is ${decoded.functionName}`);
  const args = decoded.args as readonly unknown[];
  const observed = await callAs(
    ctx.client,
    ctx.oracle,
    ORACLE_ABI,
    "publishCredentialRoot",
    [...args],
    getAddress(tx.from),
  );
  return { observed, window: [args[3] as bigint, args[4] as bigint], from: getAddress(tx.from) };
}

/**
 * Attestations minted in [from, to] by a 0x07 or 0x09 proof that carries `signerHash`,
 * including K9 if the submitter never received its receipt.
 */
async function attestationsBySigner(
  ctx: Ctx,
  signerHash: Hex,
  fromBlock: bigint,
  toBlock: bigint,
): Promise<{ hashes: Set<Hex>; unresolved: string[] }> {
  const logs = await scanLogs(ctx, COMPLIANCE_VERIFIED, fromBlock, toBlock);
  const hashes = new Set<Hex>();
  const unresolved: string[] = [];
  const txs = new Map<Hex, readonly { type: number; proof: Hex; inputs: Hex }[]>();
  for (const l of logs) {
    const type = l.args.proofType;
    if (type !== PROOF_TYPES.COMPLIANCE_SIGNED && type !== PROOF_TYPES.COMPLIANCE_MULTI_SIGNED)
      continue;
    try {
      let entries = txs.get(l.transactionHash);
      if (!entries) {
        const tx = await ctx.client.getTransaction({ hash: l.transactionHash });
        const decoded = decodeFunctionData({ abi: ORACLE_ABI, data: tx.input });
        const a = decoded.args as readonly unknown[];
        entries =
          decoded.functionName === "submitCompliance"
            ? [{ type: Number(a[1]), proof: a[2] as Hex, inputs: a[3] as Hex }]
            : decoded.functionName === "submitComplianceBatch"
              ? (a[1] as readonly number[]).map((t, i) => ({
                  type: Number(t),
                  proof: (a[2] as readonly Hex[])[i] as Hex,
                  inputs: (a[3] as readonly Hex[])[i] as Hex,
                }))
              : [];
        txs.set(l.transactionHash, entries);
      }
      let matched = false;
      for (const e of entries) {
        const hash = keccak256(
          encodePacked(
            ["bytes", "uint8", "uint256", "address"],
            [e.proof, e.type, BigInt(HOME), ctx.oracle],
          ),
        );
        if (hash !== l.args.proofHash) continue;
        matched = true;
        const words = e.type === PROOF_TYPES.COMPLIANCE_SIGNED ? [5] : [6, 7, 8, 9, 10];
        if (words.some((w) => wordAt(e.inputs, w).toLowerCase() === signerHash)) hashes.add(hash);
      }
      if (!matched) throw new Error("no matching direct submission");
    } catch (error) {
      unresolved.push(`${l.transactionHash}: ${String(error)}`);
    }
  }
  return { hashes, unresolved };
}

// ---------------------------------------------------------------------------
// Issuer client (the widget wire format, signed by the submitter keystore)
// ---------------------------------------------------------------------------

interface HttpResult {
  status: number;
  body: string;
  json: Record<string, unknown> | undefined;
  retryAfter: string | null;
}

const issuerOrigin = (ctx: Ctx): string => new URL(ctx.cfg.issuer as string).origin;

async function httpCall(
  ctx: Ctx,
  method: "GET" | "POST",
  path: string,
  body?: unknown,
): Promise<HttpResult> {
  try {
    const response = await fetch(new URL(path, issuerOrigin(ctx)), {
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
}

const httpSummary = (r: HttpResult): string =>
  r.status === 0
    ? `no answer (${r.body.slice(0, 120)})`
    : `${String(r.status)} ${String(r.json?.code ?? "")}`.trim();

/** Fail closed means no answer or a server-side refusal, never a 2xx-4xx a bad request earns. */
const failedClosed = (r: HttpResult): boolean =>
  (r.status === 0 || r.status >= 500) && r.json?.credentialRoot === undefined;

async function signedRequest(
  ctx: Ctx,
  kind: "credential" | "signals",
  opts: { jurisdictionId?: number; issuedAt?: bigint } = {},
): Promise<Record<string, unknown>> {
  const holder = needSubmitter(ctx);
  const origin = issuerOrigin(ctx);
  const issuedAt = opts.issuedAt ?? (await chainNow(ctx));
  const nonce = toHex(randomBytes(32));
  const request: Record<string, unknown> = {
    issuer: origin,
    chainId: HOME,
    oracle: ctx.oracle,
    holder,
    ...(kind === "signals" ? { jurisdictionId: opts.jurisdictionId ?? EU } : {}),
    nonce,
    issuedAt: Number(issuedAt),
  };
  const message = [
    kind === "credential" ? "Xochi credential request" : "Xochi compliance signals request",
    `Issuer: ${origin}`,
    `Chain: ${String(HOME)}`,
    `Oracle: ${ctx.oracle}`,
    `Holder: ${holder}`,
    ...(kind === "signals" ? [`Jurisdiction: ${String(opts.jurisdictionId ?? EU)}`] : []),
    `Nonce: ${nonce}`,
    `Issued at: ${String(issuedAt)}`,
  ].join("\n");
  const signature = cast([
    "wallet",
    "sign",
    ...keystoreArgs(ctx, ctx.cfg.keystores?.submitter as string),
    message,
  ]);
  return { ...request, signature };
}

function toCredential(json: Record<string, unknown>): IssuedCredential {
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
}

/** Request a credential; the issuer publishes a new root. Throws unless 200. */
async function issue(
  ctx: Ctx,
): Promise<{ credential: IssuedCredential; request: Record<string, unknown> }> {
  checkAbort();
  const request = await signedRequest(ctx, "credential");
  const r = await httpCall(ctx, "POST", "/credentials", request);
  if (r.status === 202)
    throw new Error(
      "Unsupported deferred issuance: provider 1 must return the credential synchronously (HTTP 200)",
    );
  if (r.status !== 200 || !r.json)
    throw new Error(`issuer /credentials: ${httpSummary(r)} ${r.body.slice(0, 200)}`);
  if (
    r.json.providerId !== "1" ||
    String(r.json.submitter).toLowerCase() !== needSubmitter(ctx).toLowerCase()
  )
    throw new Error("issuer /credentials: expected provider 1 credential for this submitter");
  const credential = toCredential(r.json);
  // The issuer may use another RPC than this run; wait until the root reads back.
  await waitFor(
    () => oracleRead<boolean>(ctx, "isValidCredentialRoot", [credential.credentialRoot]),
    (v) => v,
    `issuer root ${credential.credentialRoot}`,
  );
  return { credential, request };
}

const healthz = (ctx: Ctx): Promise<HttpResult> => httpCall(ctx, "GET", "/healthz");
const slotsOf = (r: HttpResult): string =>
  ((r.json?.slots as { providerId: string }[] | undefined) ?? [])
    .map((s) => s.providerId)
    .join(",");
const healthField = (r: HttpResult, group: "checks" | "signalProviders", key: string): string =>
  String(((r.json?.[group] ?? {}) as Record<string, string>)[key]);

// ======================================================================================
// X. Preflight (every run; the whole dry run with the reads of S and W)
// ======================================================================================

/** Returns the ids of failed checks that mean the chain holds state a run left behind. */
async function preflight(ctx: Ctx, prevKeys: Hex[]): Promise<string[]> {
  const state: string[] = [];
  const stateCheck = (
    id: string,
    criterion: string,
    title: string,
    expected: string,
    observed: string,
  ): void => {
    check(id, criterion, title, expected, observed);
    if (observed !== expected) state.push(id);
  };

  // X0: the pinned v4 build must match the deployed code.
  {
    const manifest = JSON.parse(
      readFileSync(resolve(BUILD_ROOT, "docs/audit/build-manifest.json"), "utf8"),
    ) as {
      contracts: Record<string, { runtimeKeccak: Hex }>;
    };
    const rows: string[] = [];
    for (const [name, address] of [
      ["ERC8262Oracle", ctx.oracle],
      ["ERC8262Verifier", ctx.router],
    ] as const) {
      const artifact = JSON.parse(
        readFileSync(resolve(BUILD_ROOT, `out/${name}.sol/${name}.json`), "utf8"),
      ) as {
        deployedBytecode: {
          object: Hex;
          immutableReferences?: Record<string, { start: number; length: number }[]>;
        };
      };
      const local = artifact.deployedBytecode.object.replace(
        /__\$[0-9a-f]{34}\$__/g,
        "0".repeat(40),
      ) as Hex;
      const code = await ctx.client.getCode({ address });
      if (!code) throw new Error(`no code at ${address}`);
      const bytes = hexToBytes(code);
      for (const refs of Object.values(artifact.deployedBytecode.immutableReferences ?? {}))
        for (const { start, length } of refs) bytes.fill(0, start, start + length);
      const deployed = keccak256(bytes);
      rows.push(
        `${name} ${String(deployed === keccak256(local))} ${String(deployed === manifest.contracts[name]?.runtimeKeccak)}`,
      );
    }
    stateCheck(
      "X0",
      "code",
      "deployed runtime (immutables masked) = the v4 build's out/ = build-manifest.json, Oracle and router",
      "ERC8262Oracle true true; ERC8262Verifier true true",
      rows.join("; "),
    );
  }

  check(
    "X1",
    "record",
    "Oracle.verifier() is the recorded router",
    ctx.router,
    getAddress(await oracleRead<Address>(ctx, "verifier")),
  );
  {
    const roleIds = {
      GUARDIAN: await oracleRead<Hex>(ctx, "GUARDIAN_ROLE"),
      REGISTRAR: await oracleRead<Hex>(ctx, "REGISTRAR_ROLE"),
      CONFIG: await oracleRead<Hex>(ctx, "CONFIG_ROLE"),
    };
    const held = async (
      target: "Oracle" | "router",
      role: keyof typeof roleIds,
      who: Address,
    ): Promise<string> =>
      String(
        target === "Oracle"
          ? await oracleRead<boolean>(ctx, "hasRole", [roleIds[role], who])
          : await routerRead<boolean>(ctx, "hasRole", [roleIds[role], who]),
      );
    const { roles } = ctx;
    check(
      "X2a",
      "roles",
      "Oracle.owner() and router.owner() are the recorded owner",
      `${roles.owner} ${roles.owner}`,
      `${getAddress(await oracleRead<Address>(ctx, "owner"))} ${getAddress(await routerRead<Address>(ctx, "owner"))}`,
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
    if (await oracleRead<boolean>(ctx, "paused")) paused.push("Oracle");
    if (await routerRead<boolean>(ctx, "paused")) paused.push("router");
    for (let t = 1; t <= 9; t += 1) {
      if (await oracleRead<boolean>(ctx, "isProofTypePaused", [t]))
        paused.push(`Oracle type ${String(t)}`);
      if (await routerRead<boolean>(ctx, "isProofTypePaused", [t]))
        paused.push(`router type ${String(t)}`);
    }
    stateCheck(
      "X3",
      "pause",
      "pause flags (global and types 1-9, Oracle and router)",
      "none",
      paused.length ? paused.join(", ") : "none",
    );
  }
  {
    const recorded = ctx.deployment.contracts.proofTypeVerifiers;
    const issues: string[] = [];
    const versions: string[] = [];
    for (const [name, t] of Object.entries(PROOF_TYPES) as [keyof typeof recorded, number][]) {
      const current = getAddress(await routerRead<Address>(ctx, "getVerifier", [t]));
      const version = await routerRead<bigint>(ctx, "getVerifierVersion", [t]);
      const [pending] = await routerRead<[Address, bigint, Hex]>(ctx, "getPendingVerifier", [t]);
      versions.push(`${String(t)}:v${version.toString()}`);
      if (getAddress(recorded[name]) !== current)
        issues.push(`${name} current ${current} not recorded`);
      if (pending !== zeroAddress) issues.push(`${name} proposal pending (${pending})`);
      for (let v = 1n; v <= version; v += 1n)
        if (await routerRead<boolean>(ctx, "isVersionRevoked", [t, v]))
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
    const cur = await oracleRead<Hex>(ctx, "providerConfigHash");
    if (cur !== ctx.configHash0) issues.push(`providerConfigHash ${cur}`);
    for (const { hash } of ctx.deployment.providerConfig.providerSetHashes ?? [])
      if (!(await oracleRead<boolean>(ctx, "isValidProviderSetHash", [ctx.configHash0, hash])))
        issues.push(`set ${hash} unbound`);
    for (const p of ctx.deployment.providers) {
      const sp = await oracleRead<bigint>(ctx, "signerProvider", [p.signerPubkeyHash]);
      if (sp !== BigInt(p.id)) issues.push(`provider ${String(p.id)} signer -> ${sp.toString()}`);
      const cs = getAddress(await oracleRead<Address>(ctx, "getCredentialSigner", [BigInt(p.id)]));
      if (cs !== getAddress(p.credentialSigner))
        issues.push(`provider ${String(p.id)} credential signer ${cs}`);
      const pub = getAddress(
        await oracleRead<Address>(ctx, "getProviderPublisher", [BigInt(p.id)]),
      );
      if (pub !== getAddress(p.publisher)) issues.push(`provider ${String(p.id)} publisher ${pub}`);
    }
    stateCheck(
      "X5",
      "registry",
      "config, provider sets, signer keys, credential signers, publishers = record",
      "ok",
      issues.length ? issues.join("; ") : "ok",
    );
    const denied: string[] = [];
    for (const id of DENY_CHECK_IDS)
      if (await oracleRead<boolean>(ctx, "isProviderDenied", [id])) denied.push(id.toString());
    stateCheck(
      "X5d",
      "registry",
      `isProviderDenied for providers ${DENY_CHECK_IDS.join(", ")}`,
      "none",
      denied.length ? denied.join(", ") : "none",
    );
  }
  check(
    "X6",
    "constants",
    "MAX_PROOF_AGE CREDENTIAL_ROOT_TTL attestationTTL VERIFIER_TIMELOCK REVOCATION_TIMELOCK",
    `${MAX_PROOF_AGE.toString()} ${CREDENTIAL_ROOT_TTL.toString()} ${ATTESTATION_TTL.toString()} ${VERIFIER_TIMELOCK.toString()} ${REVOCATION_TIMELOCK.toString()}`,
    [
      await oracleRead<bigint>(ctx, "MAX_PROOF_AGE"),
      await oracleRead<bigint>(ctx, "CREDENTIAL_ROOT_TTL"),
      await oracleRead<bigint>(ctx, "attestationTTL"),
      await routerRead<bigint>(ctx, "VERIFIER_TIMELOCK"),
      await routerRead<bigint>(ctx, "REVOCATION_TIMELOCK"),
    ]
      .map(String)
      .join(" "),
  );
  {
    // Each drill's admin call `eth_call`ed from its holder: the role mapping, not key custody.
    const { roles, oracle, router } = ctx;
    const provider1 = ctx.deployment.providers.find((p) => p.id === 1);
    if (!provider1) throw new Error("deployment has no provider 1");
    const v1 = getAddress(await routerRead<Address>(ctx, "getVerifier", [1]));
    const v1Version = await routerRead<bigint>(ctx, "getVerifierVersion", [1]);
    const v1Code = await ctx.client.getCode({ address: v1 });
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
        [1n, getAddress(provider1.credentialSigner)],
        "success",
      ],
      [
        "X7g",
        "REGISTRAR setProviderPublisher(1, current)",
        oracle,
        roles.registrar,
        ORACLE_ABI,
        "setProviderPublisher",
        [1n, getAddress(provider1.publisher)],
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
      [
        "X7l",
        "GUARDIAN denyProvider(2)",
        oracle,
        roles.guardian,
        ORACLE_ABI,
        "denyProvider",
        [2n],
        "success",
      ],
    ];
    for (const [id, title, target, from, abi, fn, args, expected] of sims)
      checkCall(
        id,
        "role mapping",
        title,
        expected,
        await callAs(ctx.client, target, abi, fn, args, from),
        "read",
      );
  }
  {
    // Gas for the live sections asked for (all of them in a dry run), 3x the current price.
    const gasPrice = await ctx.client.getGasPrice();
    if (gasPrice <= 0n) throw new Error("X8: unavailable gas price");
    const live = DRY ? Object.keys(TX_PLAN) : [...SECTIONS].filter((s) => s in TX_PLAN);
    const rows: string[] = [];
    let short = false;
    const reserved = new Map<Address, bigint>();
    const who: [string, Address | null, "guardian" | "registrar" | "submitter", bigint][] = [
      ["guardian", ctx.roles.guardian, "guardian", ADMIN_GAS],
      ["registrar", ctx.roles.registrar, "registrar", ADMIN_GAS],
      ["submitter", ctx.submitter, "submitter", SUBMIT_GAS],
    ];
    for (const [label, address, key, gas] of who) {
      if (!address) continue;
      const txs = live.reduce((n, s) => n + (TX_PLAN[s]?.[key] ?? 0), 0);
      if (txs === 0) continue;
      const needWei = (reserved.get(address) ?? 0n) + BigInt(txs) * gas * gasPrice * 3n;
      reserved.set(address, needWei);
      const have = await ctx.client.getBalance({ address });
      if (have < needWei) short = true;
      rows.push(`${label} ${String(txs)} tx: need ${needWei.toString()}, have ${have.toString()}`);
    }
    record({
      id: "X8",
      criterion: "gas",
      title: `role balances for sections ${live.join("") || "none"} at gas price ${gasPrice.toString()} wei (x3)`,
      expected: "every role holds what its transactions need",
      observed: rows.join("; ") || "no live transactions",
      outcome: short ? "FAIL" : "pass",
      path: "read",
    });
    requireFunding(short, DRY);
  }
  if (!DRY && [..."ROW"].some(section)) {
    const provider = ctx.deployment.providers.find((p) => p.id === 1);
    if (!provider) throw new Error("Deployment lacks provider 1");
    const h = await healthz(ctx);
    requireTestIssuer(h.status, h.json, HOME, provider, section("O") || section("W"));
    check(
      "X10",
      "issuer",
      "provider 1 test issuer on the selected chain",
      "ok",
      String(h.json?.status),
      "issuer",
    );
  }
  {
    // X9: no signer key a drill registered is still authorized (this file's and the daemon's).
    const keys = new Set<Hex>(prevKeys.map((k) => k.toLowerCase() as Hex));
    if (!DRY && section("K") && ctx.cfg.signers?.p2new) {
      const probe = await callDaemon("p2new", ctx.cfg.signers.p2new, "/sign", {
        proofType: 7,
        chainId: ctx.cfg.signers.p2new.chainId,
        oracleAddress: ctx.cfg.signers.p2new.oracle,
        providerSetHash: SINGLE_SET_HASH,
        signals: SIGNALS,
        weights: WEIGHTS,
        timestamp: (await chainNow(ctx)).toString(),
        submitter: PROBE_SUBMITTER,
      });
      keys.add(probe.signerPubkeyHash.toLowerCase() as Hex);
    }
    for (const k of keys) ctx.drillKeys.add(k);
    const live: string[] = [];
    for (const hash of ctx.drillAttestations)
      if (!(await oracleRead<boolean>(ctx, "isAttestationRevoked", [hash])))
        live.push(`attestation ${hash} not revoked`);
    for (const k of keys) {
      const p = await oracleRead<bigint>(ctx, "signerProvider", [k]);
      if (p !== 0n) live.push(`${k} -> ${p.toString()}`);
    }
    stateCheck(
      "X9",
      "drill keys",
      `registered drill keys or unrevoked drill attestations (${keys.size} keys, ${ctx.drillAttestations.size} attestations)`,
      "none",
      live.length ? live.join("; ") : "none",
    );
  }
  return state;
}

// ======================================================================================
// S. Stale proof
// ======================================================================================

interface Q28 {
  holder: Address;
  heldProof: { proof: Hex; publicInputs: Hex; liveExpiryCheckAfter: string; expected: string };
  credentialRoot: Hex;
  revokedRoot: Hex;
  results: { id: string; tx?: Hex }[];
}

const loadQ28 = (): Q28 =>
  JSON.parse(readFileSync(resolve(REPO_ROOT, Q28_RESULTS[HOME] as string), "utf8")) as Q28;

async function staleProof(ctx: Ctx): Promise<void> {
  const q28 = loadQ28();
  const pinned = await ctx.client.getBlock({ blockTag: "latest" });
  const now = pinned.timestamp;
  // S1: a real 0x04 proof made on 2026-12-07: stale now, its root expired after 48 h.
  {
    const after = BigInt(q28.heldProof.liveExpiryCheckAfter);
    const observed = await callAs(
      ctx.client,
      ctx.oracle,
      ORACLE_ABI,
      "submitCompliance",
      [EU, PROOF_TYPES.ATTESTATION, q28.heldProof.proof, q28.heldProof.publicInputs, BYTES32_ZERO],
      q28.holder,
      pinned.number,
    );
    checkCall(
      "S1",
      "stale proof",
      `28-v4 held 0x04 proof from ${q28.holder} at block ${pinned.number.toString()} (root expiry check after ${after.toString()})`,
      now >= after ? q28.heldProof.expected : "ProofTimestampStale(",
      observed,
      "read",
    );
  }
  // S2: 28-v4 K1's attestation: live until expiresAt, then invalid but not revoked.
  {
    const k1 = q28.results.find((r) => r.id === "K1")?.tx;
    if (!k1) throw new Error(`${Q28_RESULTS[HOME] as string}: no K1 tx`);
    const proofHash = proofHashOf(await ctx.client.getTransactionReceipt({ hash: k1 }));
    const att = await oracleRead<{ expiresAt: bigint }>(
      ctx,
      "getHistoricalProof",
      [proofHash],
      pinned.number,
    );
    const valid = await oracleRead<boolean>(ctx, "isAttestationValid", [proofHash], pinned.number);
    const revoked = await oracleRead<boolean>(
      ctx,
      "isAttestationRevoked",
      [proofHash],
      pinned.number,
    );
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
        ctx,
        "getCredentialRoot",
        [root],
        pinned.number,
      );
      wants.push(String(!info.revoked && now <= info.registeredAt + CREDENTIAL_ROOT_TTL));
      reads.push(
        String(await oracleRead<boolean>(ctx, "isValidCredentialRoot", [root], pinned.number)),
      );
    }
    check(
      "S3",
      "expired credential root",
      `isValidCredentialRoot of 28-v4 root A ${q28.credentialRoot} and revoked root B ${q28.revokedRoot}, block time ${now.toString()}`,
      wants.join(" "),
      reads.join(" "),
    );
  }
  if (DRY) return;
  // A throwaway subject: eth_call and impersonated fork sends need no key.
  const subject = privateKeyToAccount(generatePrivateKey()).address;
  const stale = await prove01(ctx, subject, (await chainNow(ctx)) - MAX_PROOF_AGE - 60n);
  checkCall(
    "S4",
    "stale proof",
    "0x01 proof dated MAX_PROOF_AGE + 60 s before the head",
    "ProofTimestampStale(",
    await callAs(
      ctx.client,
      ctx.oracle,
      ORACLE_ABI,
      "submitCompliance",
      submitArgs(stale),
      subject,
    ),
    "prover",
  );
  const fork = await forkHead(ctx);
  try {
    const fcall = (held: Held): Promise<string> =>
      callAs(fork.client, ctx.oracle, ORACLE_ABI, "submitCompliance", submitArgs(held), subject);
    const fr = <T>(fn: string, args: unknown[]): Promise<T> =>
      read<T>(fork.client, ctx.oracle, ORACLE_ABI, fn, args);
    const t0 = await fork.now();
    const first = await prove01(ctx, subject, t0);
    const held = await prove01(ctx, subject, t0);
    checkCall(
      "S5",
      "stale proof",
      "fork: fresh held 0x01 proof (control)",
      "success",
      await fcall(held),
      "anvil fork",
    );
    const hash = await submitFork(ctx, fork, subject, first);
    const t1 = await fork.warp(MAX_PROOF_AGE + 1n);
    checkCall(
      "S6",
      "stale proof",
      `fork: the held proof delivered MAX_PROOF_AGE + 1 s later (block time ${t1.toString()})`,
      "ProofTimestampStale(",
      await fcall(held),
      "anvil fork",
    );
    const before = await fr<boolean>("isAttestationValid", [hash]);
    const att = await fr<{ expiresAt: bigint }>("getHistoricalProof", [hash]);
    await fork.warp(att.expiresAt - (await fork.now()) + 1n);
    const [slot] = await fr<[boolean, unknown]>("checkCompliance", [subject, EU]);
    check(
      "S7",
      "expired attestation",
      "fork: attestation submitted at t0, then the clock past expiresAt: isAttestationValid before, after; isAttestationRevoked; checkCompliance(subject, EU)",
      "true false false false",
      `${String(before)} ${String(await fr<boolean>("isAttestationValid", [hash]))} ${String(await fr<boolean>("isAttestationRevoked", [hash]))} ${String(slot)}`,
      "anvil fork",
    );
  } finally {
    fork.stop();
  }
}

// ======================================================================================
// P. Pause (GUARDIAN, live)
// ======================================================================================

async function pause(ctx: Ctx): Promise<void> {
  const from = needSubmitter(ctx);
  const { oracle, router } = ctx;
  const pausedState = async (): Promise<string> =>
    [
      await oracleRead<boolean>(ctx, "paused"),
      await oracleRead<boolean>(ctx, "isProofTypePaused", [1]),
      await routerRead<boolean>(ctx, "paused"),
      await routerRead<boolean>(ctx, "isProofTypePaused", [1]),
    ]
      .map(String)
      .join(" ");
  const a = await prove01(ctx, from, await chainNow(ctx));
  const hashA = await submitLive(ctx, "P1", "setup", "0x01 attestation A before any pause", a);
  if (!hashA) throw new Error("P1 failed");
  const b = await prove01(ctx, from, await chainNow(ctx));
  const callB = (): Promise<string> =>
    callAs(ctx.client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(b), from);
  const expectB = async (id: string, title: string, expected: string): Promise<void> => {
    checkCall(
      id,
      "pause",
      title,
      expected,
      await eventually(callB, (o) => o.startsWith(expected)),
      "prover",
    );
  };
  const readsStayCorrect = async (id: string, routerPaused: boolean): Promise<void> => {
    const [slot, att] = await oracleRead<[boolean, { proofHash: Hex }]>(ctx, "checkCompliance", [
      from,
      EU,
    ]);
    const valid = await oracleRead<boolean>(ctx, "isAttestationValid", [hashA]);
    let verify: string;
    try {
      verify = String(await routerRead<boolean>(ctx, "verifyProof", [1, b.proof, b.publicInputs]));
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
  try {
    await expectB("P2", "held proof B before the drill (control)", "success");
    await admin(ctx, "P3", "pause", "guardian", oracle, "Oracle.pause()", ["pause()"]);
    await expectB("P4", "B while the Oracle is paused", "ContractPaused()");
    checkCall(
      "P5",
      "pause",
      "submitComplianceBatch([B]) while the Oracle is paused",
      "ContractPaused()",
      await callAs(
        ctx.client,
        oracle,
        ORACLE_ABI,
        "submitComplianceBatch",
        [EU, [b.proofType], [b.proof], [b.publicInputs], [b.providerSetHash]],
        from,
      ),
      "prover",
    );
    await readsStayCorrect("P6", false);
    await admin(ctx, "P7", "pause", "guardian", oracle, "Oracle.unpause()", ["unpause()"]);
    await expectB("P8", "B after Oracle.unpause()", "success");
    await admin(ctx, "P9", "pause", "guardian", oracle, "Oracle.pauseProofType(1)", [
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
        ctx.client,
        oracle,
        ORACLE_ABI,
        "submitCompliance",
        [EU, PROOF_TYPES.RISK_SCORE, "0x", "0x", BYTES32_ZERO],
        from,
      ),
      "crafted",
    );
    await readsStayCorrect("P12", false);
    await admin(ctx, "P13", "pause", "guardian", oracle, "Oracle.unpauseProofType(1)", [
      "unpauseProofType(uint8)",
      "1",
    ]);
    await expectB("P14", "B after Oracle.unpauseProofType(1)", "success");
    await admin(ctx, "P15", "pause", "guardian", router, "router.pause()", ["pause()"]);
    await expectB(
      "P16",
      "B while the router is paused (resolveVerifier refuses)",
      "ContractPaused()",
    );
    await readsStayCorrect("P17", true);
    await admin(ctx, "P18", "pause", "guardian", router, "router.unpause()", ["unpause()"]);
    await expectB("P19", "B after router.unpause()", "success");
    await admin(ctx, "P20", "pause", "guardian", router, "router.pauseProofType(1)", [
      "pauseProofType(uint8)",
      "1",
    ]);
    await expectB("P21", "B while the router pauses type 1", "ProofTypePaused(1)");
    await admin(ctx, "P22", "pause", "guardian", router, "router.unpauseProofType(1)", [
      "unpauseProofType(uint8)",
      "1",
    ]);
    await expectB("P23", "B after router.unpauseProofType(1)", "success");
    checkCall(
      "P24",
      "pause",
      "Oracle.pause() from the submitter (no role)",
      "NotRole(",
      await callAs(ctx.client, oracle, ORACLE_ABI, "pause", [], from),
      "crafted",
    );
    await submitLive(ctx, "P25", "pause", "B submitted after every pause is lifted", b);
  } finally {
    const restore = { restore: true };
    const errors = await restoreEach([
      [
        "Oracle.unpause",
        async () => {
          await settle(ctx, "guardian");
          if (await oracleRead<boolean>(ctx, "paused"))
            await admin(
              ctx,
              "P90",
              "restore",
              "guardian",
              oracle,
              "Oracle.unpause()",
              ["unpause()"],
              restore,
            );
        },
      ],
      [
        "Oracle.unpauseProofType(1)",
        async () => {
          await settle(ctx, "guardian");
          if (await oracleRead<boolean>(ctx, "isProofTypePaused", [1]))
            await admin(
              ctx,
              "P91",
              "restore",
              "guardian",
              oracle,
              "Oracle.unpauseProofType(1)",
              ["unpauseProofType(uint8)", "1"],
              restore,
            );
        },
      ],
      [
        "router.unpause",
        async () => {
          await settle(ctx, "guardian");
          if (await routerRead<boolean>(ctx, "paused"))
            await admin(
              ctx,
              "P92",
              "restore",
              "guardian",
              router,
              "router.unpause()",
              ["unpause()"],
              restore,
            );
        },
      ],
      [
        "router.unpauseProofType(1)",
        async () => {
          await settle(ctx, "guardian");
          if (await routerRead<boolean>(ctx, "isProofTypePaused", [1]))
            await admin(
              ctx,
              "P93",
              "restore",
              "guardian",
              router,
              "router.unpauseProofType(1)",
              ["unpauseProofType(uint8)", "1"],
              restore,
            );
        },
      ],
    ]);
    await settle(ctx, "guardian");
    check(
      "P99",
      "restore",
      "paused: Oracle, Oracle type 1, router, router type 1",
      "false false false false",
      await eventually(pausedState, (s) => s === "false false false false").catch((e: unknown) =>
        String(e),
      ),
    );
    rethrowRestore("P", errors);
  }
}

// ======================================================================================
// D. Provider denial (GUARDIAN, live)
// ======================================================================================

async function deny(ctx: Ctx): Promise<void> {
  const from = needSubmitter(ctx);
  const { oracle } = ctx;
  const denied = (id: bigint): Promise<boolean> =>
    oracleRead<boolean>(ctx, "isProviderDenied", [id]);
  const a = await prove01(ctx, from, await chainNow(ctx));
  const hashA = await submitLive(ctx, "D1", "setup", "0x01 attestation A before any denial", a);
  if (!hashA) throw new Error("D1 failed");
  const b = await prove01(ctx, from, await chainNow(ctx));
  const callB = (): Promise<string> =>
    callAs(ctx.client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(b), from);
  const expectB = async (id: string, title: string, expected: string): Promise<void> => {
    checkCall(
      id,
      "deny",
      title,
      expected,
      await eventually(callB, (o) => o.startsWith(expected)),
      "prover",
    );
  };
  try {
    await expectB("D2", "held proof B (config 1-3) before the drill (control)", "success");
    await admin(ctx, "D3", "deny", "guardian", oracle, "denyProvider(2)", [
      "denyProvider(uint256)",
      "2",
    ]);
    check(
      "D4",
      "deny",
      "isProviderDenied(2)",
      "true",
      String(
        await eventually(
          () => denied(2n),
          (v) => v,
        ),
      ),
    );
    await expectB("D5", "B while provider 2 (in B's config) is denied", "ProviderDenied(2)");
    {
      const [slot, att] = await oracleRead<[boolean, { proofHash: Hex }]>(ctx, "checkCompliance", [
        from,
        EU,
      ]);
      check(
        "D6",
        "reads during denial",
        "checkCompliance(submitter, EU) valid and holds A; isAttestationValid(A)",
        `true ${hashA} true`,
        `${String(slot)} ${att.proofHash} ${String(await oracleRead<boolean>(ctx, "isAttestationValid", [hashA]))}`,
      );
    }
    await admin(ctx, "D7", "deny", "guardian", oracle, "undenyProvider(2)", [
      "undenyProvider(uint256)",
      "2",
    ]);
    await expectB("D8", "B after undenyProvider(2)", "success");
    await admin(ctx, "D9", "deny", "guardian", oracle, "denyProvider(4) (outside the config)", [
      "denyProvider(uint256)",
      "4",
    ]);
    await expectB("D10", "B while provider 4 is denied (no effect on config 1-3)", "success");
    await admin(ctx, "D11", "deny", "guardian", oracle, "undenyProvider(4)", [
      "undenyProvider(uint256)",
      "4",
    ]);
  } finally {
    const errors = await restoreEach(
      [2n, 4n].map((id): [string, () => Promise<unknown>] => [
        `undenyProvider(${id.toString()})`,
        async () => {
          await settle(ctx, "guardian");
          if (await denied(id))
            await admin(
              ctx,
              `D9${id.toString()}`,
              "restore",
              "guardian",
              oracle,
              `undenyProvider(${id.toString()})`,
              ["undenyProvider(uint256)", id.toString()],
              { restore: true },
            );
        },
      ]),
    );
    await settle(ctx, "guardian");
    check(
      "D99",
      "restore",
      "isProviderDenied(2), isProviderDenied(4) after the drill",
      "false false",
      await eventually(
        async () => `${String(await denied(2n))} ${String(await denied(4n))}`,
        (s) => s === "false false",
      ).catch((e: unknown) => String(e)),
    );
    rethrowRestore("D", errors);
  }
}

// ======================================================================================
// K. Signer key rotation through an overlap (REGISTRAR, GUARDIAN; daemons p2, p2new)
// ======================================================================================

async function keyRotation(ctx: Ctx): Promise<void> {
  const from = needSubmitter(ctx);
  const { oracle } = ctx;
  const p2 = ctx.deployment.providers.find((p) => p.id === 2);
  if (!p2) throw new Error("deployment has no provider 2");
  const oldHash = p2.signerPubkeyHash.toLowerCase() as Hex;
  const providerOf = (hash: Hex): Promise<bigint> =>
    oracleRead<bigint>(ctx, "signerProvider", [hash]);
  if ((await providerOf(oldHash)) !== 2n)
    throw new Error(`provider 2's key ${oldHash} is not registered to 2`);
  // Four proofs, stamped in the order they are submitted (the EU slot ratchets on them).
  const old1 = await prove07(ctx, "p2", from);
  if (old1.signerHash !== oldHash)
    throw new Error(`p2 daemon key ${old1.signerHash} is not provider 2's ${oldHash}`);
  const new0 = await prove07(ctx, "p2new", from);
  const newHash = new0.signerHash;
  if (newHash === oldHash) throw new Error("p2new signs with provider 2's registered key");
  if ((await providerOf(newHash)) !== 0n)
    throw new Error(`p2new ${newHash} is already registered; revoke it first`);
  // Persist the key before registering it: a killed run still names it for the next preflight.
  ctx.drillKeys.add(newHash);
  writeResults(ctx, true, "K in progress");
  const settled = (hash: Hex, want: bigint): Promise<bigint> =>
    waitFor(
      () => providerOf(hash),
      (v) => v === want,
      `signerProvider(${hash}) = ${want}`,
    );
  const callHeld = (held: Held): Promise<string> =>
    callAs(ctx.client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held), from);
  const revoked = (h: Hex) => oracleRead<boolean>(ctx, "isAttestationRevoked", [h]);
  const invalidate = (h: Hex, id: string): Promise<void> =>
    ensureRevoked(
      () => settle(ctx, "guardian"),
      () => revoked(h),
      () =>
        admin(
          ctx,
          id,
          "restore",
          "guardian",
          oracle,
          `invalidateAttestation(${h}) (p2new)`,
          ["invalidateAttestation(bytes32)", h],
          { restore: true },
        ),
      () => eventually(() => revoked(h), Boolean),
      h,
    );
  let newAtt: Hex | undefined;
  let registeredFrom: bigint | undefined;
  try {
    checkCall(
      "K1",
      "rotation",
      `0x07 by p2new ${newHash} before registration`,
      `InvalidSignerPubkeyHash(${newHash})`,
      await callHeld(new0.held),
      "raw witness",
    );
    registeredFrom = await ctx.client.getBlockNumber();
    await admin(
      ctx,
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
      ctx,
      "K4",
      "rotation",
      "0x07 by the old key during the overlap",
      old1.held,
    );
    const rotated = await prove07(ctx, "p2new", from);
    if (rotated.signerHash !== newHash) throw new Error("p2new key changed during K");
    const heldNew = rotated.held;
    const heldOld = (await prove07(ctx, "p2", from)).held;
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
    await admin(
      ctx,
      "K6",
      "rotation",
      "registrar",
      oracle,
      `revokeSignerPubkeyHash(old ${oldHash})`,
      ["revokeSignerPubkeyHash(bytes32)", oldHash],
    );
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
    await submitLive(
      ctx,
      "K9",
      "rotation",
      "held 0x07 by p2new after the old key's revocation",
      heldNew,
      (hash) => {
        newAtt = hash;
        ctx.drillAttestations.add(hash);
        writeResults(ctx, true, `K9 mined: ${hash}; K18 pending`);
      },
    );

    if (oldAtt)
      check(
        "K10",
        "rotation",
        "isAttestationValid(K4's attestation, old key) after revocation (blocks new submissions only)",
        "true",
        String(await oracleRead<boolean>(ctx, "isAttestationValid", [oldAtt])),
      );
    // Restore: the old key back, the new one out.
    await admin(
      ctx,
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
      ctx,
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
        String(await oracleRead<boolean>(ctx, "isAttestationValid", [newAtt])),
      );
      await admin(
        ctx,
        "K18",
        "compromise",
        "guardian",
        oracle,
        `invalidateAttestation(${newAtt})`,
        ["invalidateAttestation(bytes32)", newAtt],
      );
      check(
        "K19",
        "compromise",
        "isAttestationValid, isAttestationRevoked of K9's attestation after invalidateAttestation",
        "false true",
        await eventually(
          async () =>
            `${String(await oracleRead<boolean>(ctx, "isAttestationValid", [newAtt]))} ${String(await oracleRead<boolean>(ctx, "isAttestationRevoked", [newAtt]))}`,
          (s) => s === "false true",
        ),
      );
    }
  } finally {
    const restore = { restore: true };
    const errors = await restoreEach([
      [
        "re-register the old key",
        async () => {
          await settle(ctx, "registrar");
          if ((await providerOf(oldHash)) === 0n)
            await admin(
              ctx,
              "K90",
              "restore",
              "registrar",
              oracle,
              `registerSignerPubkeyHash(old ${oldHash}, 2)`,
              ["registerSignerPubkeyHash(bytes32,uint256)", oldHash, "2"],
              restore,
            );
        },
      ],
      [
        "revoke p2new",
        async () => {
          await settle(ctx, "registrar");
          if ((await providerOf(newHash)) !== 0n)
            await admin(
              ctx,
              "K91",
              "restore",
              "registrar",
              oracle,
              `revokeSignerPubkeyHash(p2new ${newHash})`,
              ["revokeSignerPubkeyHash(bytes32)", newHash],
              restore,
            );
        },
      ],
      [
        "invalidate K9 if K18 did not finish",
        async () => {
          if (!newAtt) return;
          await invalidate(newAtt, "K93");
        },
      ],
      [
        "verify and clean up p2new attestations",
        async () => {
          if (registeredFrom === undefined) return;
          await settle(ctx, "submitter");
          await settle(ctx, "registrar");
          const end = await settle(ctx, "guardian");
          if ((await providerOf(newHash)) !== 0n)
            throw new Error("p2new still registered; scan window is open");
          const { hashes, unresolved } = await attestationsBySigner(
            ctx,
            newHash,
            registeredFrom,
            end,
          );
          if (newAtt) hashes.add(newAtt);
          for (const h of hashes) ctx.drillAttestations.add(h);
          const checkpointErrors = await restoreEach([
            [
              "save drill attestations",
              async () => writeResults(ctx, true, "K cleanup in progress"),
            ],
          ]);
          // Never let one failed read or send prevent the other invalidations.
          const failures = await restoreEach(
            [...hashes].map((h, i) => [`invalidate ${h}`, () => invalidate(h, `K92.${i}`)]),
          );
          await settle(ctx, "guardian");
          const left: string[] = [...unresolved];
          for (const h of hashes) if (!(await revoked(h))) left.push(h);
          check(
            "K20",
            "restore",
            `p2new attestations in blocks ${registeredFrom}-${end}: ${[...hashes].join(", ") || "none"}`,
            "all revoked",
            left.length ? `unconfirmed: ${left.join(", ")}` : "all revoked",
          );
          if (failures.length || checkpointErrors.length)
            throw new AggregateError([...checkpointErrors, ...failures], "K cleanup incomplete");
        },
      ],
    ]);
    await settle(ctx, "registrar");
    check(
      "K99",
      "restore",
      "signerProvider(old), signerProvider(p2new) after the drill",
      "2 0",
      await eventually(
        async () =>
          `${(await providerOf(oldHash)).toString()} ${(await providerOf(newHash)).toString()}`,
        (s) => s === "2 0",
      ).catch((e: unknown) => String(e)),
    );
    rethrowRestore("K", errors);
  }
}

// ======================================================================================
// R. Credential signer and publisher rotation (REGISTRAR; the v4 issuer)
// ======================================================================================

async function signerPublisherRotation(ctx: Ctx): Promise<void> {
  const from = needSubmitter(ctx);
  const { oracle } = ctx;
  const signerOf = async (): Promise<Address> =>
    getAddress(await oracleRead<Address>(ctx, "getCredentialSigner", [1n]));
  const publisherOf = async (): Promise<Address> =>
    getAddress(await oracleRead<Address>(ctx, "getProviderPublisher", [1n]));
  const signer0 = await signerOf();
  const publisher0 = await publisherOf();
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
    const h = await healthz(ctx);
    check(
      id,
      "issuer",
      title,
      `${String(wantStatus)} ${field}=${want}`,
      `${String(h.status)} ${field}=${healthField(h, "checks", field)}`,
      "issuer",
    );
  };
  const noPublication = async (id: string, title: string, since: bigint): Promise<void> => {
    const pubs = (await publications(ctx, since)).filter((p) => p.providerId === 1n);
    check(
      id,
      "fail closed",
      title,
      "none",
      pubs.length ? pubs.map((p) => p.root).join(", ") : "none",
    );
  };
  const callHeld = (held: Held): Promise<string> =>
    callAs(ctx.client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held), from);
  try {
    await healthCheck("R1", "issuer /healthz before the drill", 200, "credentialSigner", "ok");
    const { credential } = await issue(ctx);
    const root0 = credential.credentialRoot;
    const pub0 = await publicationOf(ctx, root0);
    const held0 = await prove04(ctx, credential, await chainNow(ctx));
    checkCall(
      "R2",
      "control",
      `held 0x04 proof over the issuer's new root ${root0}`,
      "success",
      await callHeld(held0),
      "ProofBundler",
    );

    const r3 = await admin(
      ctx,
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
      await waitFor(signerOf, (a) => a === stranger, "rotated signer"),
    );
    await healthCheck(
      "R5",
      "issuer /healthz with the daemon key no longer the Oracle's signer",
      503,
      "credentialSigner",
      "not the Oracle's signer",
    );
    check(
      "R6",
      "fail closed",
      "POST /credentials while the signer is rotated away",
      "503 UNAVAILABLE",
      httpSummary(
        await httpCall(ctx, "POST", "/credentials", await signedRequest(ctx, "credential")),
      ),
      "issuer",
    );
    await noPublication("R7", "provider 1 roots published since R3", r3.blockNumber);
    checkCall(
      "R8",
      "rotation",
      "R2's held proof after the signer rotation (published roots stay provable)",
      "success",
      await callHeld(held0),
      "ProofBundler",
    );
    {
      const replay = await replayPublication(ctx, pub0);
      checkCall(
        "R9",
        "rotation",
        `root ${root0}'s publication (old key's signature) replayed by ${replay.from}`,
        "InvalidCredentialSignature()",
        replay.observed,
        "read",
      );
    }
    await admin(ctx, "R10", "restore", "registrar", oracle, `setCredentialSigner(1, ${signer0})`, [
      "setCredentialSigner(uint256,address)",
      "1",
      signer0,
    ]);
    await waitFor(signerOf, (a) => a === signer0, "original signer");
    await healthCheck(
      "R11",
      "issuer /healthz after the signer is restored",
      200,
      "credentialSigner",
      "ok",
    );
    const { credential: cred1 } = await issue(ctx);
    check(
      "R12",
      "restore",
      "POST /credentials after the restore publishes a new root",
      "true",
      String(await oracleRead<boolean>(ctx, "isValidCredentialRoot", [cred1.credentialRoot])),
      "issuer",
    );

    const r13 = await admin(
      ctx,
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
      await waitFor(publisherOf, (a) => a === stranger, "rotated publisher"),
    );
    await healthCheck(
      "R15",
      "issuer /healthz with its publisher no longer the Oracle's",
      503,
      "publisher",
      "not the Oracle's publisher",
    );
    {
      const r = await httpCall(ctx, "POST", "/credentials", await signedRequest(ctx, "credential"));
      record({
        id: "R16",
        criterion: "fail closed",
        title: "POST /credentials while the publisher is rotated away",
        expected: "refused (5xx), no witness",
        observed: httpSummary(r),
        outcome: failedClosed(r) && r.status !== 0 ? "pass" : "FAIL",
        path: "issuer",
      });
    }
    await noPublication("R17", "provider 1 roots published since R13", r13.blockNumber);
    const held1 = await prove04(ctx, cred1, await chainNow(ctx));
    checkCall(
      "R18",
      "rotation",
      "held 0x04 proof over R12's root after the publisher rotation",
      "success",
      await callHeld(held1),
      "ProofBundler",
    );
    checkCall(
      "R19",
      "rotation",
      `revokeCredentialRoot(R12's root) from the old publisher ${publisher0}`,
      `NotProviderPublisher(1, ${publisher0})`,
      await callAs(
        ctx.client,
        oracle,
        ORACLE_ABI,
        "revokeCredentialRoot",
        [cred1.credentialRoot],
        publisher0,
      ),
      "read",
    );
    await admin(
      ctx,
      "R20",
      "restore",
      "registrar",
      oracle,
      `setProviderPublisher(1, ${publisher0})`,
      ["setProviderPublisher(uint256,address)", "1", publisher0],
    );
    await waitFor(publisherOf, (a) => a === publisher0, "original publisher");
    await healthCheck(
      "R21",
      "issuer /healthz after the publisher is restored",
      200,
      "publisher",
      "ok",
    );
    const { credential: cred2 } = await issue(ctx);
    check(
      "R22",
      "restore",
      "POST /credentials after the restore publishes a new root",
      "true",
      String(await oracleRead<boolean>(ctx, "isValidCredentialRoot", [cred2.credentialRoot])),
      "issuer",
    );
  } finally {
    const restore = { restore: true };
    const errors = await restoreEach([
      [
        "credential signer",
        async () => {
          await settle(ctx, "registrar");
          if ((await signerOf()) !== signer0)
            await admin(
              ctx,
              "R90",
              "restore",
              "registrar",
              oracle,
              `setCredentialSigner(1, ${signer0})`,
              ["setCredentialSigner(uint256,address)", "1", signer0],
              restore,
            );
        },
      ],
      [
        "publisher",
        async () => {
          await settle(ctx, "registrar");
          if ((await publisherOf()) !== publisher0)
            await admin(
              ctx,
              "R91",
              "restore",
              "registrar",
              oracle,
              `setProviderPublisher(1, ${publisher0})`,
              ["setProviderPublisher(uint256,address)", "1", publisher0],
              restore,
            );
        },
      ],
    ]);
    await settle(ctx, "registrar");
    check(
      "R99",
      "restore",
      "getCredentialSigner(1), getProviderPublisher(1) after the drill",
      `${signer0} ${publisher0}`,
      await eventually(
        async () => `${await signerOf()} ${await publisherOf()}`,
        (s) => s === `${signer0} ${publisher0}`,
      ).catch((e: unknown) => String(e)),
    );
    rethrowRestore("R", errors);
  }
}

// ======================================================================================
// C. Provider config rotation (fork only; CONFIG, REGISTRAR, GUARDIAN impersonated)
// ======================================================================================

async function configRotation(ctx: Ctx): Promise<void> {
  const { oracle, roles, configHash0 } = ctx;
  const subject = privateKeyToAccount(generatePrivateKey()).address;
  const fork = await forkHead(ctx);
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
  const asConfig = (fn: string, args: unknown[]): Promise<string> =>
    callAs(fork.client, oracle, ORACLE_ABI, fn, args, roles.config);
  try {
    if (
      (await fr<boolean>("isValidConfig", [FORK_CONFIG_HASH])) ||
      (await fr<boolean>("isRevokedConfig", [FORK_CONFIG_HASH]))
    )
      throw new Error(`${FORK_CONFIG_HASH} is already known to the Oracle`);
    const t0 = await fork.now();
    const a = await prove01(ctx, subject, t0);
    const held = await prove01(ctx, subject, t0);
    const hashA = await submitFork(ctx, fork, subject, a);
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
      "fork: CONFIG updateProviderConfig(current config)",
      "ConfigAlreadyCurrent()",
      await asConfig("updateProviderConfig", [configHash0, "soak", [1n, 2n, 3n]]),
      "anvil fork",
    );
    await forkAdmin(ctx, fork, "C3", "rotation", "config", oracle, "updateProviderConfig", [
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
      await asConfig("updateProviderConfig", [configHash0, "soak", [1n, 2n, 3n]]),
      "anvil fork",
    );
    await forkAdmin(ctx, fork, "C8", "rotation", "registrar", oracle, "registerProviderSetHash", [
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
        expected: VERIFIER_REFUSALS.join(" or "),
        observed: `eth_call: ${observed}`,
        outcome: VERIFIER_REFUSALS.includes(observed) ? "pass" : "FAIL",
        path: "crafted",
      });
    }
    await forkAdmin(ctx, fork, "C10", "rotation", "guardian", oracle, "revokeConfig", [
      configHash0,
    ]);
    checkCall(
      "C11",
      "rotation",
      "fork: held proof under the revoked old config",
      `InvalidConfigHash(${configHash0})`,
      await fcall(held),
      "anvil fork",
    );
    const [slot] = await fr<[boolean, unknown]>("checkCompliance", [subject, EU]);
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
      await asConfig("updateProviderConfig", [configHash0, "soak", [1n, 2n, 3n]]),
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
// B. Verifier upgrade, rollback, version revocation (fork only; CONFIG, GUARDIAN impersonated)
// ======================================================================================

async function rollback(ctx: Ctx): Promise<void> {
  const { oracle, router, roles } = ctx;
  const subject = privateKeyToAccount(generatePrivateKey()).address;
  const fork = await forkHead(ctx);
  const rr = <T>(fn: string, args: unknown[] = []): Promise<T> =>
    read<T>(fork.client, router, ROUTER_ABI, fn, args);
  const fr = <T>(fn: string, args: unknown[] = []): Promise<T> =>
    read<T>(fork.client, oracle, ORACLE_ABI, fn, args);
  const asRole = (role: Role, fn: string, args: unknown[]): Promise<string> =>
    callAs(fork.client, router, ROUTER_ABI, fn, args, roles[role]);
  const t = PROOF_TYPES.COMPLIANCE;
  const verifierUsed = async (h: Hex): Promise<Address> =>
    getAddress((await fr<{ verifierUsed: Address }>("getHistoricalProof", [h])).verifierUsed);
  const validRevoked = async (h: Hex): Promise<string> =>
    `${String(await fr<boolean>("isAttestationValid", [h]))} ${String(await fr<boolean>("isAttestationRevoked", [h]))}`;
  try {
    const v1 = getAddress(await rr<Address>("getVerifier", [t]));
    const version0 = await rr<bigint>("getVerifierVersion", [t]);
    const bad = version0 + 1n;
    // The "bad" v2: v1's runtime code at a fresh address (same codehash, linked libraries intact).
    const v2 = privateKeyToAccount(generatePrivateKey()).address;
    const code = await fork.client.getCode({ address: v1 });
    if (!code) throw new Error(`no code at ${v1}`);
    await fork.rpc("anvil_setCode", [v2, code]);
    const codehash = keccak256(code);
    // Keep attestations live across the 48 h of timelocks this drill skips.
    await forkAdmin(ctx, fork, "B1", "setup", "config", oracle, "updateAttestationTTL", [
      30n * 24n * 3600n,
    ]);
    const h1 = await submitFork(ctx, fork, subject, await prove01(ctx, subject, await fork.now()));
    check(
      "B2",
      "setup",
      `fork: attestation A1 verified by v1 ${v1}`,
      v1,
      await verifierUsed(h1),
      "anvil fork",
    );
    await forkAdmin(ctx, fork, "B3", "upgrade", "config", router, "proposeVerifier", [
      t,
      v2,
      codehash,
    ]);
    checkCall(
      "B4",
      "upgrade",
      "fork: executeVerifierUpdate(1) before VERIFIER_TIMELOCK",
      "TimelockNotElapsed(1,",
      await asRole("config", "executeVerifierUpdate", [t]),
      "anvil fork",
    );
    await fork.warp(VERIFIER_TIMELOCK + 1n);
    await forkAdmin(ctx, fork, "B5", "upgrade", "config", router, "executeVerifierUpdate", [t]);
    check(
      "B6",
      "upgrade",
      "fork: getVerifier(1), getVerifierVersion(1)",
      `${v2} ${bad.toString()}`,
      `${getAddress(await rr<Address>("getVerifier", [t]))} ${(await rr<bigint>("getVerifierVersion", [t])).toString()}`,
      "anvil fork",
    );
    const h2 = await submitFork(ctx, fork, subject, await prove01(ctx, subject, await fork.now()));
    check(
      "B7",
      "upgrade",
      "fork: attestation A2 verified by v2",
      v2,
      await verifierUsed(h2),
      "anvil fork",
    );
    // Incident: v2 is found unsound. Stop new submissions of the type first.
    await forkAdmin(ctx, fork, "B8", "incident", "guardian", router, "pauseProofType", [t]);
    const held = await prove01(ctx, subject, await fork.now());
    checkCall(
      "B9",
      "incident",
      "fork: fresh 0x01 while the router pauses type 1",
      "ProofTypePaused(1)",
      await callAs(fork.client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held), subject),
      "anvil fork",
    );
    checkCall(
      "B10",
      "incident",
      "fork: GUARDIAN revokeVerifierVersion(1, v2's version) while v2 is current",
      "CannotRevokeCurrentVersion(1)",
      await asRole("guardian", "revokeVerifierVersion", [t, bad]),
      "anvil fork",
    );
    // Roll back: re-propose v1 (not revoked) and wait out the timelock.
    await forkAdmin(ctx, fork, "B11", "rollback", "config", router, "proposeVerifier", [
      t,
      v1,
      codehash,
    ]);
    await fork.warp(VERIFIER_TIMELOCK + 1n);
    await forkAdmin(ctx, fork, "B12", "rollback", "config", router, "executeVerifierUpdate", [t]);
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
      "fork: A1, A2 before the revocation: isAttestationValid",
      "true true",
      `${String(await fr<boolean>("isAttestationValid", [h1]))} ${String(await fr<boolean>("isAttestationValid", [h2]))}`,
      "anvil fork",
    );
    // The routine path (CONFIG, REVOCATION_TIMELOCK): proposed, refused early, cancelled by GUARDIAN.
    await forkAdmin(ctx, fork, "B15", "revoke", "config", router, "proposeVersionRevocation", [
      t,
      bad,
    ]);
    checkCall(
      "B16",
      "revoke",
      "fork: executeVersionRevocation before REVOCATION_TIMELOCK",
      "TimelockNotElapsed(1,",
      await asRole("config", "executeVersionRevocation", [t, bad]),
      "anvil fork",
    );
    await forkAdmin(ctx, fork, "B17", "revoke", "guardian", router, "cancelVersionRevocation", [
      t,
      bad,
    ]);
    check(
      "B18",
      "revoke",
      "fork: getPendingRevocation(1, v2's version) after the cancel",
      "0",
      (await rr<bigint>("getPendingRevocation", [t, bad])).toString(),
      "anvil fork",
    );
    // The incident path: GUARDIAN revokes at once.
    await forkAdmin(ctx, fork, "B19", "revoke", "guardian", router, "revokeVerifierVersion", [
      t,
      bad,
    ]);
    check(
      "B20",
      "revoke",
      "fork: isVersionRevoked(1, v2's version), isVerifierRevoked(1, v2), isVerifierRevoked(1, v1)",
      "true true false",
      `${String(await rr<boolean>("isVersionRevoked", [t, bad]))} ${String(await rr<boolean>("isVerifierRevoked", [t, v2]))} ${String(await rr<boolean>("isVerifierRevoked", [t, v1]))}`,
      "anvil fork",
    );
    const [slot] = await fr<[boolean, unknown]>("checkCompliance", [subject, EU]);
    check(
      "B21",
      "revoke",
      "fork: A2 (minted by v2): isAttestationValid, isAttestationRevoked; checkCompliance(subject, EU) (slot holds A2)",
      "false true false",
      `${await validRevoked(h2)} ${String(slot)}`,
      "anvil fork",
    );
    check(
      "B22",
      "revoke",
      "fork: A1 (minted by v1): isAttestationValid, isAttestationRevoked",
      "true false",
      await validRevoked(h1),
      "anvil fork",
    );
    await forkAdmin(ctx, fork, "B23", "restore", "guardian", router, "unpauseProofType", [t]);
    checkCall(
      "B24",
      "revoke",
      "fork: verifyProofAtVersion(1, v2's version, B9's proof)",
      `VersionRevoked(1, ${bad.toString()})`,
      await callAs(
        fork.client,
        router,
        ROUTER_ABI,
        "verifyProofAtVersion",
        [t, bad, held.proof, held.publicInputs],
        subject,
      ),
      "anvil fork",
    );
    checkCall(
      "B25",
      "revoke",
      "fork: CONFIG proposeVerifier(1, v2) after its revocation",
      `VerifierAddressRevoked(1, ${v2})`,
      await asRole("config", "proposeVerifier", [t, v2, codehash]),
      "anvil fork",
    );
    const h3 = await submitFork(ctx, fork, subject, await prove01(ctx, subject, await fork.now()));
    const [slot3] = await fr<[boolean, unknown]>("checkCompliance", [subject, EU]);
    check(
      "B26",
      "restore",
      "fork: the subject re-proves after the rollback: verifierUsed, checkCompliance",
      `${v1} true`,
      `${await verifierUsed(h3)} ${String(slot3)}`,
      "anvil fork",
    );
  } finally {
    fork.stop();
  }
}

// ======================================================================================
// O. Outage (infra commands; no role key)
// ======================================================================================

async function outage(ctx: Ctx): Promise<void> {
  const from = needSubmitter(ctx);
  const { oracle } = ctx;
  const infra = (
    service: string,
    action: "stop" | "start",
    id: string,
    opts: { restore?: boolean } = {},
  ): void => {
    if (!opts.restore) checkAbort();
    const { status, detail } = runArgv(ctx.cfg.infra?.[service]?.[action] as string[]);
    record({
      id,
      criterion: "infra",
      title: `${action} ${service}`,
      expected: "exit 0",
      observed: `exit ${String(status)}${detail ? `: ${detail.slice(0, 160)}` : ""}`,
      outcome: status === 0 ? "pass" : "FAIL",
      path: "infra",
    });
    if (status !== 0)
      throw new Error(`infra.${service}.${action} exited ${String(status)}: ${detail}`);
  };
  const signals = async (
    jurisdictionId: number,
    body?: Record<string, unknown>,
  ): Promise<{ r: HttpResult; body: Record<string, unknown> }> => {
    checkAbort();
    const request = body ?? (await signedRequest(ctx, "signals", { jurisdictionId }));
    return { r: await httpCall(ctx, "POST", "/compliance-signals", request), body: request };
  };
  const providerHealth = async (id: string): Promise<string> =>
    healthField(await healthz(ctx), "signalProviders", id);
  const summary = (r: HttpResult): string =>
    `${httpSummary(r)} ${String(r.json?.thresholdM)} ${slotsOf(r)}`;
  const callHeld = (
    held: Held,
    jurisdictionId = held.jurisdictionId,
    publicInputs = held.publicInputs,
  ): Promise<string> =>
    callAs(
      ctx.client,
      oracle,
      ORACLE_ABI,
      "submitCompliance",
      [jurisdictionId, held.proofType, held.proof, publicInputs, held.providerSetHash],
      from,
    );
  // Added before each stop: a stop that stops the service and then fails is still restarted.
  const stopped = new Set<string>();
  try {
    {
      const h = await healthz(ctx);
      check(
        "O1",
        "baseline",
        "issuer /healthz, signalProviders 1-3",
        "200 ok ok ok",
        `${String(h.status)} ${["1", "2", "3"].map((p) => healthField(h, "signalProviders", p)).join(" ")}`,
        "issuer",
      );
      check(
        "O2",
        "baseline",
        "POST /compliance-signals US: status, M, signing providers",
        "200 2 1,2,3",
        summary((await signals(US)).r),
        "issuer",
      );
    }
    stopped.add("provider3");
    infra("provider3", "stop", "O3");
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
        summary(r),
        "issuer",
      );
      if (r.status === 200 && r.json) {
        // The 2-of-3 bundle still proves: degraded, not failed open.
        const held = await prove09(ctx, r.json as unknown as SignalsResponse, from);
        checkCall(
          "O6",
          "outage",
          "0x09 proof from O5's two slots (US, M = 2)",
          "success",
          await callHeld(held),
          "ProofBundler",
        );
      }
    }
    stopped.add("provider2");
    infra("provider2", "stop", "O7");
    await waitFor(
      () => providerHealth("2"),
      (s) => s === "unreachable" || s === "unavailable",
      "provider 2 unavailable",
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
      check(
        "O9",
        "fail closed",
        "O8's request sent again (the nonce stays spent)",
        "409 NONCE_REPLAYED",
        httpSummary((await signals(US, body)).r),
        "issuer",
      );
      const eu = await signals(EU);
      check(
        "O10",
        "outage",
        "EU (floor 1) with providers 2 and 3 down: status, M, signing providers",
        "200 1 1",
        summary(eu.r),
        "issuer",
      );
      if (eu.r.status === 200 && eu.r.json) {
        // The Oracle refuses a one-provider bundle where the floor is 2, whatever a client does.
        const held = await prove09(ctx, eu.r.json as unknown as SignalsResponse, from);
        checkCall(
          "O10b",
          "fail closed",
          "O10's single-slot 0x09 (M = 1) with jurisdiction_id set to US, submitted for US (crafted)",
          "BelowJurisdictionMinProviders(1, 1, 2)",
          await callHeld(held, US, withWord(held.publicInputs, 0, toHex(US))),
          "crafted",
        );
      }
    }
    infra("provider2", "start", "O11");
    stopped.delete("provider2");
    infra("provider3", "start", "O12");
    stopped.delete("provider3");
    await waitFor(
      async () => `${await providerHealth("2")} ${await providerHealth("3")}`,
      (s) => s === "ok ok",
      "provider 2 and 3 recovery",
      30,
    );
    check(
      "O13",
      "recovery",
      "US after providers 2 and 3 restart",
      "200 2 1,2,3",
      summary((await signals(US)).r),
      "issuer",
    );

    // Credential-root daemon (provider 1's, the issuer's signer) down mid-flow.
    const controlIssue = await issue(ctx);
    const control = await publicationOf(ctx, controlIssue.credential.credentialRoot);
    check(
      "O13b",
      "control",
      "POST /credentials before the daemon outage",
      "200",
      "200",
      "issuer",
      control.tx,
    );
    stopped.add("rootDaemon");
    infra("rootDaemon", "stop", "O14");
    {
      await sleep(HEALTH_CACHE_MS);
      const h = await healthz(ctx);
      record({
        id: "O15",
        criterion: "fail closed",
        title: "issuer /healthz with the credential-root daemon down",
        expected: "503 or no answer",
        observed: `${httpSummary(h)} daemon=${healthField(h, "checks", "daemon")}`,
        outcome: h.status === 0 || h.status === 503 ? "pass" : "FAIL",
        path: "issuer",
      });
      const r = await httpCall(ctx, "POST", "/credentials", await signedRequest(ctx, "credential"));
      record({
        id: "O16",
        criterion: "fail closed",
        title: "POST /credentials with the credential-root daemon down",
        expected: "5xx or no answer, no witness",
        observed: httpSummary(r),
        outcome: failedClosed(r) ? "pass" : "FAIL",
        path: "issuer",
      });
    }
    // Freeze the upper bound before starting the daemon. Scan after restart
    // so a slow log query cannot extend the outage.
    const end = await ctx.client.getBlock({ blockTag: "latest" });
    infra("rootDaemon", "start", "O17");
    stopped.delete("rootDaemon");
    const during = await outagePublications(control, end.number, (from, to) =>
      publications(ctx, from, undefined, to),
    );
    if ((await ctx.client.getBlock({ blockNumber: end.number })).hash !== end.hash)
      throw new Error("O18: pre-restart block changed during the scan");
    check(
      "O18",
      "fail closed",
      `provider 1 roots after O13b log ${control.blockNumber}:${control.logIndex} through pre-restart block ${end.number} (${end.hash})`,
      "none",
      during.map((p) => p.root).join(", ") || "none",
    );
    check(
      "O19",
      "recovery",
      "issuer /healthz after the daemon restarts",
      "200",
      String(
        (
          await eventually(
            () => healthz(ctx),
            (h) => h.status === 200,
            30,
          )
        ).status,
      ),
      "issuer",
    );

    // Issuer down mid-flow: the holder already holds its witness and proof. A request spends
    // its nonce just before the outage; the replay after restart must be inside 300 s.
    const { credential } = await issue(ctx);
    const held = await prove04(ctx, credential, await chainNow(ctx));
    const spent = await signedRequest(ctx, "signals", { jurisdictionId: EU });
    const spentAnswer = await httpCall(ctx, "POST", "/compliance-signals", spent);
    if (spentAnswer.status === 0 || spentAnswer.status === 404)
      throw new Error(`O: /compliance-signals ${httpSummary(spentAnswer)}`);
    stopped.add("issuer");
    infra("issuer", "stop", "O20");
    {
      const r = await httpCall(ctx, "POST", "/credentials", await signedRequest(ctx, "credential"));
      record({
        id: "O21",
        criterion: "fail closed",
        title: "POST /credentials with the issuer down",
        expected: "5xx or no answer, no witness",
        observed: httpSummary(r),
        outcome: failedClosed(r) ? "pass" : "FAIL",
        path: "issuer",
      });
      checkCall(
        "O22",
        "outage",
        "0x04 proof over the credential issued before the outage (no issuer needed to submit)",
        "success",
        await callHeld(held),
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
      String(
        (
          await eventually(
            () => healthz(ctx),
            (h) => h.status === 200,
            30,
          )
        ).status,
      ),
      "issuer",
    );
    check(
      "O25",
      "recovery",
      `a request answered ${httpSummary(spentAnswer)} before the outage, sent again ${String((await chainNow(ctx)) - BigInt(spent.issuedAt as number))} s after it was signed (nonces survive the restart)`,
      "409 NONCE_REPLAYED",
      httpSummary(await httpCall(ctx, "POST", "/compliance-signals", spent)),
      "issuer",
    );
  } finally {
    let n = 90;
    const errors = await restoreEach(
      [...stopped].map((service): [string, () => Promise<unknown>] => [
        `start ${service}`,
        async () => {
          infra(service, "start", `O${String(n++)}`, { restore: true });
        },
      ]),
    );
    const h = await eventually(
      () => healthz(ctx),
      (r) =>
        r.status === 200 &&
        ["1", "2", "3"].every((p) => healthField(r, "signalProviders", p) === "ok"),
      30,
    );
    check(
      "O99",
      "restore",
      "issuer /healthz after the drill: status, checks.daemon, signalProviders 1-3",
      "200 ok ok ok ok",
      `${String(h.status)} ${healthField(h, "checks", "daemon")} ${["1", "2", "3"].map((p) => healthField(h, "signalProviders", p)).join(" ")}`,
      "issuer",
    );
    rethrowRestore("O", errors);
  }
}

// ======================================================================================
// W. Duplicate and delayed delivery
// ======================================================================================

async function delivery(ctx: Ctx): Promise<void> {
  const q28 = loadQ28();
  const { oracle } = ctx;
  // W1: the publication of 28-v4's root A sent again by its publisher, long after.
  {
    const pubA = await publicationOf(ctx, q28.credentialRoot);
    const replay = await replayPublication(ctx, pubA);
    const now = await chainNow(ctx);
    const [nb, na] = replay.window;
    checkCall(
      "W1",
      now <= na ? "duplicate" : "delayed",
      `28-v4 root A's publication (tx ${pubA.tx}) sent again by ${replay.from}, window ${nb.toString()}-${na.toString()}`,
      now <= na
        ? `CredentialRootAlreadyPublished(${pubA.root})`
        : `CredentialSignatureOutOfWindow(${nb.toString()}, ${na.toString()})`,
      replay.observed,
      "read",
    );
  }
  // W2: 28-v4 K1's submission sent again by its holder.
  {
    const k1 = q28.results.find((r) => r.id === "K1")?.tx as Hex;
    const tx = await ctx.client.getTransaction({ hash: k1 });
    const args = [
      ...(decodeFunctionData({ abi: ORACLE_ABI, data: tx.input }).args as readonly unknown[]),
    ];
    const proofTs = BigInt(wordAt(args[3] as Hex, 4));
    const now = await chainNow(ctx);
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
      await callAs(ctx.client, oracle, ORACLE_ABI, "submitCompliance", args, getAddress(tx.from)),
      "read",
    );
  }
  if (DRY) return;
  const from = needSubmitter(ctx);
  const p2 = ctx.cfg.signers?.p2 as SignerConfig;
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
    checkAbort();
    const body = signBody(await chainNow(ctx));
    const first = await callDaemon("p2", p2, "/sign", body);
    const second = await callDaemon("p2", p2, "/sign", body);
    check(
      "W3",
      "duplicate",
      "identical /sign request twice (daemon replay DB): same signature",
      "true",
      String(
        first.signature === second.signature && first.signerPubkeyHash === second.signerPubkeyHash,
      ),
      "daemon",
    );
  }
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
    checkAbort();
    let observed: string;
    try {
      await callDaemon("p2", p2, "/sign", signBody((await chainNow(ctx)) + offset));
      observed = "signed";
    } catch (err) {
      observed = err instanceof DaemonRefused ? err.body : String(err);
    }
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
  const { credential, request } = await issue(ctx);
  check(
    "W6",
    "duplicate",
    "the same signed /credentials request again",
    "409 NONCE_REPLAYED",
    httpSummary(await httpCall(ctx, "POST", "/credentials", request)),
    "issuer",
  );
  {
    const replay = await replayPublication(
      ctx,
      await publicationOf(ctx, credential.credentialRoot),
    );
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
    checkAbort();
    const r = await httpCall(
      ctx,
      "POST",
      "/credentials",
      await signedRequest(ctx, "credential", { issuedAt: (await chainNow(ctx)) + offset }),
    );
    check(id, "delayed", title, "403 REQUEST_EXPIRED", httpSummary(r), "issuer");
  }
  {
    checkAbort();
    const body = await signedRequest(ctx, "signals", { jurisdictionId: EU });
    const first = await httpCall(ctx, "POST", "/compliance-signals", body);
    const second = await httpCall(ctx, "POST", "/compliance-signals", body);
    check(
      "W10",
      "duplicate",
      "the same signed /compliance-signals request twice",
      "200 409 NONCE_REPLAYED",
      `${String(first.status)} ${httpSummary(second)}`,
      "issuer",
    );
  }
  // On-chain replay keys and freshness, on a fork so nothing lands live. The 0x07 bundle is
  // signed before the fork opens, so its timestamp is at or before the fork's head.
  const bundle = await sign07(ctx, "p2", from);
  const fork = await forkHead(ctx);
  try {
    const fcall = (held: Held): Promise<string> =>
      callAs(fork.client, oracle, ORACLE_ABI, "submitCompliance", submitArgs(held), from);
    const t0 = await fork.now();
    const first = await prove04(ctx, credential, t0);
    const second = await prove04(ctx, credential, t0);
    const hash = await submitFork(ctx, fork, from, first);
    checkCall(
      "W11",
      "duplicate",
      `fork: the accepted 0x04 proof (${hash}) delivered again`,
      `ProofAlreadyUsed(${hash})`,
      await fcall(first),
      "anvil fork",
    );
    checkCall(
      "W12",
      "duplicate",
      "fork: a second 0x04 proof over the same credential and holder-chosen timestamp (new proof bytes)",
      "success",
      await fcall(second),
      "anvil fork",
    );
    // One provider signature, proved twice: each proof is its own replay key (ERC-8262#75).
    const s1 = await prove07From(ctx, bundle);
    const s2 = await prove07From(ctx, bundle);
    const sh1 = await submitFork(ctx, fork, from, s1);
    checkCall(
      "W13",
      "duplicate",
      "fork: a second 0x07 proof over the same /sign answer, after the first was accepted",
      "success",
      await fcall(s2),
      "anvil fork",
    );
    await forkAdmin(ctx, fork, "W14", "duplicate", "guardian", oracle, "invalidateAttestation", [
      sh1,
    ]);
    const slot = async (): Promise<string> =>
      String(
        (
          await read<[boolean, unknown]>(fork.client, oracle, ORACLE_ABI, "checkCompliance", [
            from,
            EU,
          ])
        )[0],
      );
    const afterInvalidate = await slot();
    const sh2 = await submitFork(ctx, fork, from, s2);
    check(
      "W15",
      "duplicate",
      `fork: checkCompliance(EU) after GUARDIAN invalidates the first 0x07, then after the second proof of the same bundle lands (${sh2})`,
      "false true",
      `${afterInvalidate} ${await slot()}`,
      "anvil fork",
    );
    await fork.warp(MAX_PROOF_AGE + 1n);
    const s3 = await prove07From(ctx, bundle);
    checkCall(
      "W16",
      "delayed",
      "fork: a third proof of that bundle after signed timestamp + MAX_PROOF_AGE",
      "ProofTimestampStale(",
      await fcall(s3),
      "anvil fork",
    );
  } finally {
    fork.stop();
  }
}

// ======================================================================================
// Main
// ======================================================================================

let current: Ctx | undefined;

async function main(): Promise<void> {
  const [configPath, outPath] = process.argv.slice(2);
  if (!configPath || !outPath) throw new Error("usage: soak-drills.ts <soak.json> <results.json>");
  installSignalHandlers();
  const cfg = loadConfig(configPath);
  const ercRef = checkErcRef();
  const sdk = checkSdkCommit();
  if (sdk.commit !== V4_SDK) throw new Error(`v4 requires @xochi/sdk ${V4_SDK}`);
  if (!DRY && ercRef.dirty) throw new Error("Live soak requires a clean runner checkout");
  const rpcUrl = cfg.rpc[String(HOME)] as string;
  const client = createPublicClient({ transport: http(rpcUrl) }) as PublicClient;
  if ((await client.getChainId()) !== HOME)
    throw new Error(`rpc.${String(HOME)} is not chain ${String(HOME)}`);
  const deployment = parseDeployment(
    JSON.parse(readFileSync(resolve(REPO_ROOT, `deployments/${String(HOME)}.json`), "utf8")),
    HOME,
  );
  if (deployment.gitCommit !== V4_BUILD)
    throw new Error(`Deployment record must refer to the v4 build ${V4_BUILD}`);
  const keystoreAddress = (name: string): Address =>
    getAddress(
      cast([
        "wallet",
        "address",
        "--keystore",
        resolve(cfg.keystores?.dir ?? "", name),
        "--password-file",
        cfg.keystores?.passwordFile ?? "",
      ]),
    );
  const roles: Record<Role, Address> = {
    owner: getAddress(deployment.roles.owner),
    registrar: getAddress(deployment.roles.registrar),
    config: getAddress(deployment.roles.config),
    guardian: getAddress(deployment.roles.guardian),
  };
  if (!DRY) {
    for (const role of ["registrar", "guardian"] as const) {
      const name = cfg.keystores?.[role];
      if (name && keystoreAddress(name) !== roles[role])
        throw new Error(`keystores.${role} is not the recorded ${role} ${roles[role]}`);
    }
  }
  const prev: ResultsFile | undefined = existsSync(outPath)
    ? (JSON.parse(readFileSync(outPath, "utf8")) as ResultsFile)
    : undefined;
  const ctx: Ctx = {
    cfg,
    outPath,
    rpcUrl,
    client,
    deployment,
    oracle: getAddress(deployment.contracts.ERC8262Oracle),
    router: getAddress(deployment.contracts.ERC8262Verifier),
    roles,
    configHash0: deployment.providerConfig.configHash as Hex,
    submitter: !DRY && cfg.keystores?.submitter ? keystoreAddress(cfg.keystores.submitter) : null,
    ercRef,
    sdk,
    drillKeys: new Set(),
    drillAttestations: new Set(prev?.drillAttestations ?? []),
    earlier: [],
    earlierSections: [],
    lastBlock: 0n,
    logChunk: LOG_CHUNK,
    writable: false,
  };
  if (!DRY) {
    for (const [name, signer] of Object.entries(cfg.signers ?? {})) {
      if (getAddress(signer.oracle) !== ctx.oracle || signer.providerId !== 2)
        throw new Error(`signer ${name} must serve provider 2 on ${ctx.oracle}`);
    }
  }
  current = ctx;
  log(
    `${DRY ? "DRY RUN (reads only): " : ""}Oracle ${ctx.oracle}, router ${ctx.router} on ${String(HOME)}; sections ${RAN.join(" ")}`,
  );

  // A partial rerun merges into outPath's results, which must come from the same setup.
  if (process.env.QUAL_SECTIONS && prev) {
    requireSameServices(prev, serviceRefs(cfg));
    if (prev.buildRef !== V4_BUILD)
      throw new Error(`${outPath}: incompatible or absent v4 buildRef`);
    const mismatch =
      prev.xochiSdk?.commit !== sdk.commit
        ? `xochi-sdk ${String(prev.xochiSdk?.commit)}, not ${sdk.commit}`
        : prev.ercRef?.commit !== ercRef.commit || prev.ercRef.dirty !== ercRef.dirty
          ? `ERC-8262 ${String(prev.ercRef?.commit)}${prev.ercRef?.dirty ? " (dirty)" : ""}, not ${ercRef.commit}${ercRef.dirty ? " (dirty)" : ""}`
          : prev.chainId !== HOME
            ? `chain ${String(prev.chainId)}, not ${String(HOME)}`
            : !prev.oracle || getAddress(prev.oracle) !== ctx.oracle
              ? `Oracle ${String(prev.oracle)}, not ${ctx.oracle}`
              : (prev.submitter ?? null) !== ctx.submitter
                ? `submitter ${String(prev.submitter)}, not ${String(ctx.submitter)}`
                : prev.dryRun !== DRY
                  ? `dryRun ${String(prev.dryRun)}, not ${String(DRY)}`
                  : undefined;
    if (mismatch) throw new Error(`${outPath} ran on ${mismatch}; rerun all sections`);
  }

  // X reads the previous file's drill keys, aborted or not, so state a killed run left is found.
  const leftBehind = await preflight(ctx, prev?.drillKeys ?? []);
  if (!DRY && leftBehind.length > 0)
    throw new Error(
      `preflight: ${leftBehind.join(", ")} failed: the chain holds state a run left behind (or another build); restore it first (runbook "Restoring by hand")`,
    );
  if (process.env.QUAL_SECTIONS && prev?.aborted)
    throw new Error(
      `${outPath} records an aborted run; preflight finds its state restored, so move the file aside and rerun`,
    );
  if (process.env.QUAL_SECTIONS && prev) {
    // Keep the earlier records of the sections this run does not repeat (X always repeats).
    const ran = new Set(RAN.map((s) => s[0]));
    ctx.earlier = (prev.results ?? []).filter((r) => !ran.has(r.id[0] as string));
    ctx.earlierSections = prev.sections ?? [];
  }
  // A dry run reads a live results file's drill keys (runbook "Restoring by hand") but never
  // overwrites it.
  ctx.writable = !(DRY && prev && prev.dryRun === false);
  if (!ctx.writable) log(`${outPath} holds a live run: reporting on stdout only`);

  const run: [string, (c: Ctx) => Promise<void>][] = [
    ["S", staleProof],
    ["P", pause],
    ["D", deny],
    ["K", keyRotation],
    ["R", signerPublisherRotation],
    ["C", configRotation],
    ["B", rollback],
    ["O", outage],
    ["W", delivery],
  ];
  for (const [letter, fn] of run) {
    if (!section(letter)) continue;
    if (DRY && !"SW".includes(letter)) continue;
    checkAbort();
    await fn(ctx);
    checkAbort();
  }

  await prover?.destroy();
  await bbApi?.destroy();
  writeResults(ctx, false);
  const all = [...ctx.earlier, ...results];
  const failed = all.filter((r) => r.outcome === "FAIL");
  log(
    `${String(all.length)} checks, ${String(failed.length)} failed${ctx.writable ? `; results in ${outPath}` : ""}`,
  );
  if (failed.length > 0) process.exitCode = 1;
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? (err.stack ?? err.message) : String(err);
  process.stderr.write(`soak-drills ${err instanceof Abort ? "aborted" : "failed"}: ${message}\n`);
  if (current?.writable) {
    try {
      writeResults(current, true, err instanceof Error ? err.message : String(err));
      process.stderr.write(`partial results (aborted: true) in ${current.outPath}\n`);
    } catch (writeError) {
      process.stderr.write(
        `Could not confirm checkpoint at ${current.outPath}: ${String(writeError)}\n`,
      );
    }
  }
  process.exit(1);
});
