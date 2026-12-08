/**
 * ERC-8262#28 qualification: ATTESTATION (0x04) credential proofs against a live testnet Oracle.
 *
 * The holder (the submitter keystore) asks the hosted test issuer for a credential over
 * the widget's wire format (an EIP-191 signed request); the issuer adds it to a new
 * epoch tree and publishes the root from provider 1's publisher. Every case below is a
 * real UltraHonk proof over that credential unless marked "crafted" (a valid proof whose
 * public inputs were edited: the Oracle validates inputs before it verifies). Accepted
 * cases are submitted and read back; refused cases are `eth_call`s from the submitter.
 * Revocation runs live: the root's provider publisher (`revoker`, see below) or else the
 * Oracle owner (an EOA on testnet) revokes a superseded root of the holder's. Expiry
 * needs 48 h, so it runs on an anvil fork (clock advanced); the held proof is written to
 * the results so the same check can be repeated live later.
 *
 *   node scripts/qualify-credential.ts <qual.json> <results.json>
 *   QUAL_CHAIN=11155111 node scripts/qualify-credential.ts ...   # qualify Sepolia instead
 *
 * QUAL_CHAIN (84532 or 11155111, default 84532) is the chain qualified; the other test
 * chain is the wrong-chain check. The issuer must publish to that chain's Oracle.
 *
 * qual.json: the qualify-quorum signers file plus
 *   { "issuer": "https://issuer-stg.xochi.fi", "issuerRef": "<the issuer's 40-hex xochi-sdk commit>" }
 *   and either `keystores.owner` (the Oracle owner) or `revoker`:
 *   { "address": "0x..", "command": [argv] }, a command that sends `revokeCredentialRoot`
 *   from that address (a provider publisher whose key stays on its host) and prints the
 *   transaction hash as its last line. `{chainId}`, `{oracle}` and `{root}` in any
 *   argument are replaced (each value must be hex or decimal). The revoker must be the
 *   root's provider publisher on the Oracle under test (see qual.example.json).
 * The wrong wallet / submitter is a fresh random address, never a role holder.
 * `@xochi/sdk` must be at `.xochi-sdk-ref` (see lib/sdk-commit.ts). The run refuses
 * uncommitted changes under scripts/, deployments/ or circuits/ unless QUAL_ALLOW_DIRTY=1
 * and records `ercRef` (lib/erc-ref.ts).
 */

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";

import { Noir } from "@noir-lang/noir_js";
import { Barretenberg } from "@aztec-foundation/bb.js";
import {
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  getAddress,
  hexToBytes,
  http,
  pad,
  toEventSelector,
  toHex,
  zeroAddress,
  type Abi,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import {
  CredentialTree,
  ERC8262Prover,
  PROOF_TYPES,
  ProofBundler,
  buildAttestationInputs,
  parseDeployment,
  type Deployment,
  type IssuedCredential,
} from "@xochi/sdk";
import { NodeCircuitLoader } from "@xochi/sdk/node";

import { checkErcRef } from "./lib/erc-ref.ts";
import { checkSdkCommit } from "./lib/sdk-commit.ts";

type AbiError = Extract<Abi[number], { type: "error" }>;

const REPO_ROOT = resolve(import.meta.dirname, "..");
const TEST_CHAINS = [84532, 11155111] as const;
/** The chain qualified (QUAL_CHAIN); the other test chain is the wrong-chain check. */
const HOME = Number(process.env.QUAL_CHAIN ?? TEST_CHAINS[0]);
if (!(TEST_CHAINS as readonly number[]).includes(HOME))
  throw new Error(`QUAL_CHAIN must be one of ${TEST_CHAINS.join(", ")}`);
const OTHER = HOME === TEST_CHAINS[0] ? TEST_CHAINS[1] : TEST_CHAINS[0];
const EU = 0;
/** The v2 Oracle (same address on both test chains): another deployment on the same chain. */
const ALT_ORACLE: Address = "0x88CC9cd6C5df1E83f1629052d4E6610E9A4D4a18";
const MAX_PROOF_AGE = 3600n;
// No provider holds this id (provider 4 is registered on v4); asserted at startup.
const UNREGISTERED_PROVIDER = 5n;
const CREDENTIAL_ROOT_TTL = 48n * 3600n;
const ANVIL_PORT = 8599;

interface QualConfig {
  rpc: Record<string, string>;
  keystores: { dir: string; passwordFile: string; submitter: string; owner?: string };
  issuer: string;
  revoker?: { address: Address; command: string[] };
  /** xochi-sdk commit the issuer runs; recorded with the results. */
  issuerRef: string;
}

type Outcome = "pass" | "FAIL";

interface CaseResult {
  id: string;
  criterion: string;
  title: string;
  expected: string;
  observed: string;
  outcome: Outcome;
  tx?: Hex;
  path: "ProofBundler" | "raw witness" | "crafted" | "read" | "issuer" | "anvil fork" | "admin";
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

function loadAbi(): Abi {
  const oracle = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "out/ERC8262Oracle.sol/ERC8262Oracle.json"), "utf8"),
  ) as { abi: Abi };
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

interface Held {
  proof: Hex;
  publicInputs: Hex;
  timestamp: bigint;
  path: CaseResult["path"];
}

async function simulate(
  client: PublicClient,
  oracle: Address,
  from: Address,
  held: Held,
  publicInputs: Hex = held.publicInputs,
): Promise<string> {
  try {
    await client.simulateContract({
      address: oracle,
      abi: ABI,
      functionName: "submitCompliance",
      args: [EU, PROOF_TYPES.ATTESTATION, held.proof, publicInputs, pad("0x00", { size: 32 })],
      account: from,
    });
    return "success";
  } catch (err) {
    return decodeRevert(err);
  }
}

function cast(args: string[], input?: string): string {
  const run = spawnSync("cast", args, {
    encoding: "utf8",
    input,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, MISE_QUIET: "1" },
  });
  if (run.status !== 0) throw new Error(`cast ${args[0] ?? ""} failed: ${run.stderr.slice(0, 500)}`);
  return run.stdout.trim();
}

/** Run the configured revoker command; its last stdout line is the transaction hash. */
function runRevoker(command: string[], vars: Record<string, string>): Hex {
  for (const [key, value] of Object.entries(vars)) {
    if (!/^0x[0-9a-fA-F]+$|^\d+$/.test(value))
      throw new Error(`revoker: {${key}} must be hex or decimal, got ${value}`);
  }
  const [bin, ...args] = command.map((arg) =>
    arg.replace(/\{(chainId|oracle|root)\}/g, (_, key: string) => vars[key] as string),
  );
  if (!bin) throw new Error("revoker.command is empty");
  const run = spawnSync(bin, args, { encoding: "utf8", timeout: 120_000 });
  if (run.error) throw new Error(`revoker failed: ${run.error.message}`);
  if (run.status !== 0) throw new Error(`revoker failed: ${run.stderr.slice(0, 500)}`);
  const tx = run.stdout.trim().split("\n").at(-1) ?? "";
  if (!/^0x[0-9a-f]{64}$/i.test(tx)) throw new Error(`revoker printed no transaction hash: ${tx}`);
  return tx as Hex;
}

async function waitForRpc(url: string): Promise<void> {
  for (let i = 0; i < 60; i += 1) {
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      });
      if (response.ok) return;
    } catch {
      // anvil not listening yet; retry below
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`anvil at ${url} did not start`);
}

async function main(): Promise<void> {
  const [configPath, outPath] = process.argv.slice(2);
  if (!configPath || !outPath)
    throw new Error("usage: qualify-credential.ts <qual.json> <results.json>");
  const cfg = JSON.parse(readFileSync(configPath, "utf8")) as QualConfig;
  if (!cfg.issuer || !(cfg.keystores.owner || cfg.revoker))
    throw new Error(`${configPath}: issuer and one of keystores.owner or revoker required`);
  if (cfg.revoker) {
    const { address, command } = cfg.revoker;
    const argv = Array.isArray(command) ? command : [];
    if (argv.length === 0 || argv.some((a) => typeof a !== "string" || a === ""))
      throw new Error(`${configPath}: revoker.command must be a non-empty argv`);
    cfg.revoker = { address: getAddress(address), command };
  }
  if (!/^[0-9a-f]{40}$/.test(cfg.issuerRef ?? ""))
    throw new Error(`${configPath}: needs issuerRef (the issuer's 40-hex xochi-sdk commit)`);
  const ercRef = checkErcRef();
  const sdk = checkSdkCommit();
  // A throwaway address that holds no role and no credential.
  const otherWallet = privateKeyToAccount(generatePrivateKey()).address;

  const deploymentOf = (chainId: number): Deployment =>
    parseDeployment(
      JSON.parse(readFileSync(resolve(REPO_ROOT, `deployments/${String(chainId)}.json`), "utf8")),
      chainId,
    );
  const clientOf = (chainId: number): PublicClient => {
    const rpc = cfg.rpc[String(chainId)];
    if (!rpc) throw new Error(`rpc.${String(chainId)} required`);
    return createPublicClient({ transport: http(rpc) }) as PublicClient;
  };
  const deployment = deploymentOf(HOME);
  const home = clientOf(HOME);
  const other = clientOf(OTHER);
  for (const [client, chainId] of [[home, HOME], [other, OTHER]] as const) {
    if ((await client.getChainId()) !== chainId)
      throw new Error(`rpc.${String(chainId)} is not chain ${String(chainId)}`);
  }
  const oracle = deployment.contracts.ERC8262Oracle;
  const otherOracle = deploymentOf(OTHER).contracts.ERC8262Oracle;
  const keystoreOf = (name: string): string[] => [
    "--keystore",
    resolve(cfg.keystores.dir, name),
    "--password-file",
    cfg.keystores.passwordFile,
  ];
  const keystore = keystoreOf(cfg.keystores.submitter);
  const holder = getAddress(cast(["wallet", "address", ...keystore]));
  if (holder === otherWallet) throw new Error("otherWallet must differ from the holder");
  log(`Oracle ${oracle} on ${String(HOME)}; holder ${holder}; issuer ${cfg.issuer}`);
  for (const fn of ["getProviderPublisher", "getCredentialSigner"] as const) {
    const held = (await home.readContract({
      address: oracle,
      abi: ABI,
      functionName: fn,
      args: [UNREGISTERED_PROVIDER],
    })) as Address;
    if (held !== zeroAddress)
      throw new Error(
        `${fn}(${UNREGISTERED_PROVIDER.toString()}) is ${held}: K8-K10 need a provider id no one holds`,
      );
  }

  const chainNow = async (client: PublicClient = home): Promise<bigint> =>
    (await client.getBlock({ blockTag: "latest" })).timestamp;
  const rootInfo = async (
    client: PublicClient,
    at: Address,
    root: Hex,
  ): Promise<{ providerId: bigint; registeredAt: bigint; revoked: boolean }> => {
    try {
      return (await client.readContract({
        address: at,
        abi: ABI,
        functionName: "getCredentialRoot",
        args: [root],
      })) as { providerId: bigint; registeredAt: bigint; revoked: boolean };
    } catch (err) {
      // getCredentialRoot reverts for a root that was never published.
      if (decodeRevert(err).startsWith("CredentialRootNotFound(")) {
        return { providerId: 0n, registeredAt: 0n, revoked: false };
      }
      throw err;
    }
  };

  /**
   * rootInfo for a root the issuer just published. The issuer may use another RPC
   * provider than this run, whose head can trail by a block, so poll briefly.
   */
  const publishedRootInfo = async (at: Hex): ReturnType<typeof rootInfo> => {
    for (let i = 0; ; i += 1) {
      const info = await rootInfo(home, oracle, at);
      if (info.registeredAt > 0n || i >= 30) return info;
      await new Promise((r) => setTimeout(r, 2000));
    }
  };

  // ---- issue ----------------------------------------------------------------

  const issuerOrigin = new URL(cfg.issuer).origin;
  /** Ask the issuer for the holder's credential; each call publishes a new epoch root. */
  const issue = async (): Promise<IssuedCredential> => {
    const request = {
      issuer: issuerOrigin,
      chainId: HOME,
      oracle,
      holder,
      nonce: toHex(randomBytes(32)),
      issuedAt: Number(await chainNow()),
    };
    const message = [
      "Xochi credential request",
      `Issuer: ${request.issuer}`,
      `Chain: ${String(request.chainId)}`,
      `Oracle: ${getAddress(request.oracle)}`,
      `Holder: ${getAddress(request.holder)}`,
      `Nonce: ${request.nonce}`,
      `Issued at: ${String(request.issuedAt)}`,
    ].join("\n");
    const signature = cast(["wallet", "sign", ...keystore, message]) as Hex;
    const response = await fetch(new URL("/credentials", issuerOrigin), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...request, signature }),
    });
    const body = await response.text();
    if (!response.ok) throw new Error(`issuer ${String(response.status)}: ${body.slice(0, 300)}`);
    const issued = JSON.parse(body) as {
      providerId: string;
      submitter: string;
      credentialType: number;
      credentialAttribute: string;
      expiryTimestamp: string;
      credentialRoot: Hex;
      merkleIndex: string;
      merklePath: Hex[];
    };
    const word = /^0x[0-9a-f]{64}$/;
    const path = Array.isArray(issued.merklePath) ? issued.merklePath : [];
    if (!word.test(issued.credentialRoot) || path.length === 0 || !path.every((h) => word.test(h)))
      throw new Error(`issuer: credentialRoot and merklePath must be 32-byte lowercase hex`);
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
  const credential = await issue();
  const root = credential.credentialRoot;
  const onHome = await publishedRootInfo(root);
  record({
    id: "K0",
    criterion: "setup",
    title: `issuer credential for the holder: provider ${credential.providerId.toString()}, type ${String(credential.credentialType)}, index ${credential.merkleIndex.toString()}, root ${root}`,
    expected: `root registered to provider 1 on ${String(HOME)}`,
    observed: `providerId ${onHome.providerId.toString()}, registeredAt ${onHome.registeredAt.toString()}, revoked ${String(onHome.revoked)}`,
    outcome:
      onHome.providerId === 1n && onHome.registeredAt > 0n && !onHome.revoked ? "pass" : "FAIL",
    path: "issuer",
  });
  if (onHome.registeredAt === 0n) throw new Error("issued root is not on the Oracle");

  // ---- prove ----------------------------------------------------------------

  const loader = new NodeCircuitLoader(REPO_ROOT);
  const prover = new ERC8262Prover(loader);
  const bundler = new ProofBundler(prover, deployment);
  const prove = async (cred: IssuedCredential, currentTimestamp?: bigint): Promise<Held> => {
    const timestamp = currentTimestamp ?? (await chainNow());
    const bundle = await bundler.attestation({
      credential: cred,
      jurisdictionId: EU,
      currentTimestamp: Number(timestamp),
    });
    return { proof: bundle.proof, publicInputs: bundle.publicInputs, timestamp, path: "ProofBundler" };
  };
  const expectRevert = async (
    id: string,
    criterion: string,
    title: string,
    expected: string,
    held: Held,
    opts: { client?: PublicClient; at?: Address; from?: Address; publicInputs?: Hex; path?: CaseResult["path"] } = {},
  ): Promise<void> => {
    const observed = await simulate(
      opts.client ?? home,
      opts.at ?? oracle,
      opts.from ?? holder,
      held,
      opts.publicInputs,
    );
    record({
      id,
      criterion,
      title,
      expected,
      observed: `eth_call: ${observed}`,
      outcome: observed.startsWith(expected) ? "pass" : "FAIL",
      path: opts.path ?? held.path,
    });
  };

  // K1: a valid proof is accepted and recorded.
  const p1 = await prove(credential);
  const pre = await simulate(home, oracle, holder, p1);
  if (pre !== "success") {
    record({ id: "K1", criterion: "valid", title: "0x04 proof over the issued credential", expected: "accepted", observed: `eth_call: ${pre}`, outcome: "FAIL", path: "ProofBundler" });
  } else {
    const sent = JSON.parse(
      cast([
        "send",
        oracle,
        "submitCompliance(uint8,uint8,bytes,bytes,bytes32)",
        String(EU),
        String(PROOF_TYPES.ATTESTATION),
        p1.proof,
        p1.publicInputs,
        pad("0x00", { size: 32 }),
        "--rpc-url",
        cfg.rpc[String(HOME)] as string,
        ...keystore,
        "--json",
      ]),
    ) as { transactionHash: Hex; status: string; gasUsed: string };
    const receipt = await home.getTransactionReceipt({ hash: sent.transactionHash });
    const [valid, attestation] = (await home.readContract({
      address: oracle,
      abi: ABI,
      functionName: "checkComplianceByType",
      args: [holder, EU, PROOF_TYPES.ATTESTATION],
    })) as [boolean, { proofType: number; subject: Address }];
    const ok = receipt.status === "success" && valid && attestation.subject === holder;
    log(`  K1 gas ${receipt.gasUsed.toString()}`);
    record({
      id: "K1",
      criterion: "valid",
      title: "0x04 proof over the issued credential",
      expected: "accepted",
      observed: `status ${receipt.status}, checkComplianceByType(holder, EU, 0x04) ${String(valid)}`,
      outcome: ok ? "pass" : "FAIL",
      tx: sent.transactionHash,
      path: "ProofBundler",
    });
  }
  await expectRevert("K2", "replay", "K1's proof submitted again", "ProofAlreadyUsed(", p1);

  // A fresh, valid, unsubmitted proof; each refusal below changes one thing about it.
  const held = await prove(credential);
  const control = await simulate(home, oracle, holder, held);
  record({
    id: "K3",
    criterion: "control",
    title: `held proof from the holder on ${String(HOME)} (control for K4-K9)`,
    expected: "success",
    observed: `eth_call: ${control}`,
    outcome: control === "success" ? "pass" : "FAIL",
    path: "ProofBundler",
  });
  await expectRevert(
    "K4",
    "wrong submitter",
    `held proof submitted by ${otherWallet}`,
    "SubmitterMismatch(",
    held,
    { from: otherWallet },
  );
  {
    // The leaf binds the holder: another wallet cannot build a witness from it.
    const inputs = buildAttestationInputs({
      credentialAttribute: credential.credentialAttribute.toString(),
      expiryTimestamp: Number(credential.expiryTimestamp),
      merkleIndex: credential.merkleIndex.toString(),
      merklePath: credential.merklePath,
      providerId: credential.providerId.toString(),
      credentialType: credential.credentialType,
      credentialRoot: root,
      currentTimestamp: Number(await chainNow()),
      submitter: otherWallet,
    });
    const circuit = await loader.load("attestation");
    let failure = "witness generated";
    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      await new Noir(circuit as any).execute(inputs as any);
    } catch (err) {
      failure = err instanceof Error ? err.message : String(err);
    }
    record({
      id: "K5",
      criterion: "wrong wallet",
      title: `holder's credential proved as ${otherWallet}: witness`,
      expected: "Credential not in tree",
      observed: failure.slice(0, 160),
      outcome: failure.includes("Credential not in tree") ? "pass" : "FAIL",
      path: "raw witness",
    });
  }
  const onOther = await rootInfo(other, otherOracle, root);
  await expectRevert(
    "K6",
    "wrong chain",
    `held proof on chain ${String(OTHER)} (root registeredAt there: ${onOther.registeredAt.toString()})`,
    `CredentialRootNotFound(${root})`,
    held,
    { client: other, at: otherOracle },
  );
  await expectRevert(
    "K7",
    "wrong Oracle",
    `held proof submitted to ${ALT_ORACLE} on ${String(HOME)}`,
    `CredentialRootNotFound(${root})`,
    held,
    { at: ALT_ORACLE },
  );
  {
    // A valid proof over a tree no one published: UNREGISTERED_PROVIDER has no publisher.
    bbApi ??= await Barretenberg.new();
    const tree = await CredentialTree.build(bbApi, [
      {
        providerId: UNREGISTERED_PROVIDER,
        submitter: holder,
        credentialType: credential.credentialType,
        credentialAttribute: credential.credentialAttribute,
        expiryTimestamp: credential.expiryTimestamp,
      },
    ]);
    const foreign = tree.issued(0);
    const unregistered = await prove(foreign);
    await expectRevert(
      "K8",
      "unregistered provider",
      `0x04 proof over an unpublished provider-${UNREGISTERED_PROVIDER.toString()} tree (root ${foreign.credentialRoot})`,
      `CredentialRootNotFound(${foreign.credentialRoot})`,
      unregistered,
    );
    const words = hexToBytes(held.publicInputs);
    words.set(hexToBytes(pad(toHex(UNREGISTERED_PROVIDER), { size: 32 })), 0);
    await expectRevert(
      "K9",
      "unregistered provider",
      `held proof with provider_id set to ${UNREGISTERED_PROVIDER.toString()} (provider 1's root)`,
      `CredentialRootProviderMismatch(1, ${UNREGISTERED_PROVIDER.toString()})`,
      held,
      { publicInputs: toHex(words), path: "crafted" },
    );
    let publish: string;
    try {
      await home.simulateContract({
        address: oracle,
        abi: ABI,
        functionName: "publishCredentialRoot",
        args: [UNREGISTERED_PROVIDER, foreign.credentialRoot, "q28", 0n, 0n, "0x"],
        account: holder,
      });
      publish = "success";
    } catch (err) {
      publish = decodeRevert(err);
    }
    record({
      id: "K10",
      criterion: "unregistered provider",
      title: `publishCredentialRoot for provider ${UNREGISTERED_PROVIDER.toString()} (no publisher registered)`,
      expected: `NotProviderPublisher(${UNREGISTERED_PROVIDER.toString()}, ${holder})`,
      observed: `eth_call: ${publish}`,
      outcome:
        publish === `NotProviderPublisher(${UNREGISTERED_PROVIDER.toString()}, ${holder})`
          ? "pass"
          : "FAIL",
      path: "crafted",
    });
  }
  {
    const now = await chainNow();
    const stale = await prove(credential, now - MAX_PROOF_AGE - 60n);
    await expectRevert(
      "K11",
      "stale",
      "0x04 proof dated MAX_PROOF_AGE + 60 s before the chain head",
      "ProofTimestampStale(",
      stale,
    );
  }

  // ---- live: revoked root ---------------------------------------------------------
  //
  // The holder's next credential publishes root B; a further one publishes root C, so B
  // is superseded before the revoker revokes it (no other holder is left on a revoked
  // root). Root A (K0) is left alone for the live expiry check after its 48 h.

  const credB = await issue();
  const rootB = credB.credentialRoot;
  const infoB = await publishedRootInfo(rootB);
  const heldB = await prove(credB);
  const controlB = await simulate(home, oracle, holder, heldB);
  record({
    id: "K12",
    criterion: "control",
    title: `second credential, root B ${rootB} (registeredAt ${infoB.registeredAt.toString()}): held proof before revocation`,
    expected: "success",
    observed: `eth_call: ${controlB}`,
    outcome: controlB === "success" ? "pass" : "FAIL",
    path: "ProofBundler",
  });
  const credC = await issue();
  const infoC = await publishedRootInfo(credC.credentialRoot);
  record({
    id: "K13",
    criterion: "setup",
    title: `third credential supersedes B: root C ${credC.credentialRoot}`,
    expected: "root C registered to provider 1",
    observed: `providerId ${infoC.providerId.toString()}, registeredAt ${infoC.registeredAt.toString()}`,
    outcome: infoC.providerId === 1n && infoC.registeredAt > 0n ? "pass" : "FAIL",
    path: "issuer",
  });
  if (cfg.revoker) {
    const publisher = (await home.readContract({
      address: oracle,
      abi: ABI,
      functionName: "getProviderPublisher",
      args: [credB.providerId],
    })) as Address;
    if (getAddress(publisher) !== cfg.revoker.address)
      throw new Error(
        `revoker ${cfg.revoker.address} is not provider ${credB.providerId.toString()}'s publisher ${publisher}`,
      );
  }
  const revokeTx = cfg.revoker
    ? runRevoker(cfg.revoker.command, { chainId: String(HOME), oracle, root: rootB })
    : (
        JSON.parse(
          cast([
            "send",
            oracle,
            "revokeCredentialRoot(bytes32)",
            rootB,
            "--rpc-url",
            cfg.rpc[String(HOME)] as string,
            ...keystoreOf(cfg.keystores.owner as string),
            "--json",
          ]),
        ) as { transactionHash: Hex }
      ).transactionHash;
  const revokeReceipt = await home.waitForTransactionReceipt({ hash: revokeTx });
  const revokedB = await rootInfo(home, oracle, rootB);
  const revokedTopic = toEventSelector("CredentialRootRevoked(bytes32)");
  const revokedLogged = revokeReceipt.logs.some(
    (l) =>
      getAddress(l.address) === getAddress(oracle) &&
      l.topics[0] === revokedTopic &&
      l.topics[1]?.toLowerCase() === rootB.toLowerCase(),
  );
  const revokerOk =
    (!cfg.revoker || getAddress(revokeReceipt.from) === cfg.revoker.address) &&
    !!revokeReceipt.to &&
    getAddress(revokeReceipt.to) === getAddress(oracle) &&
    revokedLogged;
  record({
    id: "K14",
    criterion: "setup",
    title: cfg.revoker
      ? `provider 1 publisher ${getAddress(cfg.revoker.address)} revokeCredentialRoot(root B)`
      : `Oracle owner revokeCredentialRoot(root B)`,
    expected: "status 1 to the Oracle, CredentialRootRevoked(B), revoked true",
    observed: `status ${revokeReceipt.status}, from ${revokeReceipt.from}, to ${String(revokeReceipt.to)}, CredentialRootRevoked(B) logged ${String(revokedLogged)}, revoked ${String(revokedB.revoked)}`,
    outcome: revokeReceipt.status === "success" && revokerOk && revokedB.revoked ? "pass" : "FAIL",
    tx: revokeTx,
    path: "admin",
  });
  await expectRevert(
    "K15",
    "revoked root",
    "K12's held proof after root B is revoked (live)",
    `RevokedCredentialRoot(${rootB})`,
    heldB,
  );

  // ---- fork: expired root -----------------------------------------------------------

  const forkBlock = await home.getBlockNumber();
  const anvil: ChildProcess = spawn(
    "anvil",
    ["--fork-url", cfg.rpc[String(HOME)] as string, "--fork-block-number", forkBlock.toString(), "--port", String(ANVIL_PORT), "--silent"],
    { stdio: "ignore", env: { ...process.env, MISE_QUIET: "1" } },
  );
  const forkUrl = `http://127.0.0.1:${String(ANVIL_PORT)}`;
  const expiresAt = onHome.registeredAt + CREDENTIAL_ROOT_TTL;
  try {
    await waitForRpc(forkUrl);
    const fork = createPublicClient({ transport: http(forkUrl) }) as PublicClient;
    const rpc = async (method: string, params: unknown[]): Promise<unknown> =>
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      fork.request({ method: method as any, params: params as any });
    const forkControl = await simulate(fork, oracle, holder, held);
    record({
      id: "K16",
      criterion: "control",
      title: `fork of ${String(HOME)} at block ${forkBlock.toString()}: K3's held proof before any change`,
      expected: "success",
      observed: `eth_call: ${forkControl}`,
      outcome: forkControl === "success" ? "pass" : "FAIL",
      path: "anvil fork",
    });
    await rpc("evm_setNextBlockTimestamp", [toHex(expiresAt + 1n)]);
    await rpc("evm_mine", []);
    await expectRevert(
      "K17",
      "expired root",
      `fork clock moved to root A's registeredAt + 48 h + 1 s (${(expiresAt + 1n).toString()}), K3's held proof`,
      `CredentialRootExpired(${root}, ${onHome.registeredAt.toString()})`,
      held,
      { client: fork, path: "anvil fork" },
    );
  } finally {
    anvil.kill();
  }

  await prover.destroy();
  await bbApi?.destroy();

  const failed = results.filter((r) => r.outcome === "FAIL");
  const summary = {
    chainId: HOME,
    oracle,
    holder,
    otherWallet,
    ercRef,
    xochiSdk: sdk,
    issuer: issuerOrigin,
    issuerRef: cfg.issuerRef,
    credentialRoot: root,
    revokedRoot: rootB,
    /** K3's proof over root A: `eth_call` it from `holder` after `liveExpiryCheckAfter`. */
    heldProof: {
      proof: held.proof,
      publicInputs: held.publicInputs,
      liveExpiryCheckAfter: (expiresAt + 1n).toString(),
      expected: `CredentialRootExpired(${root}, ${onHome.registeredAt.toString()})`,
    },
    finishedAt: new Date().toISOString(),
    results,
  };
  writeFileSync(outPath, `${JSON.stringify(summary, null, 2)}\n`);
  log(`${String(results.length)} checks, ${String(failed.length)} failed; results in ${outPath}`);
  if (failed.length > 0) process.exitCode = 1;
}

let bbApi: Barretenberg | undefined;

main().catch((err: unknown) => {
  process.stderr.write(
    `qualify-credential failed: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`,
  );
  if (results.length > 0) process.stderr.write(`${JSON.stringify(results, null, 2)}\n`);
  process.exit(1);
});
