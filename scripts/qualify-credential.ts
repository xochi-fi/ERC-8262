/**
 * ERC-8262#28 qualification: ATTESTATION (0x04) credential proofs against a live testnet Oracle.
 *
 * The holder (the submitter keystore) asks the hosted test issuer for a credential over
 * the widget's wire format (an EIP-191 signed request); the issuer adds it to a new
 * epoch tree and publishes the root from provider 1's publisher. Every case below is a
 * real UltraHonk proof over that credential unless marked "crafted" (a valid proof whose
 * public inputs were edited: the Oracle validates inputs before it verifies). Accepted
 * cases are submitted and read back; refused cases are `eth_call`s from the submitter.
 * Root revocation and expiry need provider 1's hosted publisher or 48 h, so they run on
 * an anvil fork of the live chain (publisher impersonated, clock advanced).
 *
 *   node scripts/qualify-credential.ts <qual.json> <results.json>
 *
 * qual.json: the qualify-quorum signers file plus
 *   { "issuer": "https://issuer-stg.xochi.fi", "otherWallet": "0x..." }
 * `otherWallet` is any address other than the holder (the wrong wallet / submitter).
 */

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { randomBytes } from "node:crypto";

import { Noir } from "@noir-lang/noir_js";
import { Barretenberg } from "@aztec/bb.js";
import {
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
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

type AbiError = Extract<Abi[number], { type: "error" }>;

const REPO_ROOT = resolve(import.meta.dirname, "..");
const BASE = 84532;
const SEPOLIA = 11155111;
const EU = 0;
/** The v1 Oracle on 84532: another deployment on the same chain. */
const ALT_ORACLE: Address = "0xC07a6Cb873135474674c3eFb4769573583558386";
const MAX_PROOF_AGE = 3600n;
const CREDENTIAL_ROOT_TTL = 48n * 3600n;
const ANVIL_PORT = 8599;

interface QualConfig {
  rpc: Record<string, string>;
  keystores: { dir: string; passwordFile: string; submitter: string };
  issuer: string;
  otherWallet: Address;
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
  path: "ProofBundler" | "raw witness" | "crafted" | "read" | "issuer" | "anvil fork";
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
  if (!cfg.issuer || !cfg.otherWallet) throw new Error(`${configPath}: issuer and otherWallet required`);
  const otherWallet = getAddress(cfg.otherWallet);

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
  const deployment = deploymentOf(BASE);
  const base = clientOf(BASE);
  const sepolia = clientOf(SEPOLIA);
  if ((await base.getChainId()) !== BASE) throw new Error("rpc.84532 is not Base Sepolia");
  if ((await sepolia.getChainId()) !== SEPOLIA) throw new Error("rpc.11155111 is not Sepolia");
  const oracle = deployment.contracts.ERC8262Oracle;
  const sepoliaOracle = deploymentOf(SEPOLIA).contracts.ERC8262Oracle;
  const keystore = ["--keystore", resolve(cfg.keystores.dir, cfg.keystores.submitter), "--password-file", cfg.keystores.passwordFile];
  const holder = getAddress(cast(["wallet", "address", ...keystore]));
  if (holder === otherWallet) throw new Error("otherWallet must differ from the holder");
  log(`Oracle ${oracle} on ${String(BASE)}; holder ${holder}; issuer ${cfg.issuer}`);

  const chainNow = async (client: PublicClient = base): Promise<bigint> =>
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

  // ---- issue ----------------------------------------------------------------

  const issuerOrigin = new URL(cfg.issuer).origin;
  const request = {
    issuer: issuerOrigin,
    chainId: BASE,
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
  const credential: IssuedCredential = {
    providerId: BigInt(issued.providerId),
    submitter: getAddress(issued.submitter),
    credentialType: issued.credentialType,
    credentialAttribute: BigInt(issued.credentialAttribute),
    expiryTimestamp: BigInt(issued.expiryTimestamp),
    credentialRoot: issued.credentialRoot,
    merkleIndex: BigInt(issued.merkleIndex),
    merklePath: issued.merklePath,
  };
  const root = credential.credentialRoot;
  const onBase = await rootInfo(base, oracle, root);
  record({
    id: "K0",
    criterion: "setup",
    title: `issuer credential for the holder: provider ${issued.providerId}, type ${String(issued.credentialType)}, index ${issued.merkleIndex}, root ${root}`,
    expected: "root registered to provider 1 on 84532",
    observed: `providerId ${onBase.providerId.toString()}, registeredAt ${onBase.registeredAt.toString()}, revoked ${String(onBase.revoked)}`,
    outcome:
      onBase.providerId === 1n && onBase.registeredAt > 0n && !onBase.revoked ? "pass" : "FAIL",
    path: "issuer",
  });
  if (onBase.registeredAt === 0n) throw new Error("issued root is not on the Oracle");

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
      opts.client ?? base,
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
  const pre = await simulate(base, oracle, holder, p1);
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
        cfg.rpc[String(BASE)] as string,
        ...keystore,
        "--json",
      ]),
    ) as { transactionHash: Hex; status: string; gasUsed: string };
    const receipt = await base.getTransactionReceipt({ hash: sent.transactionHash });
    const [valid, attestation] = (await base.readContract({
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
  const control = await simulate(base, oracle, holder, held);
  record({
    id: "K3",
    criterion: "control",
    title: "held proof from the holder on 84532 (control for K4-K9)",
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
  const onSepolia = await rootInfo(sepolia, sepoliaOracle, root);
  await expectRevert(
    "K6",
    "wrong chain",
    `held proof on chain 11155111 (root registeredAt there: ${onSepolia.registeredAt.toString()})`,
    `CredentialRootNotFound(${root})`,
    held,
    { client: sepolia, at: sepoliaOracle },
  );
  await expectRevert(
    "K7",
    "wrong Oracle",
    `held proof submitted to ${ALT_ORACLE} on 84532`,
    `CredentialRootNotFound(${root})`,
    held,
    { at: ALT_ORACLE },
  );
  {
    // A valid proof over a tree no one published: provider 4 has no publisher.
    bbApi ??= await Barretenberg.new();
    const tree = await CredentialTree.build(bbApi, [
      {
        providerId: 4n,
        submitter: holder,
        credentialType: credential.credentialType,
        credentialAttribute: credential.credentialAttribute,
        expiryTimestamp: credential.expiryTimestamp,
      },
    ]);
    const foreign = tree.issued(0);
    const p4 = await prove(foreign);
    await expectRevert(
      "K8",
      "unregistered provider",
      `0x04 proof over an unpublished provider-4 tree (root ${foreign.credentialRoot})`,
      `CredentialRootNotFound(${foreign.credentialRoot})`,
      p4,
    );
    const words = hexToBytes(held.publicInputs);
    words.set(hexToBytes(pad(toHex(4), { size: 32 })), 0);
    await expectRevert(
      "K9",
      "unregistered provider",
      "held proof with provider_id set to 4 (provider 1's root)",
      "CredentialRootProviderMismatch(1, 4)",
      held,
      { publicInputs: toHex(words), path: "crafted" },
    );
    let publish: string;
    try {
      await base.simulateContract({
        address: oracle,
        abi: ABI,
        functionName: "publishCredentialRoot",
        args: [4n, foreign.credentialRoot, "q28", 0n, 0n, "0x"],
        account: holder,
      });
      publish = "success";
    } catch (err) {
      publish = decodeRevert(err);
    }
    record({
      id: "K10",
      criterion: "unregistered provider",
      title: "publishCredentialRoot for provider 4 (no publisher registered)",
      expected: `NotProviderPublisher(4, ${holder})`,
      observed: `eth_call: ${publish}`,
      outcome: publish === `NotProviderPublisher(4, ${holder})` ? "pass" : "FAIL",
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

  // ---- fork: revoked and expired root -----------------------------------------

  const forkBlock = await base.getBlockNumber();
  const anvil: ChildProcess = spawn(
    "anvil",
    ["--fork-url", cfg.rpc[String(BASE)] as string, "--fork-block-number", forkBlock.toString(), "--port", String(ANVIL_PORT), "--silent"],
    { stdio: "ignore", env: { ...process.env, MISE_QUIET: "1" } },
  );
  const forkUrl = `http://127.0.0.1:${String(ANVIL_PORT)}`;
  try {
    await waitForRpc(forkUrl);
    const fork = createPublicClient({ transport: http(forkUrl) }) as PublicClient;
    const rpc = async (method: string, params: unknown[]): Promise<unknown> =>
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      fork.request({ method: method as any, params: params as any });
    // A proof dated at the fork head, so freshness holds on the fork.
    const forkHeld = await prove(credential, await chainNow(fork));
    const forkControl = await simulate(fork, oracle, holder, forkHeld);
    record({
      id: "K12",
      criterion: "control",
      title: `fork of 84532 at block ${forkBlock.toString()}: proof accepted before any change`,
      expected: "success",
      observed: `eth_call: ${forkControl}`,
      outcome: forkControl === "success" ? "pass" : "FAIL",
      path: "anvil fork",
    });
    const snapshot = (await rpc("evm_snapshot", [])) as Hex;

    const publisher = (await fork.readContract({
      address: oracle,
      abi: ABI,
      functionName: "getProviderPublisher",
      args: [1n],
    })) as Address;
    await rpc("anvil_impersonateAccount", [publisher]);
    await rpc("anvil_setBalance", [publisher, toHex(10n ** 18n)]);
    cast(["send", oracle, "revokeCredentialRoot(bytes32)", root, "--from", publisher, "--unlocked", "--rpc-url", forkUrl]);
    const revoked = await rootInfo(fork, oracle, root);
    await expectRevert(
      "K13",
      "revoked root",
      `provider 1's publisher revokes the root on the fork (revoked=${String(revoked.revoked)}), same proof`,
      `CredentialRootExpired(${root}, ${onBase.registeredAt.toString()})`,
      forkHeld,
      { client: fork, path: "anvil fork" },
    );

    await rpc("evm_revert", [snapshot]);
    const expiresAt = onBase.registeredAt + CREDENTIAL_ROOT_TTL;
    await rpc("evm_setNextBlockTimestamp", [toHex(expiresAt + 1n)]);
    await rpc("evm_mine", []);
    await expectRevert(
      "K14",
      "expired root",
      `fork clock moved to registeredAt + 48 h + 1 s (${(expiresAt + 1n).toString()}), same proof`,
      `CredentialRootExpired(${root}, ${onBase.registeredAt.toString()})`,
      forkHeld,
      { client: fork, path: "anvil fork" },
    );
  } finally {
    anvil.kill();
  }

  await prover.destroy();
  await bbApi?.destroy();

  const failed = results.filter((r) => r.outcome === "FAIL");
  const summary = {
    chainId: BASE,
    oracle,
    holder,
    otherWallet,
    issuer: issuerOrigin,
    credentialRoot: root,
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
