/**
 * Credentials tree builder for ATTESTATION (0x04) issuers.
 *
 * Mirrors circuits/attestation and circuits/shared/src/merkle.nr exactly:
 *
 *   credential_hash = pedersen([DOMAIN_CREDENTIAL, provider_id, submitter,
 *                               credential_type, credential_attribute, expiry_timestamp])
 *   leaf            = pedersen([DOMAIN_LEAF_VALUE, credential_hash])
 *   node            = pedersen([DOMAIN_INTERNAL, left, right])
 *
 * Depth 20, leaf i at index i, and an absent subtree is the literal 0 at every level
 * (the attestation fixture's singleton tree uses an all-zero path).
 *
 * The Oracle refuses to publish a root twice (`CredentialRootAlreadyPublished`) and a
 * root lives 48 h, so an unchanged credential set needs a fresh root per refresh. The
 * builder therefore puts an epoch leaf at the last index,
 * `leaf = pedersen([DOMAIN_LEAF_VALUE, pedersen([DOMAIN_TREE_EPOCH, provider_id, epoch])])`.
 * It cannot double as a credential: that would need a credential_hash preimage.
 * Every refresh changes the root and every holder's path, so holders fetch their
 * witness again after each publish (the previous root stays valid until its TTL ends).
 *
 * CLI (Node 22.6+ with --experimental-strip-types, default on Node 23.6+):
 *   node scripts/credential-tree.ts <issuance.json> <epoch> [out.json]
 * issuance.json: { "providerId": 1, "credentials": [ { "submitter": "0x..",
 *   "credentialType": 1, "credentialAttribute": "1", "expiryTimestamp": 1800000000 } ] }
 * Prints { root, epoch, cid, credentials: [ { ...entry, index, merklePath } ] } (or writes out.json).
 */

import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Barretenberg } from "@aztec-foundation/bb.js";

export const TREE_DEPTH = 20;
export const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** ASCII "CRED_H" (circuits/attestation). */
export const DOMAIN_CREDENTIAL = 0x435245445f48n;
/** ASCII "MKL_VAL" (circuits/shared merkle). */
export const DOMAIN_LEAF_VALUE = 0x4d4b4c5f56414cn;
/** ASCII "MKL_INT" (circuits/shared merkle). */
export const DOMAIN_INTERNAL = 0x4d4b4c5f494e54n;
/** ASCII "TREE_EPOCH"; off-circuit only, tags the per-refresh epoch leaf. */
export const DOMAIN_TREE_EPOCH = 0x545245455f45504f4348n;

export const EPOCH_LEAF_INDEX = (1n << BigInt(TREE_DEPTH)) - 1n;

export interface Credential {
  submitter: string;
  /** 1 = KYC basic, 4 = institutional (2/3 reserved). */
  credentialType: number;
  credentialAttribute: string;
  expiryTimestamp: number;
}

export interface Issuance {
  providerId: number;
  credentials: Credential[];
}

export interface CredentialWitness extends Credential {
  index: string;
  credentialHash: string;
  merklePath: string[];
}

export interface CredentialTree {
  providerId: number;
  epoch: string | null;
  root: string;
  credentials: CredentialWitness[];
}

export const toHex = (v: bigint): string => `0x${v.toString(16).padStart(64, "0")}`;

function toField(value: bigint | string | number, what: string): bigint {
  const v = BigInt(value);
  if (v < 0n || v >= BN254_R) throw new Error(`${what} must be a BN254 field element (< r): ${String(value)}`);
  return v;
}

function fieldBytes(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

export async function pedersen(api: Barretenberg, inputs: bigint[]): Promise<bigint> {
  const { hash } = await api.pedersenHash({ inputs: inputs.map(fieldBytes), hashIndex: 0 });
  return hash.reduce((acc: bigint, b: number) => (acc << 8n) | BigInt(b), 0n);
}

export async function credentialHash(api: Barretenberg, providerId: bigint, c: Credential): Promise<bigint> {
  if (c.credentialType < 1 || c.credentialType > 4) {
    throw new Error(`credentialType must be 1..4: ${String(c.credentialType)}`);
  }
  return pedersen(api, [
    DOMAIN_CREDENTIAL,
    providerId,
    toField(c.submitter, "submitter"),
    BigInt(c.credentialType),
    toField(c.credentialAttribute, "credentialAttribute"),
    BigInt(c.expiryTimestamp),
  ]);
}

/** Sparse depth-20 tree: `leaves` maps index -> leaf; absent nodes are 0. */
export async function buildLevels(api: Barretenberg, leaves: Map<bigint, bigint>): Promise<Map<bigint, bigint>[]> {
  const levels = [leaves];
  for (let d = 0; d < TREE_DEPTH; d++) {
    const below = levels[d];
    const parents = new Map<bigint, bigint>();
    const parentIdx = [...new Set([...below.keys()].map((i) => i >> 1n))].sort((a, b) => (a < b ? -1 : 1));
    for (const p of parentIdx) {
      const left = below.get(p << 1n) ?? 0n;
      const right = below.get((p << 1n) | 1n) ?? 0n;
      parents.set(p, await pedersen(api, [DOMAIN_INTERNAL, left, right]));
    }
    levels.push(parents);
  }
  return levels;
}

export function pathFor(levels: Map<bigint, bigint>[], index: bigint): bigint[] {
  return levels.slice(0, TREE_DEPTH).map((level, d) => level.get((index >> BigInt(d)) ^ 1n) ?? 0n);
}

/**
 * Build the tree. `epoch` null omits the epoch leaf (only for parity with the fixed
 * attestation fixture; a published root should always carry one).
 */
export async function buildCredentialTree(
  api: Barretenberg,
  issuance: Issuance,
  epoch: bigint | null,
): Promise<CredentialTree> {
  const providerId = toField(issuance.providerId, "providerId");
  if (issuance.credentials.length === 0) throw new Error("issuance has no credentials");
  if (BigInt(issuance.credentials.length) >= EPOCH_LEAF_INDEX) throw new Error("too many credentials");

  const hashes = await Promise.all(issuance.credentials.map((c) => credentialHash(api, providerId, c)));
  const leaves = new Map<bigint, bigint>();
  for (const [i, h] of hashes.entries()) leaves.set(BigInt(i), await pedersen(api, [DOMAIN_LEAF_VALUE, h]));
  if (epoch !== null) {
    const epochHash = await pedersen(api, [DOMAIN_TREE_EPOCH, providerId, toField(epoch, "epoch")]);
    leaves.set(EPOCH_LEAF_INDEX, await pedersen(api, [DOMAIN_LEAF_VALUE, epochHash]));
  }

  const levels = await buildLevels(api, leaves);
  const root = levels[TREE_DEPTH].get(0n);
  if (root === undefined) throw new Error("empty tree");

  return {
    providerId: issuance.providerId,
    epoch: epoch === null ? null : epoch.toString(),
    root: toHex(root),
    credentials: issuance.credentials.map((c, i) => ({
      ...c,
      index: String(i),
      credentialHash: toHex(hashes[i]),
      merklePath: pathFor(levels, BigInt(i)).map(toHex),
    })),
  };
}

/** Recompute a root from a witness, as the circuit does (for self-checks). */
export async function rootFromPath(api: Barretenberg, leaf: bigint, index: bigint, path: bigint[]): Promise<bigint> {
  let current = leaf;
  for (const [d, sibling] of path.entries()) {
    const isRight = ((index >> BigInt(d)) & 1n) === 1n;
    current = await pedersen(api, isRight ? [DOMAIN_INTERNAL, sibling, current] : [DOMAIN_INTERNAL, current, sibling]);
  }
  return current;
}

/** CID convention for test-issuer roots: the epoch is recoverable from the on-chain event. */
export const testIssuerCid = (providerId: number, epoch: bigint): string =>
  `erc8262-test-issuer:v1:provider-${String(providerId)}:epoch-${epoch.toString()}`;

async function main(argv: string[]): Promise<void> {
  const [issuancePath, epochArg, outPath] = argv;
  if (issuancePath === undefined || epochArg === undefined) {
    throw new Error("usage: credential-tree.ts <issuance.json> <epoch> [out.json]");
  }
  const issuance = JSON.parse(readFileSync(issuancePath, "utf8")) as Issuance;
  const epoch = BigInt(epochArg);
  const api = await Barretenberg.new();
  try {
    const tree = await buildCredentialTree(api, issuance, epoch);
    const out = `${JSON.stringify({ ...tree, cid: testIssuerCid(issuance.providerId, epoch) }, null, 2)}\n`;
    if (outPath === undefined) process.stdout.write(out);
    else writeFileSync(outPath, out, { mode: 0o600 });
    process.stderr.write(`root ${tree.root} (${String(tree.credentials.length)} credentials, epoch ${epochArg})\n`);
  } finally {
    await api.destroy();
  }
}

if (process.argv[1] !== undefined && realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1])) {
  main(process.argv.slice(2)).catch((err: unknown) => {
    process.stderr.write(`credential-tree: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
