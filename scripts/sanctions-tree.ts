/**
 * Sanctions tree builder for NON_MEMBERSHIP (0x06), from the EVM addresses on the
 * OFAC SDN list.
 *
 * Mirrors circuits/non_membership and circuits/shared/src/merkle.nr exactly:
 *
 *   leaf = pedersen([DOMAIN_LEAF_SUBJECT, value, set_id, salt])   (salt 0: the list is public)
 *   node = pedersen([DOMAIN_INTERNAL, left, right])
 *
 * Depth 20, leaves sorted by value, the sentinels 0 and r - 1 at the two ends, an
 * absent node is 0 (the same tree as deployments/config/sanctions-demo-testnet.json).
 * A submitter s proves it is not listed with the adjacent pair low < s < high.
 *
 * The OFAC tree uses set_id = OFAC_SET_ID ("OFAC_SDN"), fixed across refreshes, so an
 * unchanged list keeps its root.
 *
 * CLI (Node 22.6+ with --experimental-strip-types, default on Node 23.6+):
 *   node scripts/sanctions-tree.ts build <out.json>
 *     download the SDN XML (OFAC_SDN_URL overrides the URL) and write the list file
 *   node scripts/sanctions-tree.ts root <list.json>
 *     rebuild the root from the file's addresses; exit 1 unless it and the count match
 *   node scripts/sanctions-tree.ts witness <list.json> <address>
 *     print the 0x06 circuit inputs for <address> (all but timestamp); exit 1 if listed
 */

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { Barretenberg } from "@aztec-foundation/bb.js";
import { getAddress, type Address } from "viem";
import { BN254_R, TREE_DEPTH, buildLevels, pathFor, pedersen, toHex } from "./credential-tree.ts";

export const OFAC_SDN_URL = "https://www.treasury.gov/ofac/downloads/sdn.xml";
/** ASCII "MKL_SUB" (circuits/shared merkle). */
export const DOMAIN_LEAF_SUBJECT = 0x4d4b4c5f535542n;
/** ASCII "OFAC_SDN". */
export const OFAC_SET_ID = 0x4f4641435f53444en;

const DIGITAL_CURRENCY = "Digital Currency Address - ";
const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;

export interface SdnEvmAddresses {
  publishDate: string;
  recordCount: number;
  /** EVM-format `<id>` entries per currency tag, before deduplication. */
  countsByType: Record<string, number>;
  /** Checksummed, deduplicated, ascending by value. */
  addresses: Address[];
}

function tag(block: string, name: string): string | undefined {
  return new RegExp(`<${name}>([^<]*)</${name}>`).exec(block)?.[1]?.trim();
}

/**
 * Every `<id>` of sdn.xml whose idType is "Digital Currency Address - <tag>" and whose
 * idNumber is an EVM address, whatever the tag (ETH, USDT, USDC, ARB, BSC, ETC, ...):
 * one key controls the address on every EVM chain.
 */
export function parseSdnEvmAddresses(xml: string): SdnEvmAddresses {
  const publishDate = tag(xml, "Publish_Date");
  const recordCount = tag(xml, "Record_Count");
  if (publishDate === undefined || recordCount === undefined) throw new Error("not an SDN XML file (no publshInformation)");

  const countsByType: Record<string, number> = {};
  const unique = new Map<string, Address>();
  for (const [, block] of xml.matchAll(/<id>([\s\S]*?)<\/id>/g)) {
    const idType = tag(block, "idType");
    const idNumber = tag(block, "idNumber");
    if (!idType?.startsWith(DIGITAL_CURRENCY) || idNumber === undefined || !EVM_ADDRESS.test(idNumber)) continue;
    const currency = idType.slice(DIGITAL_CURRENCY.length);
    countsByType[currency] = (countsByType[currency] ?? 0) + 1;
    const lower = idNumber.toLowerCase();
    if (!unique.has(lower)) unique.set(lower, getAddress(lower));
  }
  // Same-length lowercase hex sorts as the values do.
  const addresses = [...unique.keys()].sort().map((k) => unique.get(k) as Address);
  return { publishDate, recordCount: Number(recordCount), countsByType, addresses };
}

export interface SanctionsTree {
  setId: bigint;
  root: bigint;
  /** Leaf values by index: 0, the sorted addresses, r - 1. */
  values: bigint[];
  levels: Map<bigint, bigint>[];
}

export async function buildSanctionsTree(api: Barretenberg, addresses: readonly string[], setId: bigint): Promise<SanctionsTree> {
  const listed = addresses.map((a) => BigInt(getAddress(a))).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const [i, v] of listed.entries()) {
    if (v === 0n) throw new Error("the zero address collides with the low sentinel");
    if (i > 0 && v === listed[i - 1]) throw new Error(`duplicate address 0x${v.toString(16).padStart(40, "0")}`);
  }
  const values = [0n, ...listed, BN254_R - 1n];
  if (BigInt(values.length) > 1n << BigInt(TREE_DEPTH)) throw new Error(`${String(listed.length)} addresses do not fit depth ${String(TREE_DEPTH)}`);

  const leaves = new Map<bigint, bigint>();
  for (const [i, v] of values.entries()) leaves.set(BigInt(i), await pedersen(api, [DOMAIN_LEAF_SUBJECT, v, setId, 0n]));
  const levels = await buildLevels(api, leaves);
  const root = levels[TREE_DEPTH].get(0n);
  if (root === undefined) throw new Error("empty tree");
  return { setId, root, values, levels };
}

/** The non_membership circuit inputs for `submitter`, except `timestamp`. Throws if it is listed. */
export function nonMembershipWitness(tree: SanctionsTree, submitter: string): Record<string, string | string[]> {
  const s = BigInt(getAddress(submitter));
  if (s === 0n) throw new Error("submitter must be non-zero");
  const high = tree.values.findIndex((v) => v >= s);
  if (high <= 0 || tree.values[high] === s) throw new Error(`${getAddress(submitter)} is on the list`);
  const low = high - 1;
  return {
    low_leaf: toHex(tree.values[low]),
    low_leaf_salt: "0",
    low_index: String(low),
    low_path: pathFor(tree.levels, BigInt(low)).map(toHex),
    high_leaf: toHex(tree.values[high]),
    high_leaf_salt: "0",
    high_index: String(high),
    high_path: pathFor(tree.levels, BigInt(high)).map(toHex),
    merkle_root: toHex(tree.root),
    set_id: toHex(tree.setId),
    is_non_member: "1",
    submitter: getAddress(submitter),
  };
}

export interface SanctionsList {
  note: string;
  proofType: 6;
  setId: string;
  salt: "0";
  depth: number;
  encoding: Record<string, string>;
  source: {
    url: string;
    downloadedAt: string;
    lastModified: string | null;
    sha256: string;
    bytes: number;
    publishDate: string;
    recordCount: number;
    selection: string;
  };
  countsByType: Record<string, number>;
  count: number;
  root: string;
  addresses: Address[];
}

async function build(api: Barretenberg, outPath: string): Promise<void> {
  const url = process.env.OFAC_SDN_URL ?? OFAC_SDN_URL;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${String(res.status)}`);
  const body = Buffer.from(await res.arrayBuffer());
  const downloadedAt = new Date().toISOString().replace(/\.\d+Z$/, "Z");
  const parsed = parseSdnEvmAddresses(body.toString("utf8"));
  const tree = await buildSanctionsTree(api, parsed.addresses, OFAC_SET_ID);
  const list: SanctionsList = {
    note: "EVM addresses on the OFAC SDN list as a NON_MEMBERSHIP (0x06) tree, built by scripts/sanctions-tree.ts. A proof against this root shows an address is not one of these as of the download; OFAC does not list every address a sanctioned party controls.",
    proofType: 6,
    setId: `0x${OFAC_SET_ID.toString(16)}`,
    salt: "0",
    depth: TREE_DEPTH,
    encoding: {
      leaf: "leaf_hash_subject(value, set_id, salt) = pedersen([DOMAIN_LEAF_SUBJECT, value, set_id, salt])",
      internal: "internal_hash(left, right) = pedersen([DOMAIN_INTERNAL, left, right])",
      empty: "an empty slot or sibling is 0",
      order: "leaves sorted by raw value, sentinels at 0 and BN254 r - 1",
    },
    source: {
      url,
      downloadedAt,
      lastModified: res.headers.get("last-modified"),
      sha256: createHash("sha256").update(body).digest("hex"),
      bytes: body.length,
      publishDate: parsed.publishDate,
      recordCount: parsed.recordCount,
      selection: `every <id> whose idType starts with "${DIGITAL_CURRENCY}" and whose idNumber is 0x + 40 hex; checksummed, deduplicated, sorted by value`,
    },
    countsByType: parsed.countsByType,
    count: parsed.addresses.length,
    root: toHex(tree.root),
    addresses: parsed.addresses,
  };
  writeFileSync(outPath, `${JSON.stringify(list, null, 2)}\n`);
  process.stderr.write(`root ${list.root} (${String(list.count)} addresses, SDN ${parsed.publishDate}, sha256 ${list.source.sha256})\n`);
}

async function treeFromList(api: Barretenberg, listPath: string): Promise<{ list: SanctionsList; tree: SanctionsTree }> {
  const list = JSON.parse(readFileSync(listPath, "utf8")) as SanctionsList;
  if (list.proofType !== 6 || list.salt !== "0" || list.depth !== TREE_DEPTH) throw new Error(`${listPath}: not a 0x06 depth-${String(TREE_DEPTH)} list`);
  return { list, tree: await buildSanctionsTree(api, list.addresses, BigInt(list.setId)) };
}

async function main(argv: string[]): Promise<void> {
  const [cmd, a, b] = argv;
  const usage = "usage: sanctions-tree.ts build <out.json> | root <list.json> | witness <list.json> <address>";
  if (a === undefined || (cmd === "witness" && b === undefined)) throw new Error(usage);
  const api = await Barretenberg.new();
  try {
    if (cmd === "build") {
      await build(api, a);
    } else if (cmd === "root") {
      const { list, tree } = await treeFromList(api, a);
      const root = toHex(tree.root);
      if (root !== list.root || list.addresses.length !== list.count) {
        throw new Error(`${a}: rebuilt root ${root} (${String(list.addresses.length)} addresses) != recorded ${list.root} (${String(list.count)})`);
      }
      process.stdout.write(`${root}\n`);
    } else if (cmd === "witness") {
      const { tree } = await treeFromList(api, a);
      process.stdout.write(`${JSON.stringify(nonMembershipWitness(tree, b as string), null, 2)}\n`);
    } else {
      throw new Error(usage);
    }
  } finally {
    await api.destroy();
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv.slice(2)).catch((err: unknown) => {
    process.stderr.write(`sanctions-tree: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
