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
 * CLI (Node 23.6+, or 22.6+ with --experimental-strip-types):
 *   node scripts/sanctions-tree.ts download <sdn.xml>
 *     fetch OFAC's sdn.xml (OFAC_SDN_URL overrides the URL) to <sdn.xml>, its HTTP
 *     metadata and sha256 to <sdn.xml>.json; print the sha256
 *   node scripts/sanctions-tree.ts build <dir> <sdn.xml>
 *     write <dir>/sanctions-ofac-sdn-<publish date>-<sha256[:8]>.json from a downloaded
 *     sdn.xml (never overwrites); print its path
 *   node scripts/sanctions-tree.ts verify <list.json> <sdn.xml>
 *     check the list is exactly what build makes from <sdn.xml>
 *   node scripts/sanctions-tree.ts root <list.json>
 *     check the list (checksummed, sorted, counts) and rebuild its root; print it
 *   node scripts/sanctions-tree.ts witness <list.json> <address>
 *     print the 0x06 circuit inputs for <address> (all but timestamp); exit 1 if listed
 */

import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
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
const EVM_LIKE = /0x[0-9a-f]{40}/i;
/** sdn.xml is about 30 MB; anything far beyond that is not it. */
const MAX_SDN_BYTES = 256 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 120_000;

export interface SdnEvmAddresses {
  publishDate: string;
  recordCount: number;
  /** Every "Digital Currency Address" `<id>`, EVM or not. */
  digitalCurrencyEntries: number;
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
 * one key controls the address on every EVM chain. TRON (`T...`) and other non-EVM
 * encodings are out, even where the same key also has an EVM address.
 *
 * Fails closed: an SDN file with no digital currency entries, no EVM address, or an
 * idNumber holding an EVM address in any other form (prefix case, padding, extra text)
 * throws instead of producing a smaller list.
 */
export function parseSdnEvmAddresses(xml: string): SdnEvmAddresses {
  const publishDate = tag(xml, "Publish_Date");
  const recordCount = tag(xml, "Record_Count");
  if (publishDate === undefined || recordCount === undefined) throw new Error("not an SDN XML file (no publshInformation)");

  let digitalCurrencyEntries = 0;
  const countsByType: Record<string, number> = {};
  const unique = new Map<string, Address>();
  for (const [, block] of xml.matchAll(/<id>([\s\S]*?)<\/id>/g)) {
    const idType = tag(block, "idType");
    if (!idType?.startsWith(DIGITAL_CURRENCY)) continue;
    digitalCurrencyEntries++;
    const idNumber = tag(block, "idNumber") ?? "";
    if (!EVM_ADDRESS.test(idNumber)) {
      if (EVM_LIKE.test(idNumber)) throw new Error(`unrecognised EVM address form in ${idType}: ${JSON.stringify(idNumber)}`);
      continue;
    }
    const currency = idType.slice(DIGITAL_CURRENCY.length);
    countsByType[currency] = (countsByType[currency] ?? 0) + 1;
    const lower = idNumber.toLowerCase();
    if (!unique.has(lower)) unique.set(lower, getAddress(lower));
  }
  if (digitalCurrencyEntries === 0) throw new Error("no Digital Currency Address entries: the SDN format changed");
  if (unique.size === 0) throw new Error("no EVM addresses parsed: refusing an empty list");
  // Same-length lowercase hex sorts as the values do.
  const addresses = [...unique.keys()].sort().map((k) => unique.get(k) as Address);
  return { publishDate, recordCount: Number(recordCount), digitalCurrencyEntries, countsByType, addresses };
}

export interface SanctionsTree {
  setId: bigint;
  root: bigint;
  /** Leaf values by index: 0, the sorted addresses, r - 1. */
  values: bigint[];
  levels: Map<bigint, bigint>[];
}

export async function buildSanctionsTree(api: Barretenberg, addresses: readonly string[], setId: bigint): Promise<SanctionsTree> {
  if (addresses.length === 0) throw new Error("refusing an empty list: its root admits every address");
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

/** What `download` records next to sdn.xml, as `<sdn.xml>.json`. */
export interface SdnDownload {
  url: string;
  /** Where the redirects ended, without the presigned query. */
  finalUrl: string;
  etag: string | null;
  lastModified: string | null;
  downloadedAt: string;
  sha256: string;
  bytes: number;
}

export interface SanctionsList {
  note: string;
  proofType: 6;
  setId: string;
  salt: "0";
  depth: number;
  encoding: Record<string, string>;
  source: SdnDownload & {
    publishDate: string;
    recordCount: number;
    digitalCurrencyEntries: number;
    selection: string;
  };
  countsByType: Record<string, number>;
  count: number;
  root: string;
  addresses: Address[];
}

export async function download(xmlPath: string): Promise<SdnDownload> {
  const url = process.env.OFAC_SDN_URL ?? OFAC_SDN_URL;
  const res = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${String(res.status)}`);
  const declared = res.headers.get("content-length");
  if (declared !== null && Number(declared) > MAX_SDN_BYTES) throw new Error(`GET ${url}: ${declared} bytes is not an SDN file`);
  const body = Buffer.from(await res.arrayBuffer());
  if (body.length > MAX_SDN_BYTES) throw new Error(`GET ${url}: ${String(body.length)} bytes is not an SDN file`);
  if (declared !== null && body.length !== Number(declared)) {
    throw new Error(`GET ${url}: got ${String(body.length)} of ${declared} bytes`);
  }
  const meta: SdnDownload = {
    url,
    finalUrl: res.url.split("?")[0],
    etag: res.headers.get("etag")?.replaceAll('"', "") ?? null,
    lastModified: res.headers.get("last-modified"),
    downloadedAt: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
    sha256: createHash("sha256").update(body).digest("hex"),
    bytes: body.length,
  };
  writeFileSync(xmlPath, body);
  writeFileSync(`${xmlPath}.json`, `${JSON.stringify(meta, null, 2)}\n`);
  return meta;
}

function isoDate(publishDate: string): string {
  const m = /^(\d{2})\/(\d{2})\/(\d{4})$/.exec(publishDate);
  if (m === null) throw new Error(`unexpected Publish_Date ${publishDate}`);
  return `${m[3]}-${m[1]}-${m[2]}`;
}

/** The list `build` writes for an sdn.xml body and its download metadata. */
export async function listFromSdn(api: Barretenberg, xml: Buffer, meta: SdnDownload): Promise<SanctionsList> {
  if (createHash("sha256").update(xml).digest("hex") !== meta.sha256 || xml.length !== meta.bytes) {
    throw new Error("sdn.xml does not match its download metadata");
  }
  const parsed = parseSdnEvmAddresses(xml.toString("utf8"));
  const tree = await buildSanctionsTree(api, parsed.addresses, OFAC_SET_ID);
  return {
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
      ...meta,
      publishDate: parsed.publishDate,
      recordCount: parsed.recordCount,
      digitalCurrencyEntries: parsed.digitalCurrencyEntries,
      selection: `every <id> whose idType starts with "${DIGITAL_CURRENCY}" and whose idNumber is 0x + 40 hex; checksummed, deduplicated, sorted by value`,
    },
    countsByType: parsed.countsByType,
    count: parsed.addresses.length,
    root: toHex(tree.root),
    addresses: parsed.addresses,
  };
}

/**
 * Check a list file's shape (0x06, depth 20, salt 0; addresses non-empty, checksummed,
 * strictly ascending; counts consistent) and rebuild its root. Throws on any mismatch.
 */
export async function checkList(api: Barretenberg, list: SanctionsList): Promise<SanctionsTree> {
  if (list.proofType !== 6 || list.salt !== "0" || list.depth !== TREE_DEPTH) throw new Error(`not a 0x06 depth-${String(TREE_DEPTH)} list`);
  if (list.count !== list.addresses.length) throw new Error(`count ${String(list.count)} != ${String(list.addresses.length)} addresses`);
  const tagged = Object.values(list.countsByType).reduce((a, b) => a + b, 0);
  if (tagged < list.count) throw new Error(`countsByType sums to ${String(tagged)}, below count ${String(list.count)}`);
  for (const [i, a] of list.addresses.entries()) {
    if (getAddress(a) !== a) throw new Error(`${a} is not checksummed`);
    if (i > 0 && BigInt(a) <= BigInt(list.addresses[i - 1])) throw new Error(`addresses not strictly ascending at ${a}`);
  }
  const tree = await buildSanctionsTree(api, list.addresses, BigInt(list.setId));
  if (toHex(tree.root) !== list.root) throw new Error(`rebuilt root ${toHex(tree.root)} != recorded ${list.root}`);
  return tree;
}

const readList = (path: string): SanctionsList => JSON.parse(readFileSync(path, "utf8")) as SanctionsList;

async function build(api: Barretenberg, dir: string, xmlPath: string): Promise<void> {
  const meta = JSON.parse(readFileSync(`${xmlPath}.json`, "utf8")) as SdnDownload;
  const list = await listFromSdn(api, readFileSync(xmlPath), meta);
  const out = join(dir, `sanctions-ofac-sdn-${isoDate(list.source.publishDate)}-${meta.sha256.slice(0, 8)}.json`);
  if (existsSync(out)) throw new Error(`${out} exists; refusing to overwrite`);
  writeFileSync(out, `${JSON.stringify(list, null, 2)}\n`, { flag: "wx" });
  process.stderr.write(`root ${list.root} (${String(list.count)} addresses, SDN ${list.source.publishDate}, sha256 ${meta.sha256})\n`);
  process.stdout.write(`${out}\n`);
}

async function verify(api: Barretenberg, listPath: string, xmlPath: string): Promise<void> {
  const list = readList(listPath);
  // The download metadata is the first seven `source` keys; the rest come from the XML.
  const { publishDate, recordCount, digitalCurrencyEntries, selection, ...meta } = list.source;
  const rebuilt = await listFromSdn(api, readFileSync(xmlPath), meta);
  if (JSON.stringify(rebuilt) !== JSON.stringify(list)) throw new Error(`${listPath} is not what build makes from ${xmlPath}`);
  if (meta.url !== OFAC_SDN_URL) process.stderr.write(`warning: ${listPath} was downloaded from ${meta.url}, not ${OFAC_SDN_URL}\n`);
  process.stdout.write(`${list.root}\n`);
}

async function main(argv: string[]): Promise<void> {
  const [cmd, a, b] = argv;
  const usage =
    "usage: sanctions-tree.ts download <sdn.xml> | build <dir> <sdn.xml> | verify <list.json> <sdn.xml> | root <list.json> | witness <list.json> <address>";
  const arity: Record<string, number> = { download: 1, build: 2, verify: 2, root: 1, witness: 2 };
  if (cmd === undefined || arity[cmd] === undefined || argv.length !== arity[cmd] + 1) throw new Error(usage);
  if (cmd === "download") {
    process.stdout.write(`${(await download(a)).sha256}\n`);
    return;
  }
  const api = await Barretenberg.new();
  try {
    if (cmd === "build") await build(api, a, b);
    else if (cmd === "verify") await verify(api, a, b);
    else if (cmd === "root") process.stdout.write(`${toHex((await checkList(api, readList(a))).root)}\n`);
    else process.stdout.write(`${JSON.stringify(nonMembershipWitness(await checkList(api, readList(a)), b), null, 2)}\n`);
  } finally {
    await api.destroy();
  }
}

if (process.argv[1] !== undefined && realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1])) {
  main(process.argv.slice(2)).catch((err: unknown) => {
    process.stderr.write(`sanctions-tree: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
