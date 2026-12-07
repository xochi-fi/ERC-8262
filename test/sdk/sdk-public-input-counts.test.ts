/**
 * Public-input count parity between @xochi/sdk, the circuits and the Oracle.
 *
 * The SDK pads and checks proofs against `PUBLIC_INPUT_COUNTS`; the Oracle
 * refuses any other length (`ProofTypes.expectedPublicInputCount`). A circuit
 * that gains a public input (0x08's signed `timestamp`, ERC-8262#17) must move
 * all three together. Requires compiled circuits and ../xochi-sdk (cross-repo).
 */

import { describe, it, expect } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { PUBLIC_INPUT_COUNTS, PROOF_TYPES } from "@xochi/sdk";

const REPO_ROOT = resolve(import.meta.dirname, "../..");

/** Circuit name per proof type; names match `ProofTypes` constants lowercased. */
const CIRCUITS = Object.fromEntries(
  Object.entries(PROOF_TYPES).map(([name, id]) => [id, name.toLowerCase()]),
) as Record<number, string>;

function circuitPublicCount(name: string): number {
  const workspace = resolve(REPO_ROOT, `circuits/target/${name}.json`);
  const perProject = resolve(REPO_ROOT, `circuits/${name}/target/${name}.json`);
  const path = existsSync(workspace) ? workspace : perProject;
  const { abi } = JSON.parse(readFileSync(path, "utf8")) as {
    abi: { parameters: { visibility: string }[] };
  };
  return abi.parameters.filter((p) => p.visibility === "public").length;
}

function solidityCounts(): Record<string, number> {
  const source = readFileSync(resolve(REPO_ROOT, "src/libraries/ProofTypes.sol"), "utf8");
  const counts: Record<string, number> = {};
  for (const m of source.matchAll(/if \(proofType == ([A-Z_]+)\) return (\d+);/g)) {
    counts[m[1] as string] = Number(m[2]);
  }
  return counts;
}

describe("public input counts", () => {
  const solidity = solidityCounts();

  it("covers all nine proof types", () => {
    expect(Object.keys(PUBLIC_INPUT_COUNTS)).toHaveLength(9);
    expect(Object.keys(solidity)).toHaveLength(9);
  });

  for (const [name, id] of Object.entries(PROOF_TYPES)) {
    it(`${name} (0x0${String(id)}): SDK == circuit == Oracle`, () => {
      const sdk = PUBLIC_INPUT_COUNTS[id as keyof typeof PUBLIC_INPUT_COUNTS];
      expect(sdk).toBe(circuitPublicCount(CIRCUITS[id] as string));
      expect(sdk).toBe(solidity[name]);
    });
  }

  it("RISK_SCORE_SIGNED carries 12 (signed timestamp public, ERC-8262#17)", () => {
    expect(PUBLIC_INPUT_COUNTS[PROOF_TYPES.RISK_SCORE_SIGNED]).toBe(12);
  });
});
