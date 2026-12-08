/**
 * scripts/sanctions-tree.ts must build exactly the tree the non_membership circuit checks:
 * it reproduces the root v4 registered for the demo list, and on a small SDN fixture a
 * non-member proves and verifies while a listed address cannot produce a witness.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Noir } from "@noir-lang/noir_js";
import { Barretenberg, UltraHonkBackend } from "@aztec-foundation/bb.js";
import {
  buildSanctionsTree,
  nonMembershipWitness,
  parseSdnEvmAddresses,
  OFAC_SET_ID,
} from "../../scripts/sanctions-tree.ts";

const REPO_ROOT = resolve(import.meta.dirname, "../..");

function loadNonMembershipCircuit() {
  const perProject = resolve(REPO_ROOT, "circuits/non_membership/target/non_membership.json");
  const workspace = resolve(REPO_ROOT, "circuits/target/non_membership.json");
  return JSON.parse(readFileSync(existsSync(perProject) ? perProject : workspace, "utf-8"));
}

/** sdn.xml shape: EVM addresses under several currency tags, one twice, plus entries to skip. */
const SDN_FIXTURE = `<?xml version="1.0" standalone="yes"?>
<sdnList xmlns="https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/XML">
  <publshInformation>
    <Publish_Date>12/08/2026</Publish_Date>
    <Record_Count>2</Record_Count>
  </publshInformation>
  <sdnEntry>
    <uid>1</uid>
    <idList>
      <id><uid>11</uid><idType>Digital Currency Address - USDT</idType><idNumber>0xabcdefabcdefabcdefabcdefabcdefabcdefabcd</idNumber></id>
      <id><uid>12</uid><idType>Digital Currency Address - ETH</idType><idNumber>0xABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD</idNumber></id>
      <id><uid>13</uid><idType>Digital Currency Address - TRX</idType><idNumber>TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE</idNumber></id>
      <id><uid>14</uid><idType>Passport</idType><idNumber>0x5555555555555555555555555555555555555555</idNumber></id>
    </idList>
  </sdnEntry>
  <sdnEntry>
    <uid>2</uid>
    <idList>
      <id><uid>21</uid><idType>Digital Currency Address - ARB</idType><idNumber>0x7777777777777777777777777777777777777777</idNumber></id>
      <id><uid>22</uid><idType>Digital Currency Address - XBT</idType><idNumber>bc1qa5wkgaew2dkv56kfvj49j0av5nml45x9ek9hz6</idNumber></id>
      <id><uid>23</uid><idType>Digital Currency Address - ETH</idType><idNumber>0x1111111111111111111111111111111111111111</idNumber></id>
    </idList>
  </sdnEntry>
</sdnList>
`;

const NON_MEMBER = "0x4444444444444444444444444444444444444444";
const MEMBER = "0x7777777777777777777777777777777777777777";
const TIMESTAMP = "1800000000";

describe("sanctions tree builder", () => {
  let api: Barretenberg;

  beforeAll(async () => {
    api = await Barretenberg.new({ threads: 2 });
  });

  afterAll(async () => {
    await api.destroy();
  });

  it("reproduces the demo root registered on v4", async () => {
    const demo = JSON.parse(readFileSync(resolve(REPO_ROOT, "deployments/config/sanctions-demo-testnet.json"), "utf-8"));
    const listed = demo.leaves.slice(1, -1).map((l: { value: string }) => l.value);
    const tree = await buildSanctionsTree(api, listed, BigInt(demo.setId));
    expect(`0x${tree.root.toString(16).padStart(64, "0")}`).toBe(demo.root);
  });

  it("keeps only EVM addresses, checksummed, deduplicated and sorted", () => {
    const parsed = parseSdnEvmAddresses(SDN_FIXTURE);
    expect(parsed.addresses).toEqual([
      "0x1111111111111111111111111111111111111111",
      "0x7777777777777777777777777777777777777777",
      "0xABcdEFABcdEFabcdEfAbCdefabcdeFABcDEFabCD",
    ]);
    expect(parsed.countsByType).toEqual({ USDT: 1, ETH: 2, ARB: 1 });
    expect(parsed.publishDate).toBe("12/08/2026");
  });

  it("a non-member proves and verifies against the fixture root", async () => {
    const circuit = loadNonMembershipCircuit();
    const tree = await buildSanctionsTree(api, parseSdnEvmAddresses(SDN_FIXTURE).addresses, OFAC_SET_ID);
    const { witness } = await new Noir(circuit).execute({ ...nonMembershipWitness(tree, NON_MEMBER), timestamp: TIMESTAMP });
    const backend = new UltraHonkBackend(circuit.bytecode, api);
    const proof = await backend.generateProof(witness, { verifierTarget: "evm" });
    expect(BigInt(proof.publicInputs[0])).toBe(tree.root);
    expect(BigInt(proof.publicInputs[4])).toBe(BigInt(NON_MEMBER));
    expect(await backend.verifyProof(proof, { verifierTarget: "evm" })).toBe(true);
  });

  it("a listed address gets no witness, and its neighbours do not prove it absent", async () => {
    const tree = await buildSanctionsTree(api, parseSdnEvmAddresses(SDN_FIXTURE).addresses, OFAC_SET_ID);
    expect(() => nonMembershipWitness(tree, MEMBER)).toThrow("is on the list");
    // The adjacent pair just below MEMBER, with MEMBER as the high leaf, is the closest a prover gets.
    const forged = { ...nonMembershipWitness(tree, NON_MEMBER), submitter: MEMBER, timestamp: TIMESTAMP };
    await expect(new Noir(loadNonMembershipCircuit()).execute(forged)).rejects.toThrow("Non-membership result mismatch");
  });
});
