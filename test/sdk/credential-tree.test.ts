/**
 * scripts/credential-tree.ts must build exactly the tree the attestation circuit checks:
 * the fixture root reproduces, and its witnesses execute in the compiled circuit.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Noir } from "@noir-lang/noir_js";
import { Barretenberg } from "@aztec-foundation/bb.js";
import {
  buildCredentialTree,
  rootFromPath,
  pedersen,
  DOMAIN_LEAF_VALUE,
  type Issuance,
} from "../../scripts/credential-tree.ts";

const REPO_ROOT = resolve(import.meta.dirname, "../..");

function loadAttestationCircuit() {
  const perProject = resolve(REPO_ROOT, "circuits/attestation/target/attestation.json");
  const workspace = resolve(REPO_ROOT, "circuits/target/attestation.json");
  return JSON.parse(readFileSync(existsSync(perProject) ? perProject : workspace, "utf-8"));
}

/** circuits/attestation/Prover.toml: provider 42, submitter 0xdead, singleton tree. */
const FIXTURE: Issuance = {
  providerId: 42,
  credentials: [{ submitter: "0xdead", credentialType: 1, credentialAttribute: "999", expiryTimestamp: 2000000000 }],
};
const FIXTURE_ROOT = "0x24ce58f9ed6ca066d25f66b15b0eb1dccebe6e457f5aa0fcd353d82d539f5ed5";

const ISSUER: Issuance = {
  providerId: 1,
  credentials: [
    { submitter: "0x000000000000000000000000000000000000dEaD", credentialType: 1, credentialAttribute: "1", expiryTimestamp: 2000000000 },
    { submitter: "0x00000000000000000000000000000000000beef1", credentialType: 4, credentialAttribute: "7", expiryTimestamp: 2000000000 },
    { submitter: "0x00000000000000000000000000000000000beef2", credentialType: 1, credentialAttribute: "2", expiryTimestamp: 2000000000 },
  ],
};

describe("credential tree builder", () => {
  let api: Barretenberg;

  beforeAll(async () => {
    api = await Barretenberg.new();
  });

  afterAll(async () => {
    await api.destroy();
  });

  it("reproduces the attestation fixture root (no epoch leaf)", async () => {
    const tree = await buildCredentialTree(api, FIXTURE, null);
    expect(tree.root).toBe(FIXTURE_ROOT);
    expect(tree.credentials[0].merklePath.every((s) => BigInt(s) === 0n)).toBe(true);
  });

  it("gives a new root per epoch for the same credentials", async () => {
    const a = await buildCredentialTree(api, ISSUER, 1n);
    const b = await buildCredentialTree(api, ISSUER, 2n);
    expect(a.root).not.toBe(b.root);
    expect(a.credentials[1].credentialHash).toBe(b.credentials[1].credentialHash);
  });

  it("emits paths that recompute the root", async () => {
    const tree = await buildCredentialTree(api, ISSUER, 5n);
    for (const c of tree.credentials) {
      const leaf = await pedersen(api, [DOMAIN_LEAF_VALUE, BigInt(c.credentialHash)]);
      const root = await rootFromPath(api, leaf, BigInt(c.index), c.merklePath.map(BigInt));
      expect(root).toBe(BigInt(tree.root));
    }
  });

  it("every witness executes in the compiled attestation circuit", async () => {
    const noir = new Noir(loadAttestationCircuit());
    const tree = await buildCredentialTree(api, ISSUER, 5n);
    for (const c of tree.credentials) {
      const { witness } = await noir.execute({
        credential_attribute: c.credentialAttribute,
        expiry_timestamp: String(c.expiryTimestamp),
        merkle_index: c.index,
        merkle_path: c.merklePath,
        provider_id: String(tree.providerId),
        credential_type: String(c.credentialType),
        is_valid: true,
        credential_root: tree.root,
        current_timestamp: "1800000000",
        submitter: c.submitter,
      });
      expect(witness).toBeDefined();
    }
  });

  it("a witness from one epoch does not satisfy the next epoch's root", async () => {
    const noir = new Noir(loadAttestationCircuit());
    const old = await buildCredentialTree(api, ISSUER, 5n);
    const next = await buildCredentialTree(api, ISSUER, 6n);
    const c = old.credentials[0];
    await expect(
      noir.execute({
        credential_attribute: c.credentialAttribute,
        expiry_timestamp: String(c.expiryTimestamp),
        merkle_index: c.index,
        merkle_path: c.merklePath,
        provider_id: String(old.providerId),
        credential_type: String(c.credentialType),
        is_valid: true,
        credential_root: next.root,
        current_timestamp: "1800000000",
        submitter: c.submitter,
      }),
    ).rejects.toThrow();
  });
});
