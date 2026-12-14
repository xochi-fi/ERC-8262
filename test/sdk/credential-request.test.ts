// scripts/qualify-credential.ts signs its credential request as EIP-712 typed data
// (scripts/lib/credential-request.ts). This pins that form to the wire format in the
// pinned xochi-sdk (`packages/widget/src/credential/request.ts`, which the issuer
// imports): same digest, a body the issuer's schema accepts, and a cast signature that
// recovers to the holder. Needs ../xochi-sdk at `.xochi-sdk-ref`, unmodified under
// packages/widget, with its dependencies, and `cast` on PATH; refuses any other checkout.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { hashTypedData, verifyTypedData, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

import {
  credentialRequestTypedData,
  signCredentialRequest,
} from "../../scripts/lib/credential-request.ts";

const SDK = resolve(import.meta.dirname, "../../../xochi-sdk");
const WIRE = resolve(SDK, "packages/widget/src/credential/request.ts");

function git(...args: string[]): string {
  const run = spawnSync("git", ["-C", SDK, ...args], { encoding: "utf8" });
  if (run.status !== 0) throw new Error(`git ${args.join(" ")} in ${SDK}: ${run.stderr.trim()}`);
  return run.stdout.trim();
}

// Anvil's first account: a public test key.
const KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex;
const holder = privateKeyToAccount(KEY).address;

const request = {
  issuer: "https://issuer.example",
  chainId: 84532,
  oracle: "0x00000000000000000000000000000000000c0de1" as Address,
  holder,
  nonce: `0x${"ab".repeat(32)}` as Hex,
  issuedAt: 1_765_000_000,
};

describe("qualify-credential request", () => {
  beforeAll(() => {
    const ref = readFileSync(resolve(import.meta.dirname, "../../.xochi-sdk-ref"), "utf8").trim();
    expect(git("rev-parse", "HEAD"), "../xochi-sdk must be checked out at .xochi-sdk-ref").toBe(ref);
    expect(
      git("status", "--porcelain", "--", "packages/widget"),
      "../xochi-sdk packages/widget is modified",
    ).toBe("");
  });

  it("hashes like the pinned xochi-sdk wire format", async () => {
    const wire = await import(WIRE);
    expect(hashTypedData(credentialRequestTypedData(request))).toBe(
      hashTypedData(wire.credentialRequestTypedData(request)),
    );
  });

  it("is a body the issuer parses, signed by the holder", async () => {
    const wire = await import(WIRE);
    const body = signCredentialRequest(request, ["--private-key", KEY]);
    const parsed = wire.CredentialRequestSchema.parse(JSON.parse(JSON.stringify(body)));
    expect(parsed.format).toBe("eip712");
    expect(
      await verifyTypedData({
        ...wire.credentialRequestTypedData(parsed),
        address: holder,
        signature: parsed.signature,
      }),
    ).toBe(true);
  });
});
