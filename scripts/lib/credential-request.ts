/**
 * The holder's credential request (0x04) as EIP-712 typed data, the form the xochi-sdk
 * widget sends since xochi-sdk#441 (`format: "eip712"`). Mirrors
 * `credentialRequestTypedData` in xochi-sdk `packages/widget/src/credential/request.ts`;
 * test/sdk/credential-request.test.ts fails if the two hash differently.
 */

import { spawnSync } from "node:child_process";
import { getAddress, type Address, type Hex } from "viem";

export type UnsignedCredentialRequest = {
  issuer: string;
  chainId: number;
  oracle: Address;
  holder: Address;
  nonce: Hex;
  issuedAt: number;
};

export const CREDENTIAL_REQUEST_TYPES = {
  EIP712Domain: [
    { name: "name", type: "string" },
    { name: "version", type: "string" },
    { name: "chainId", type: "uint256" },
    { name: "verifyingContract", type: "address" },
  ],
  CredentialRequest: [
    { name: "issuer", type: "string" },
    { name: "holder", type: "address" },
    { name: "nonce", type: "bytes32" },
    { name: "issuedAt", type: "uint256" },
  ],
} as const;

/** Typed data for `request` under the issuer domain (bound to its chain and Oracle). */
export function credentialRequestTypedData(request: UnsignedCredentialRequest) {
  return {
    domain: {
      name: "Xochi Credential Issuer",
      version: "1",
      chainId: request.chainId,
      verifyingContract: getAddress(request.oracle),
    },
    types: CREDENTIAL_REQUEST_TYPES,
    primaryType: "CredentialRequest" as const,
    message: {
      issuer: request.issuer,
      holder: getAddress(request.holder),
      nonce: request.nonce,
      issuedAt: BigInt(request.issuedAt),
    },
  };
}

/**
 * Sign `request` with `cast wallet sign --data`; `signer` is cast's signer flags
 * (`--keystore <path>` or `--private-key <key>`). Returns the request body the issuer takes.
 */
export function signCredentialRequest(
  request: UnsignedCredentialRequest,
  signer: string[],
): UnsignedCredentialRequest & { signature: Hex; format: "eip712" } {
  const typed = credentialRequestTypedData(request);
  const json = JSON.stringify({
    ...typed,
    message: { ...typed.message, issuedAt: request.issuedAt },
  });
  const run = spawnSync("cast", ["wallet", "sign", ...signer, "--data", json], {
    encoding: "utf8",
    env: { ...process.env, MISE_QUIET: "1" },
  });
  if (run.status !== 0) throw new Error(`cast wallet sign failed: ${run.stderr.slice(0, 500)}`);
  return { ...request, signature: run.stdout.trim() as Hex, format: "eip712" };
}
