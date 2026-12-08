import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import type { Address, Hex } from "viem";

/** A `@xochi/provider` signing daemon, reached over HTTP or through an operator command. */
export interface SignerConfig {
  providerId: number;
  /** xochi-sdk commit the signer's `@xochi/provider` daemon runs; recorded with the results. */
  daemonRef: string;
  chainId: number;
  oracle: Address;
  http?: string;
  apiKeyFile?: string;
  /** Gets the request body on stdin and prints the daemon's JSON; `{route}` is substituted. */
  command?: string[];
}

export interface SignedResponse {
  signature: Hex;
  pubkeyX: Hex;
  pubkeyY: Hex;
  signerPubkeyHash: Hex;
  payloadHash: Hex;
}

/** The daemon answered with a refusal (non-2xx, or an `error` body). */
export class DaemonRefused extends Error {
  readonly signer: string;
  readonly body: string;

  constructor(signer: string, body: string) {
    super(`${signer} refused: ${body}`);
    this.signer = signer;
    this.body = body;
  }
}

export async function callDaemon(
  name: string,
  signer: SignerConfig,
  route: "/sign" | "/sign-multi",
  body: Record<string, unknown>,
): Promise<SignedResponse> {
  const payload = JSON.stringify(body);
  let text: string;
  if (signer.http) {
    const apiKey = readFileSync(signer.apiKeyFile as string, "utf8").trim();
    const response = await fetch(new URL(route, signer.http), {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}` },
      body: payload,
    });
    text = await response.text();
    if (!response.ok)
      throw new DaemonRefused(name, `${String(response.status)} ${text.slice(0, 300)}`);
  } else {
    const [cmd, ...args] = (signer.command as string[]).map((arg) =>
      arg.replaceAll("{route}", route),
    );
    const run = spawnSync(cmd as string, args, {
      input: payload,
      encoding: "utf8",
      timeout: 60_000,
    });
    if (run.status !== 0) {
      throw new Error(
        `${name}: signer command exited ${String(run.status)}: ${run.stderr.slice(0, 300)}`,
      );
    }
    text = run.stdout.trim();
  }
  const parsed = JSON.parse(text) as Partial<SignedResponse> & { error?: string; code?: string };
  if (parsed.error !== undefined || !parsed.signature)
    throw new DaemonRefused(name, text.slice(0, 300));
  return parsed as SignedResponse;
}
