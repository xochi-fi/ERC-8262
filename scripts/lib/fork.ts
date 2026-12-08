import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import {
  createPublicClient,
  http,
  toHex,
  type Address,
  type Hex,
  type PublicClient,
  type TransactionReceipt,
} from "viem";

/** An anvil fork that impersonates any sender: role holders act without their keys. */
export interface Fork {
  client: PublicClient;
  now(): Promise<bigint>;
  warp(seconds: bigint): Promise<bigint>;
  send(from: Address, to: Address, data: Hex): Promise<TransactionReceipt>;
  /** Raw JSON-RPC (anvil_* methods viem does not type). */
  rpc(method: string, params: unknown[]): Promise<unknown>;
  stop(): void;
}

/** A TCP port nothing listens on now. */
async function freePort(): Promise<number> {
  const server = createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  server.close();
  await once(server, "close");
  if (typeof address !== "object" || !address) throw new Error("no free port");
  return address.port;
}

/**
 * Fork `source` at `block` on a fresh port. Refuses to hand back a fork whose anvil
 * exited or whose block `block` is not the source chain's (a stale anvil on the port).
 */
export async function openFork(rpc: string, source: PublicClient, block: bigint): Promise<Fork> {
  const port = await freePort();
  const anvil = spawn(
    "anvil",
    [
      "--fork-url",
      rpc,
      "--fork-block-number",
      block.toString(),
      "--port",
      String(port),
      "--auto-impersonate",
      "--silent",
    ],
    { stdio: "ignore", env: { ...process.env, MISE_QUIET: "1" } },
  );
  const url = `http://127.0.0.1:${String(port)}`;
  const client = createPublicClient({ transport: http(url) }) as PublicClient;
  const rpcCall = async (method: string, params: unknown[]): Promise<unknown> => {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const body: unknown = await response.json();
    if (body && typeof body === "object" && "error" in body)
      throw new Error(`anvil ${method}: ${JSON.stringify(body.error)}`);
    return body && typeof body === "object" && "result" in body ? body.result : undefined;
  };
  try {
    for (let i = 0; ; i += 1) {
      if (anvil.exitCode !== null) throw new Error(`anvil exited ${String(anvil.exitCode)}`);
      try {
        await client.getChainId();
        break;
      } catch {
        if (i >= 60) throw new Error(`anvil at ${url} did not start`);
        await sleep(500);
      }
    }
    const [forked, original] = await Promise.all([
      client.getBlock({ blockNumber: block }),
      source.getBlock({ blockNumber: block }),
    ]);
    if (anvil.exitCode !== null || forked.hash !== original.hash)
      throw new Error(`fork on ${url} is not the source chain at block ${block.toString()}`);
  } catch (err) {
    anvil.kill();
    throw err;
  }
  const funded = new Set<string>();
  const now = async (): Promise<bigint> =>
    (await client.getBlock({ blockTag: "latest" })).timestamp;
  return {
    client,
    now,
    rpc: rpcCall,
    async warp(seconds) {
      await rpcCall("evm_increaseTime", [toHex(seconds)]);
      await rpcCall("evm_mine", []);
      return now();
    },
    async send(from, to, data) {
      if (!funded.has(from)) {
        await rpcCall("anvil_setBalance", [from, toHex(10n ** 20n)]);
        funded.add(from);
      }
      const hash = (await rpcCall("eth_sendTransaction", [{ from, to, data }])) as Hex;
      const receipt = await client.waitForTransactionReceipt({ hash });
      if (receipt.status !== "success") throw new Error(`fork tx ${hash} reverted`);
      return receipt;
    },
    stop() {
      anvil.kill();
    },
  };
}
