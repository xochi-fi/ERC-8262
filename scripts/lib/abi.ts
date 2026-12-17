import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { BaseError, ContractFunctionRevertedError, type Abi } from "viem";

type AbiError = Extract<Abi[number], { type: "error" }>;

const OUT = resolve(import.meta.dirname, "../../out");

/**
 * `contract`'s ABI from `forge build` (out/) plus every error another compiled
 * contract declares (libraries, the router, the generated verifiers), so a revert
 * from any of them decodes by name.
 */
export function loadAbi(contract: string, out = OUT): Abi {
  const own = JSON.parse(
    readFileSync(resolve(out, `${contract}.sol/${contract}.json`), "utf8"),
  ) as {
    abi: Abi;
  };
  const seen = new Set(
    own.abi.filter((item) => item.type === "error").map((item) => (item as AbiError).name),
  );
  const extra: AbiError[] = [];
  for (const dir of readdirSync(out)) {
    if (!dir.endsWith(".sol")) continue;
    for (const file of readdirSync(resolve(out, dir))) {
      if (!file.endsWith(".json")) continue;
      const { abi } = JSON.parse(readFileSync(resolve(out, dir, file), "utf8")) as { abi?: Abi };
      for (const item of abi ?? []) {
        if (item.type === "error" && !seen.has(item.name)) {
          seen.add(item.name);
          extra.push(item);
        }
      }
    }
  }
  return [...own.abi, ...extra];
}

/** A contract revert as `Name(arg, ...)`; rethrows anything that is not a revert. */
export function decodeRevert(err: unknown): string {
  if (err instanceof BaseError) {
    const reverted = err.walk((e) => e instanceof ContractFunctionRevertedError);
    if (reverted instanceof ContractFunctionRevertedError && reverted.data?.errorName) {
      const args = (reverted.data.args ?? []).map((a) =>
        typeof a === "bigint" ? a.toString() : String(a),
      );
      return `${reverted.data.errorName}(${args.join(", ")})`;
    }
    if (reverted instanceof ContractFunctionRevertedError) {
      return `revert ${reverted.signature ?? reverted.reason ?? "(no data)"}`;
    }
  }
  throw err;
}
