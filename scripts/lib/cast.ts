import { spawnSync } from "node:child_process";

/** Run foundry's `cast` with `args` (and `input` on stdin); returns trimmed stdout, throws on failure. */
export function cast(args: string[], input?: string): string {
  const run = spawnSync("cast", args, {
    encoding: "utf8",
    input,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, MISE_QUIET: "1" },
  });
  if (run.status !== 0) throw new Error(`cast ${args[0] ?? ""} failed: ${run.stderr.slice(0, 500)}`);
  return run.stdout.trim();
}
