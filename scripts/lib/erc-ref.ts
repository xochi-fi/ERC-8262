import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

/** The ERC-8262 code a qualification run executed. */
export interface ErcRef {
  /** `git rev-parse HEAD` of this checkout. */
  commit: string;
  /** `scripts/`, `deployments/` or `circuits/` differ from `commit` (tracked or untracked). */
  dirty: boolean;
  /** QUAL_ALLOW_DIRTY=1 let a dirty tree run. */
  allowDirty: boolean;
}

const REPO_ROOT = resolve(import.meta.dirname, "../..");
const PATHS = ["scripts", "deployments", "circuits"];

function git(...args: string[]): string {
  const run = spawnSync("git", ["-C", REPO_ROOT, ...args], { encoding: "utf8" });
  if (run.status !== 0) throw new Error(`git ${args.join(" ")}: ${run.stderr.trim()}`);
  return run.stdout;
}

/**
 * Records the ERC-8262 commit that runs the qualification. Refuses a tree whose
 * scripts, deployment records or circuits differ from it, unless QUAL_ALLOW_DIRTY=1
 * (recorded). Compiled circuits under `circuits/*\/target` are ignored by git.
 */
export function checkErcRef(): ErcRef {
  const commit = git("rev-parse", "HEAD").trim();
  const status = git("status", "--porcelain", "--", ...PATHS).trim();
  const dirty = status !== "";
  const allowDirty = process.env.QUAL_ALLOW_DIRTY === "1";
  if (dirty && !allowDirty) {
    throw new Error(
      `ERC-8262 ${commit} has uncommitted changes under ${PATHS.join(", ")} (${status.split("\n")[0] ?? ""}); commit them or set QUAL_ALLOW_DIRTY=1`,
    );
  }
  if (dirty) process.stderr.write(`QUAL_ALLOW_DIRTY=1: running from a dirty tree at ${commit}\n`);
  return { commit, dirty, allowDirty };
}
