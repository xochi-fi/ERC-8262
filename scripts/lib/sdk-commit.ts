import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";

const SHA = /^[0-9a-f]{40}$/;

/** The local `@xochi/sdk` that built the proofs (not the issuer's or a daemon's). */
export interface SdkPin {
  /** xochi-sdk commit of `packages/sdk`, whose `dist/` a fresh build reproduces. */
  commit: string;
  /** `.xochi-sdk-ref`. */
  ref: string;
  /** QUAL_XOCHI_SDK_COMMIT replaced `ref` as the pin. */
  overridden: boolean;
}

function git(cwd: string, ...args: string[]): string {
  const run = spawnSync("git", ["-C", cwd, ...args], { encoding: "utf8" });
  if (run.status !== 0) throw new Error(`git ${args.join(" ")} in ${cwd}: ${run.stderr.trim()}`);
  return run.stdout;
}

const lines = (out: string): string[] => out.split("\n").filter((l) => l !== "");

/** Files under `dir`, relative to it, sorted. */
function files(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => relative(dir, join(e.parentPath, e.name)))
    .sort();
}

/**
 * Refuses unless `@xochi/sdk` is xochi-sdk `packages/sdk` at `.xochi-sdk-ref` (or
 * QUAL_XOCHI_SDK_COMMIT, e.g. cdc9bbb4e062d4c2a21ecb74fb33abed3319be3a to reproduce v2, or
 * 152b2ddf966af71ad26f1074d4bb6efbaa713d22 for v4), unmodified, with a `dist/` identical
 * to a fresh build of it.
 */
export function checkSdkCommit(): SdkPin {
  const ref = readFileSync(resolve(import.meta.dirname, "../../.xochi-sdk-ref"), "utf8").trim();
  const override = process.env.QUAL_XOCHI_SDK_COMMIT?.trim() || undefined;
  const pinned = override ?? ref;
  const source = override ? "QUAL_XOCHI_SDK_COMMIT" : ".xochi-sdk-ref";
  if (!SHA.test(pinned)) throw new Error(`${source} must be a full 40-hex SHA, got '${pinned}'`);
  if (override) process.stderr.write(`QUAL_XOCHI_SDK_COMMIT=${override} overrides .xochi-sdk-ref ${ref}\n`);

  const entry = realpathSync(createRequire(import.meta.url).resolve("@xochi/sdk"));
  // The nearest package.json named @xochi/sdk above the entry point.
  let pkg = dirname(entry);
  for (;;) {
    const file = join(pkg, "package.json");
    const meta: unknown = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : undefined;
    if (typeof meta === "object" && meta !== null && "name" in meta && meta.name === "@xochi/sdk")
      break;
    if (dirname(pkg) === pkg) throw new Error(`no @xochi/sdk package.json above ${entry}`);
    pkg = dirname(pkg);
  }
  const where = `@xochi/sdk at ${pkg}`;
  if (spawnSync("git", ["-C", pkg, "rev-parse"]).status !== 0)
    throw new Error(`${where} is not in a git checkout`);
  if (git(pkg, "rev-parse", "--show-prefix").trim() !== "packages/sdk/")
    throw new Error(`${where} is not packages/sdk of a xochi-sdk checkout`);
  const top = git(pkg, "rev-parse", "--show-toplevel").trim();
  const commit = git(top, "rev-parse", "HEAD").trim();
  // Edits, untracked files, assume-unchanged / skip-worktree entries, and ignored files
  // other than the build output and installed dependencies.
  const modified = [
    ...lines(git(top, "status", "--porcelain", "--", "packages/sdk")),
    ...lines(git(top, "ls-files", "-v", "--", "packages/sdk")).filter((l) => !l.startsWith("H ")),
    ...lines(
      git(top, "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "--", "packages/sdk"),
    ).filter((p) => p !== "packages/sdk/dist/" && p !== "packages/sdk/node_modules/"),
  ];
  if (commit !== pinned || modified.length > 0) {
    throw new Error(
      `${where} is xochi-sdk ${commit}${modified.length > 0 ? ` (modified: ${modified[0]})` : ""}, not ${pinned} from ${source}; check out .xochi-sdk-ref or set QUAL_XOCHI_SDK_COMMIT`,
    );
  }

  // The code that runs is dist/, which git ignores: rebuild and compare.
  const out = mkdtempSync(join(tmpdir(), "xochi-sdk-dist-"));
  try {
    const build = spawnSync("npm", ["run", "build", "--silent", "--", "--outDir", out], {
      cwd: pkg,
      encoding: "utf8",
    });
    if (build.status !== 0)
      throw new Error(`${where}: npm run build failed\n${build.stdout}${build.stderr}`);
    const dist = join(pkg, "dist");
    const want = files(out);
    const have = files(dist);
    const differ = [...new Set([...want, ...have])].filter(
      (f) =>
        !want.includes(f) ||
        !have.includes(f) ||
        !readFileSync(join(out, f)).equals(readFileSync(join(dist, f))),
    );
    if (differ.length > 0) {
      throw new Error(
        `${where}: dist/ is not a build of ${commit} (${differ[0]} differs); rm -rf dist && npm run build -w @xochi/sdk`,
      );
    }
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
  return { commit, ref, overridden: override !== undefined };
}
