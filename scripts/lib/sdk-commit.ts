import { spawnSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";

/**
 * The xochi-sdk commit `@xochi/sdk` resolves to. Refuses any but `.xochi-sdk-ref`
 * (or QUAL_XOCHI_SDK_COMMIT, e.g. cdc9bbb4 to reproduce v2) and a modified checkout.
 */
export function checkSdkCommit(): string {
  const override = process.env.QUAL_XOCHI_SDK_COMMIT;
  const pinned =
    override ?? readFileSync(resolve(import.meta.dirname, "../../.xochi-sdk-ref"), "utf8").trim();
  const entry = realpathSync(createRequire(import.meta.url).resolve("@xochi/sdk"));
  // dist/ is a build output; the package root is the source it was built from.
  const pkg = resolve(dirname(entry), "..");
  const run = spawnSync("git", ["-C", pkg, "rev-parse", "HEAD"], { encoding: "utf8" });
  if (run.status !== 0) throw new Error(`@xochi/sdk at ${entry} is not in a git checkout`);
  const commit = run.stdout.trim();
  const dirty = spawnSync("git", ["-C", pkg, "status", "--porcelain", "--", "."], {
    encoding: "utf8",
  }).stdout.trim();
  if (commit !== pinned || dirty !== "") {
    throw new Error(
      `@xochi/sdk is xochi-sdk ${commit}${dirty ? " (modified)" : ""}, not ${pinned} from ${override ? "QUAL_XOCHI_SDK_COMMIT" : ".xochi-sdk-ref"}; check out .xochi-sdk-ref or set QUAL_XOCHI_SDK_COMMIT`,
    );
  }
  return commit;
}
