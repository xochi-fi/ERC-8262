import { spawnSync } from "node:child_process";
import { getAddress, type Address } from "viem";

// docs/audit/freeze-plan.md, "Testnet v4 after the lift".
export const V4_BUILD = "9e62ca8766559226820179e6b612cf3be84e926e";
export const V4_SDK = "e9602cab82b7f6a6a1e0caab90feb121fc8cbe39";

export function requireBuild(root: string): void {
  const git = (...args: string[]) => {
    const run = spawnSync("git", ["-C", root, ...args], { encoding: "utf8" });
    if (run.status !== 0) throw new Error(`SOAK_BUILD_ROOT: ${run.stderr.trim()}`);
    return run.stdout.trim();
  };
  if (git("rev-parse", "HEAD") !== V4_BUILD || git("status", "--porcelain"))
    throw new Error(
      `SOAK_BUILD_ROOT must be a clean checkout of v4 ${V4_BUILD}; build there, run this script here`,
    );
}

export interface ServiceRefs {
  issuer: string | null;
  issuerRef: string | null;
  daemonRefs: Record<string, string>;
}

export function requireSameServices(prev: Partial<ServiceRefs>, current: ServiceRefs): void {
  const refs = prev.daemonRefs;
  if (
    prev.issuer !== current.issuer ||
    prev.issuerRef !== current.issuerRef ||
    !refs ||
    Array.isArray(refs) ||
    typeof refs !== "object" ||
    Object.keys(refs).length !== Object.keys(current.daemonRefs).length ||
    Object.entries(current.daemonRefs).some(([key, ref]) => refs[key] !== ref)
  )
    throw new Error(
      "Cannot resume: issuer origin, issuerRef or daemonRefs changed or missing; use the original config or a new results file",
    );
}

// The provider-1 test service publishes synchronously. The World ID service only
// renews holders it has already verified and cannot provide compliance signals.
export function requireTestIssuer(
  status: number,
  body: Record<string, unknown> | undefined,
  chainId: number,
  provider: { publisher: Address; credentialSigner: Address },
  signals: boolean,
): void {
  const fail = (why: string): never => {
    throw new Error(
      `preflight: incompatible issuer (${why}); need healthy provider 1 synchronous /credentials on chain ${chainId}, not World ID or deferred issuance`,
    );
  };
  if (!body || status !== 200 || body.status !== "ok") return fail(`/healthz HTTP ${status}`);
  if (body.worldId !== undefined || body.providerId !== 1 || body.chainId !== chainId)
    fail(`provider ${String(body.providerId)}, chain ${String(body.chainId)}`);
  if (body.issuanceMode !== undefined && body.issuanceMode !== "synchronous")
    fail(`issuanceMode ${String(body.issuanceMode)}`);
  for (const key of ["publisher", "credentialSigner"] as const)
    if (String(body[key]).toLowerCase() !== getAddress(provider[key]).toLowerCase()) fail(key);
  const providers = body.signalProviders as Record<string, unknown> | undefined;
  if (signals && !["1", "2", "3"].every((id) => providers?.[id] === "ok"))
    fail("O/W require signal providers 1-3");
}

export async function confirmed<T>(
  poll: () => Promise<T>,
  matches: (value: T) => boolean,
  description: string,
): Promise<T> {
  const value = await poll();
  if (!matches(value))
    throw new Error(`timed out waiting for ${description}; last read: ${String(value)}`);
  return value;
}

// One K18 send, one fallback and a variable reserve for the registration window.
// The reserve is for funding only. Never truncate the cleanup scan to this count.
export function guardianCalls(extra = "8"): number {
  const count = Number(extra);
  if (!Number.isSafeInteger(count + 2) || count < 1)
    throw new Error("SOAK_EXTRA_INVALIDATIONS must be a positive safe integer");
  return 2 + count;
}

export function requireFunding(short: boolean, dry: boolean): void {
  if (short && !dry)
    throw new Error(
      "X8: insufficient funds for selected sections and cleanup; fund the short accounts before retrying",
    );
}

// A receipt alone is not the final state. The same check makes the K9 fallback
// safe when K18 was mined but its caller stopped before recording the result.
export async function ensureRevoked(
  settle: () => Promise<unknown>,
  revoked: () => Promise<boolean>,
  invalidate: () => Promise<unknown>,
  pollRevoked: () => Promise<boolean>,
  hash: string,
): Promise<void> {
  await settle();
  if (await revoked()) return;
  await invalidate();
  await confirmed(pollRevoked, Boolean, `revocation of ${hash}`);
}
