import { describe, expect, it } from "vitest";
import {
  confirmed,
  ensureRevoked,
  guardianCalls,
  requireFunding,
  requireSameServices,
  requireTestIssuer,
  V4_SDK,
} from "../../scripts/lib/soak-safety.ts";

describe("soak preflight and restoration", () => {
  it("requires a confirmed poll result and preserves transport errors", async () => {
    await expect(
      confirmed(
        async () => 12n,
        (n) => n >= 12n,
        "head",
      ),
    ).resolves.toBe(12n);
    await expect(
      confirmed(
        async () => 11n,
        (n) => n >= 12n,
        "head",
      ),
    ).rejects.toThrow("timed out");
    await expect(confirmed(async () => false, Boolean, "nonce")).rejects.toThrow("nonce");
    await expect(
      confirmed(
        async () => {
          throw new Error("RPC offline");
        },
        Boolean,
        "head",
      ),
    ).rejects.toThrow("RPC offline");
  });

  it("finishes K9 cleanup once and refuses an unconfirmed read-back", async () => {
    let calls = 0;
    let revoked = false;
    const cleanup = () =>
      ensureRevoked(
        async () => undefined,
        async () => revoked,
        async () => {
          calls++;
          revoked = true;
        },
        async () => revoked,
        "K9",
      );
    await cleanup();
    await cleanup();
    expect(calls).toBe(1);
    await expect(
      ensureRevoked(
        async () => undefined,
        async () => false,
        async () => undefined,
        async () => false,
        "K9",
      ),
    ).rejects.toThrow("revocation of K9");
  });

  it("budgets K18, a fallback and extra invalidations and blocks short live runs", () => {
    expect(guardianCalls()).toBe(10);
    expect(guardianCalls("23")).toBe(25);
    for (const invalid of ["0", "-1", "1.5", "invalid"])
      expect(() => guardianCalls(invalid)).toThrow();
    expect(() => requireFunding(true, false)).toThrow("X8");
    expect(() => requireFunding(true, true)).not.toThrow();
    expect(() => requireFunding(false, false)).not.toThrow();
  });

  it("binds resumed results to the complete named set of services irrespective of order", () => {
    const current = {
      issuer: "https://issuer.example",
      issuerRef: V4_SDK,
      daemonRefs: { p2: V4_SDK, p2new: V4_SDK },
    };
    expect(() =>
      requireSameServices({ ...current, daemonRefs: { p2new: V4_SDK, p2: V4_SDK } }, current),
    ).not.toThrow();
    for (const change of [
      { issuer: null },
      { issuerRef: "a".repeat(40) },
      { daemonRefs: undefined },
      { daemonRefs: { p2: V4_SDK } },
      { daemonRefs: { ...current.daemonRefs, p2: "a".repeat(40) } },
      { daemonRefs: { ...current.daemonRefs, other: V4_SDK } },
    ])
      expect(() => requireSameServices({ ...current, ...change }, current)).toThrow(
        "Cannot resume",
      );
  });

  it("accepts the pinned test issuer health shape and rejects incompatible issuance", () => {
    const provider = {
      credentialSigner: "0x0000000000000000000000000000000000000001",
      publisher: "0x0000000000000000000000000000000000000002",
    } as const;
    const health = {
      ...provider,
      chainId: 84532,
      providerId: 1,
      status: "ok",
      signalProviders: { 1: "ok", 2: "ok", 3: "ok" },
    };
    expect(() => requireTestIssuer(200, health, 84532, provider, true)).not.toThrow();
    for (const change of [
      { worldId: "ok" },
      { providerId: 4 },
      { chainId: 11155111 },
      { issuanceMode: "deferred" },
      { publisher: provider.credentialSigner },
      { signalProviders: undefined },
    ])
      expect(() => requireTestIssuer(200, { ...health, ...change }, 84532, provider, true)).toThrow(
        "incompatible issuer",
      );
    expect(() => requireTestIssuer(503, undefined, 84532, provider, false)).toThrow("503");
  });
});
