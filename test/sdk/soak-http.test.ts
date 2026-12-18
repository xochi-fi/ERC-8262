import { describe, expect, it } from "vitest";
import {
  cloudflareNoOrigin,
  failedClosed,
  healthFailedClosed,
  httpSummary,
  noAnswer,
  type HttpResult,
} from "../../scripts/lib/soak-http.ts";

const json = (body: Record<string, unknown>): Pick<HttpResult, "body" | "json"> => ({
  body: JSON.stringify(body),
  json: body,
});

const res = (status: number, rest: Partial<HttpResult> = {}): HttpResult => ({
  status,
  body: "",
  json: undefined,
  retryAfter: null,
  server: null,
  cfRay: null,
  ...rest,
});

// Every answer through the tunnel carries Cloudflare's headers, the issuer's own included.
const edge = { server: "cloudflare", cfRay: "a6bb48ccae2603d9-MAD" };

const noHttp = res(0, { body: "fetch failed" });
const issuer503 = res(503, {
  ...edge,
  ...json({ status: "unavailable", checks: { daemon: "x" } }),
});
const cf524 = res(524, { ...edge });
const cf502Html = res(502, {
  ...edge,
  body: "<html><head><title>502 Bad Gateway</title></head><body>cloudflare</body></html>",
});
const cf502Text = res(502, { ...edge, body: "error code: 502" });
const issuer502 = res(502, {
  ...edge,
  ...json({ error: "daemon unreachable", code: "BAD_GATEWAY" }),
});
const ok200 = res(200, { ...edge, ...json({ status: "ok" }) });
const bad400 = res(400, { ...edge, ...json({ error: "bad request", code: "BAD_REQUEST" }) });
const witness502 = res(502, { ...edge, ...json({ credentialRoot: "0x01", code: "X" }) });

describe("O15 / O16 / O21 no-answer classification", () => {
  it("counts no HTTP answer and Cloudflare's own origin errors as no answer", () => {
    expect(noAnswer(noHttp)).toBe(true);
    expect(noAnswer(cf524)).toBe(true);
    expect(noAnswer(cf502Html)).toBe(true);
    expect(noAnswer(cf502Text)).toBe(true);
    expect(cloudflareNoOrigin(res(524))).toBe(true);
    expect(cloudflareNoOrigin(res(502, { cfRay: "abc" }))).toBe(true);
  });

  it("never counts a response the issuer produced as no answer", () => {
    for (const r of [issuer503, issuer502, ok200, bad400, witness502])
      expect(noAnswer(r)).toBe(false);
    // 502 without any Cloudflare marker and no body is not attributed to the edge.
    expect(cloudflareNoOrigin(res(502))).toBe(false);
    // 52x with a JSON body: the origin answered.
    expect(cloudflareNoOrigin(res(524, { ...edge, ...json({ code: "X" }) }))).toBe(false);
  });

  it("O15 passes on 0, 503 or a Cloudflare no-origin answer, and fails on issuer 2xx/4xx/502", () => {
    expect(healthFailedClosed(noHttp)).toBe(true);
    expect(healthFailedClosed(issuer503)).toBe(true);
    expect(healthFailedClosed(cf524)).toBe(true);
    expect(healthFailedClosed(cf502Html)).toBe(true);
    expect(healthFailedClosed(issuer502)).toBe(false);
    expect(healthFailedClosed(ok200)).toBe(false);
    expect(healthFailedClosed(bad400)).toBe(false);
  });

  it("failedClosed (O16, O21) keeps refusing 2xx-4xx and any 5xx carrying a witness", () => {
    for (const r of [noHttp, issuer503, cf524, cf502Html, issuer502])
      expect(failedClosed(r)).toBe(true);
    expect(failedClosed(ok200)).toBe(false);
    expect(failedClosed(bad400)).toBe(false);
    expect(failedClosed(witness502)).toBe(false);
  });

  it("summarizes an edge answer as no answer", () => {
    expect(httpSummary(cf524)).toBe("no answer (Cloudflare 524, no issuer body)");
    expect(httpSummary(issuer502)).toBe("502 BAD_GATEWAY");
    expect(httpSummary(noHttp)).toBe("no answer (fetch failed)");
  });
});
