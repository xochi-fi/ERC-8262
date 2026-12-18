import { describe, expect, it } from "vitest";
import {
  cloudflareNoOrigin,
  edgeEvidence,
  failedClosed,
  healthFailedClosed,
  httpSummary,
  fetchErrorText,
  isPlainObject,
  issuerRefused,
  retryOn429,
  rayId,
  bodyKind,
  noAnswer,
  reachedIssuer,
  toHttpResult,
  type HttpResult,
} from "../../scripts/lib/soak-http.ts";

// Every answer through the tunnel carries Cloudflare's headers, the issuer's own included.
const EDGE = { server: "cloudflare", "cf-ray": "0000000000000000-XXX" };

const res = (status: number, body = "", headers: Record<string, string> = EDGE): HttpResult =>
  toHttpResult(status, body, new Headers(headers));
const issuerJson = (status: number, body: unknown): HttpResult => res(status, JSON.stringify(body));

const noHttp: HttpResult = { status: 0, body: "fetch failed", json: undefined, retryAfter: null };
const issuer503 = issuerJson(503, { status: "unavailable", checks: { daemon: "x" } });
const cf524 = res(524);
const cf530 = res(530, "error code: 1033");
const cf502Text = res(502, "error code: 502");
const cf502Html = res(
  502,
  "<html><head><title>example.com | 502: Bad gateway</title></head><body>Cloudflare Ray ID: 0000000000000000</body></html>",
);
const issuer502 = issuerJson(502, { error: "daemon unreachable", code: "BAD_GATEWAY" });
const ok200 = issuerJson(200, { status: "ok" });
const bad400 = issuerJson(400, { error: "bad request", code: "BAD_REQUEST" });
const witness502 = issuerJson(502, { credentialRoot: "0x01", code: "X" });

describe("no-answer classification (O15, O16, O21, R16)", () => {
  it("counts no HTTP answer and Cloudflare's own origin errors as no answer", () => {
    for (const r of [noHttp, cf524, cf530, cf502Text, cf502Html]) expect(noAnswer(r)).toBe(true);
    for (const s of [520, 521, 522, 523, 525, 526, 527])
      expect(cloudflareNoOrigin(res(s))).toBe(true);
  });

  it("never counts a response the issuer produced as no answer", () => {
    for (const r of [issuer503, issuer502, ok200, bad400, witness502])
      expect(noAnswer(r)).toBe(false);
    // A Cloudflare-only status with a JSON body: the origin answered.
    expect(noAnswer(issuerJson(524, { code: "X" }))).toBe(false);
    // null and array JSON bodies are still the origin's.
    expect(noAnswer(res(502, "null"))).toBe(false);
    expect(noAnswer(res(502, "[]"))).toBe(false);
  });

  it("does not trust Cloudflare headers: the tunnel stamps every response", () => {
    // A non-JSON 502 whose body is not Cloudflare's, with or without edge headers.
    expect(noAnswer(res(502, "Bad Gateway"))).toBe(false);
    expect(noAnswer(res(502, "Bad Gateway", {}))).toBe(false);
    expect(noAnswer(res(502, ""))).toBe(false);
    expect(noAnswer(res(502, "", { server: "Cloudflare", "cf-ray": "" }))).toBe(false);
    // 504 is not Cloudflare-specific.
    expect(noAnswer(res(504))).toBe(false);
  });

  it("reads headers case-insensitively and lower-cases server, for the record only", () => {
    const r = res(524, "", { Server: "CloudFlare", "CF-RAY": "0000000000000000-XXX" });
    expect(r.server).toBe("cloudflare");
    expect(r.cfRay).toBe("0000000000000000-XXX");
    expect(edgeEvidence(r)).toBe(" server=cloudflare cf-ray=0000000000000000 body=empty");
    expect(edgeEvidence(noHttp)).toBe("");
    expect(res(200, "{}", {}).server).toBeNull();
  });

  it("O15 passes on 0, 503 or a Cloudflare no-origin answer, and fails on issuer 2xx/4xx/502", () => {
    for (const r of [noHttp, issuer503, cf524, cf530, cf502Text, cf502Html])
      expect(healthFailedClosed(r)).toBe(true);
    for (const r of [issuer502, ok200, bad400, res(502, "Bad Gateway")])
      expect(healthFailedClosed(r)).toBe(false);
  });

  it("failedClosed (O16, O21) refuses 2xx-4xx and any 5xx carrying a witness", () => {
    for (const r of [noHttp, issuer503, cf524, cf502Html, issuer502])
      expect(failedClosed(r)).toBe(true);
    for (const r of [ok200, bad400, witness502]) expect(failedClosed(r)).toBe(false);
  });

  it("R16 needs the issuer's own refusal: an edge answer for a dead issuer fails", () => {
    expect(issuerRefused(issuer502)).toBe(true);
    expect(issuerRefused(issuerJson(500, { code: "INTERNAL" }))).toBe(true);
    for (const r of [noHttp, cf524, cf530, cf502Text, ok200, bad400, witness502])
      expect(issuerRefused(r)).toBe(false);
  });

  it("records no colo and no body text", () => {
    expect(rayId("0000000000000000-XXX")).toBe("0000000000000000");
    expect(rayId("0000000000000000")).toBe("0000000000000000");
    expect(rayId("")).toBe("-");
    expect(rayId(null)).toBe("-");
    expect(bodyKind(cf502Text)).toBe("cloudflare-text");
    expect(bodyKind(cf530)).toBe("cloudflare-text");
    expect(bodyKind(cf502Html)).toBe("cloudflare-page");
    expect(bodyKind(issuer502)).toBe("json");
    expect(bodyKind(res(502, "Bad Gateway"))).toBe("other");
    expect(edgeEvidence(cf502Html)).not.toMatch(/example\.com|XXX/);
  });

  it("R16 fails on any non-JSON 5xx, Cloudflare's or a proxy's", () => {
    for (const r of [
      res(502, "Bad Gateway"),
      res(502, ""),
      res(500, "<html>oops</html>"),
      res(504),
    ])
      expect(issuerRefused(r)).toBe(false);
    expect(issuerRefused(res(502, "null"))).toBe(false);
    expect(issuerRefused(res(502, "[]"))).toBe(false);
    expect(issuerRefused(res(502, '"oops"'))).toBe(false);
  });

  it("the O20 setup request must be served by the issuer (200 JSON)", () => {
    expect(reachedIssuer(ok200)).toBe(true);
    for (const r of [
      noHttp,
      cf524,
      cf502Text,
      issuerJson(404, { code: "NOT_FOUND" }),
      issuerJson(429, { code: "RATE_LIMITED_HOLDER" }),
      issuerJson(503, { code: "PROVIDER_UNAVAILABLE" }),
      issuerJson(400, { code: "BAD_REQUEST" }),
      res(200, "plain"),
    ])
      expect(reachedIssuer(r)).toBe(false);
  });

  it("accepts only a plain JSON object as the issuer's refusal body", () => {
    expect(isPlainObject({ code: "X" })).toBe(true);
    for (const v of [null, [], "x", 1, undefined]) expect(isPlainObject(v)).toBe(false);
  });

  it("records a no-answer error as a code or fixed phrase, never the raw message", () => {
    const refused = new TypeError("fetch failed", {
      cause: Object.assign(new Error("connect ECONNREFUSED issuer.example:443"), {
        code: "ECONNREFUSED",
      }),
    });
    expect(fetchErrorText(refused)).toBe("ECONNREFUSED");
    expect(fetchErrorText(new Error("getaddrinfo ENOTFOUND issuer.example"))).toBe("fetch failed");
    expect(
      fetchErrorText(Object.assign(new Error("x"), { cause: { code: "bad code host.example" } })),
    ).toBe("fetch failed");
    expect(fetchErrorText(new DOMException("The operation timed out", "TimeoutError"))).toBe(
      "timeout",
    );
    expect(fetchErrorText(Object.assign(new Error("t"), { name: "TimeoutError" }))).toBe("timeout");
    expect(fetchErrorText("string error with host.example")).toBe("fetch failed");
  });

  it("retries a 429 with a fresh request and bounded backoff, then returns the answered one", async () => {
    const waits: number[] = [];
    const answers = [
      issuerJson(429, { code: "RATE_LIMITED_HOLDER" }),
      res(429, "{}", { "retry-after": "7" }),
      ok200,
    ];
    let n = 0;
    const out = await retryOn429(
      async () => ({ request: ++n, answer: answers[n - 1] as HttpResult }),
      {
        baseMs: 1000,
        sleep: async (ms) => {
          waits.push(ms);
        },
      },
    );
    expect(out.request).toBe(3);
    expect(out.answer.status).toBe(200);
    expect(out.tries).toBe(3);
    expect(waits).toEqual([1000, 7000]);
  });

  it("stops retrying after the attempt cap and on any non-429 answer", async () => {
    const waits: number[] = [];
    let n = 0;
    const capped = await retryOn429(
      async () => ({ request: ++n, answer: res(429, "{}", { "retry-after": "999" }) }),
      { attempts: 3, maxMs: 60_000, sleep: async (ms) => void waits.push(ms) },
    );
    expect(capped.tries).toBe(3);
    expect(capped.answer.status).toBe(429);
    expect(waits).toEqual([60_000, 60_000]);
    const once = await retryOn429(async () => ({ request: 0, answer: bad400 }), {
      sleep: async () => {
        throw new Error("must not wait");
      },
    });
    expect(once.tries).toBe(1);
  });

  it("summarizes an edge answer as no answer", () => {
    expect(httpSummary(cf524)).toBe("no answer (Cloudflare 524, no issuer body)");
    expect(httpSummary(issuer502)).toBe("502 BAD_GATEWAY");
    expect(httpSummary(noHttp)).toBe("no answer (fetch failed)");
  });
});
