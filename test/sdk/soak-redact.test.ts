import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { redactResult, redactUrls } from "../../scripts/lib/soak-redact.ts";

describe("URL redaction in recorded error text", () => {
  it("removes the whole URL: credentials, host, port, path, query and fragment", () => {
    const viem = [
      "HTTP request failed.",
      "",
      "URL: https://user:s3cret@rpc.example.invalid:8545/v2/abcdef0123456789?apikey=KEY#frag",
      'Request body: {"method":"eth_chainId"}',
    ].join("\n");
    const out = redactUrls(viem);
    expect(out).toContain("URL: <https URL>");
    for (const leak of ["s3cret", "user", "rpc.example.invalid", "8545", "abcdef", "KEY", "frag"])
      expect(out).not.toContain(leak);
    expect(out).toContain('Request body: {"method":"eth_chainId"}');
  });

  it("covers ws/wss and several URLs, and stops at quotes and brackets", () => {
    expect(redactUrls("a wss://x.invalid/k b (http://y.invalid/p?q=1) 'https://z.invalid'")).toBe(
      "a <wss URL> b (<http URL>) '<https URL>'",
    );
    expect(redactUrls('{"url":"HTTPS://X.invalid/k"}')).toBe('{"url":"<https URL>"}');
  });

  it("leaves text without URLs alone, including hashes and addresses", () => {
    const t = "Error: execution reverted: NotRole(0x8b5b16d0, 0xEbF3F262) tx 0xabc";
    expect(redactUrls(t)).toBe(t);
  });

  it("redacts a result's free text and keeps id, outcome and tx", () => {
    const r = {
      id: "P3",
      outcome: "FAIL" as const,
      tx: "0x01",
      title: "guardian pause()",
      expected: "status 1",
      observed: "cast send failed: error sending request for url (https://rpc.invalid/KEY)",
    };
    expect(redactResult(r)).toEqual({
      ...r,
      observed: "cast send failed: error sending request for url (<https URL>)",
    });
  });

  it("the committed live results carry no RPC URL", () => {
    for (const f of ["30-base-sepolia-v4-results.json", "30-sepolia-v4-results.json"]) {
      const text = readFileSync(`docs/qualification/${f}`, "utf8");
      expect(text).not.toMatch(/[a-z]+:\/\//i);
    }
  });
});
