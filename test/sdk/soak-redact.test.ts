import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  configureRedaction,
  endpointTokens,
  makeRedactor,
  redactPatterns,
  redactResult,
  redactText,
} from "../../scripts/lib/soak-redact.ts";

const CFG = {
  rpc: {
    "11155111": "https://user:pa)ss@rpc.example.invalid:8545/v2/APIKEY0123456789?key=QKEY9876",
  },
  issuer: "https://issuer.example.invalid",
  signers: {
    p2: { command: ["ssh", "-o", "BatchMode=yes", "ops@signer.example.invalid", "docker exec"] },
    p3: { http: "http://10.0.0.7:8549/api/SIGNERKEY77" },
  },
  infra: {
    issuer: { stop: ["ssh", "ops@infra.example.invalid", "docker stop x"], start: ["true"] },
  },
};
const SECRETS = [
  "pa)ss",
  "rpc.example.invalid",
  "APIKEY0123456789",
  "QKEY9876",
  "issuer.example.invalid",
  "signer.example.invalid",
  "infra.example.invalid",
  "10.0.0.7",
  "SIGNERKEY77",
];
const redact = makeRedactor(CFG);
const clean = (out: string): void => {
  for (const s of SECRETS) expect(out).not.toContain(s);
};

describe("exact redaction of configured endpoints", () => {
  it("collects the URL, host, userinfo, path parts and query values", () => {
    const t = endpointTokens(CFG);
    for (const s of ["rpc.example.invalid", "APIKEY0123456789", "QKEY9876", "pa)ss", "user:pa)ss"])
      expect(t).toContain(s);
    expect(t).toContain("ops@signer.example.invalid");
    expect(t).toContain("10.0.0.7:8549");
  });

  it("redacts configured parts wherever they appear, with or without a scheme", () => {
    for (const text of [
      "URL: https://user:pa)ss@rpc.example.invalid:8545/v2/APIKEY0123456789?key=QKEY9876",
      "error sending request for url (rpc.example.invalid:8545/v2/APIKEY0123456789)",
      "key APIKEY0123456789 rejected; query key=QKEY9876",
      "getaddrinfo ENOTFOUND rpc.example.invalid",
      "ssh: connect to host signer.example.invalid port 22: Connection timed out",
      "ops@infra.example.invalid: Permission denied",
      "POST 10.0.0.7:8549/api/SIGNERKEY77 failed",
      "issuer.example.invalid returned 502",
    ])
      clean(redact(text));
  });

  it("is installed by configureRedaction and used by redactText and redactResult", () => {
    configureRedaction(CFG);
    clean(redactText("for url (https://rpc.example.invalid:8545/v2/APIKEY0123456789)"));
    const r = { id: "P3", outcome: "FAIL" as const, tx: "0x01", title: "t", expected: "e" };
    const out = redactResult({ ...r, observed: "ENOTFOUND issuer.example.invalid" });
    expect(out).toEqual({ ...r, observed: "ENOTFOUND <configured endpoint>" });
    configureRedaction({});
  });
});

describe("pattern fallback for endpoints not in the config", () => {
  it("redacts scheme URLs up to whitespace, through ')' and quotes", () => {
    expect(redactPatterns("x https://u:pa)ss@h.invalid/KEY y")).toBe("x <https URL> y");
    expect(redactPatterns("a 'https://h.invalid/it's/KEY' b")).toBe("a '<https URL> b");
    expect(redactPatterns('{"url":"HTTPS://X.invalid/k"}')).toBe('{"url":"<https URL>');
    expect(redactPatterns("a wss://x.invalid/k b")).toBe("a <wss URL> b");
    expect(redactPatterns("URL: https://h.invalid:8545/v2/K?apikey=Q#f")).toBe("URL: <https URL>");
  });

  it("redacts scheme-less forms", () => {
    expect(redactPatterns("see eth-sepolia.g.alchemy.example/v2/APIKEY123 now")).toBe(
      "see <URL> now",
    );
    expect(redactPatterns("fetch //h.example/KEY failed")).toBe("fetch <URL> failed");
    expect(redactPatterns("at rpc.host.example:8545/path?x=1")).toBe("at <URL>");
  });

  it("redacts the host after DNS and connect error codes", () => {
    expect(redactPatterns("getaddrinfo ENOTFOUND rpc.host")).toBe("getaddrinfo ENOTFOUND <host>");
    expect(redactPatterns("EAI_AGAIN rpc.host.example")).toBe("EAI_AGAIN <host>");
    expect(redactPatterns("connect ECONNREFUSED 10.1.2.3:443, retrying")).toBe(
      "connect ECONNREFUSED <host>, retrying",
    );
  });

  it("leaves ordinary result text alone", () => {
    for (const t of [
      "Error: execution reverted: NotRole(0x8b5b16d0, 0xEbF3F262) tx 0xabc",
      "eth_call: ProofTimestampStale(1797561288, 1797564949)",
      "200 2 1,2,3",
      "no answer (Cloudflare 524, no issuer body) server=cloudflare cf-ray=0000 body=empty",
      "exit 0: stopped <provider-1 daemon>",
      "a/b/c and 1.5 ETH",
    ])
      expect(makeRedactor({})(t)).toBe(t);
  });
});

describe("committed live results", () => {
  it("carry no URL or endpoint", () => {
    for (const f of ["30-base-sepolia-v4-results.json", "30-sepolia-v4-results.json"]) {
      const path = fileURLToPath(new URL(`../../docs/qualification/${f}`, import.meta.url));
      const text = readFileSync(path, "utf8");
      expect(text).not.toMatch(/[a-z]+:\/\//i);
      expect(redactPatterns(text)).toBe(text);
    }
  });
});
