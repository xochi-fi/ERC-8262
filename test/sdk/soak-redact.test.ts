import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  configureRedaction,
  endpointTokens,
  hostShaped,
  makeRedactor,
  percentDecode,
  redactPatterns,
  redactResult,
  redactText,
  secretLooking,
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

describe("evidence survives redaction", () => {
  const EVIDENCE = [
    "tx 0x84532aa1b2c3 on chain 84532, gas 1784532 at 6000000 wei",
    "Ethereum Sepolia (11155111) block 12360443, sepolia gas 0x2d7f",
    "R9 publication replayed: eth_call: InvalidCredentialSignature()",
    "W3 identical /sign request twice (daemon replay DB): same signature: true",
    "signerProvider(0x1d99365571134cca799bcfaecd29135367905d9158af62c95cc8b9afee444c38) = 0",
  ];
  const CONFIGS = [
    { rpc: { "84532": "https://rpc.example.invalid/84532/KEY" } },
    { rpc: { "11155111": "https://rpc.example.invalid/?network=sepolia&dkey=abc" } },
    {
      rpc: { "84532": "https://rpc.example.invalid" },
      signers: { p2: { http: "http://10.0.0.7:8549/sign" } },
    },
    { rpc: { "84532": "https://rpc.example.invalid/v2/sepolia/0x84532aa1b2c3/1784532" } },
  ];

  it("keeps tx hashes, chain ids, gas values and words under path and query configs", () => {
    for (const cfg of CONFIGS) {
      const r = makeRedactor(cfg);
      for (const t of EVIDENCE) expect(r(t)).toBe(t);
    }
  });

  it("keeps every committed result field under those configs", () => {
    for (const f of ["30-base-sepolia-v4-results.json", "30-sepolia-v4-results.json"]) {
      const path = fileURLToPath(new URL(`../../docs/qualification/${f}`, import.meta.url));
      const { results } = JSON.parse(readFileSync(path, "utf8")) as {
        results: { title: string; expected: string; observed: string }[];
      };
      for (const cfg of CONFIGS) {
        const r = makeRedactor(cfg);
        for (const x of results)
          for (const v of [x.title, x.expected, x.observed]) expect(r(v)).toBe(v);
      }
    }
  });

  it("still redacts the endpoint itself and its credential parts", () => {
    const r = makeRedactor({
      rpc: {
        "1": "https://rpc.example.invalid/v2/Ab3dEf9hIj2kLm5nOp7q?network=sepolia&apikey=QK7zz9",
      },
    });
    const out = r(
      "url rpc.example.invalid failed; key Ab3dEf9hIj2kLm5nOp7q; apikey QK7zz9x QK7zz9 on sepolia",
    );
    expect(out).toBe(
      "url <configured endpoint> failed; key <configured endpoint>; apikey QK7zz9x <configured endpoint> on sepolia",
    );
  });

  it("tokens only secret-looking path segments", () => {
    expect(secretLooking("Ab3dEf9hIj2kLm5nOp7q")).toBe(true);
    for (const seg of [
      "84532",
      "sign",
      "sepolia",
      "0x84532aa1b2c3d4e5f6",
      "averyveryverylongword",
      "1234567890123456789",
    ])
      expect(secretLooking(seg)).toBe(false);
    expect(endpointTokens({ rpc: { "1": "https://h.example.invalid/84532/KEY" } })).not.toContain(
      "84532",
    );
  });
});

describe("host-shaped fallback", () => {
  it("leaves versions and file names alone", () => {
    for (const t of [
      "node.js/v22",
      "v4.x/release",
      "forge.toml/foo",

      "viem@2.47.10/x",
      "scripts/lib/soak-http.ts",
    ])
      expect(redactPatterns(t)).toBe(t);
  });

  it("recognizes real host names and addresses", () => {
    for (const h of ["rpc.example.invalid", "eth-sepolia.g.alchemy.com", "10.0.0.7"])
      expect(hostShaped(h)).toBe(true);
    for (const h of ["node.js", "v4.x", "forge.toml", "1.2", "api.v2", "0xabc.def"])
      expect(hostShaped(h)).toBe(false);
    expect(redactPatterns("see api.example.com/v2/K now")).toBe("see <URL> now");
  });
});

describe("percent-encoded endpoints", () => {
  it("redacts an encoded unconfigured URL through its decoded view", () => {
    const t = "redirect=https%3A%2F%2Fsepolia.infura.example%2Fv3%2Fab12cd34ef56 done";
    const out = makeRedactor({})(t);
    expect(out).toBe("redirect=<https URL> done");
    expect(out).not.toContain("infura");
  });

  it("redacts encoded configured endpoints and tokens", () => {
    const cfg = { rpc: { "1": "https://rpc.example.invalid/v3/Ab3dEf9hIj2kLm5nOp7q" } };
    const r = makeRedactor(cfg);
    for (const t of [
      "u=https%3A%2F%2Frpc.example.invalid%2Fv3%2FAb3dEf9hIj2kLm5nOp7q",
      "path%2FAb3dEf9hIj2kLm5nOp7q%2Fend",
      "host rpc.example.invalid%3A443",
      "double https%253A%252F%252Frpc.example.invalid%252Fv3",
    ]) {
      const out = r(t);
      expect(out).not.toContain("rpc.example.invalid");
      expect(out).not.toContain("Ab3dEf9hIj2kLm5nOp7q");
    }
  });

  it("leaves encoded text without endpoints as it is", () => {
    const t = "memo=a%20b%2Cc 100%25 and %ZZ";
    expect(makeRedactor({ rpc: { "1": "https://rpc.example.invalid" } })(t)).toBe(t);
    expect(percentDecode("a%20b%ZZ")).toBe("a b%ZZ");
  });
});

describe("real hosts with uncommon TLDs and labels", () => {
  it("redacts .rs, .sh and versioned labels followed by a path or port", () => {
    for (const t of [
      "api.v2.example.sh/KEY",
      "rpc.foo.rs/KEY",
      "84532.rpc.example.com/KEY",
      "rpc.v2.example.com:8545/x",
    ])
      expect(redactPatterns(t)).toBe("<URL>");
    expect(redactPatterns("getaddrinfo ENOTFOUND rpc.foo.rs")).toBe("getaddrinfo ENOTFOUND <host>");
  });

  it("still leaves file names and versions alone", () => {
    for (const t of [
      "node.js/v22",
      "v4.x/release",
      "forge.toml/foo",
      "package.json/x",
      "README.md/y",
    ])
      expect(redactPatterns(t)).toBe(t);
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
