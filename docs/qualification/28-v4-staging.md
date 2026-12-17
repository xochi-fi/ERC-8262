# Staging issuer evidence for ERC-8262 #28 and xochi-fi/xochi#992

On 2026-12-17 from 00:52 to 00:53 UTC, **K0 and K13 passed** on Ethereum
Sepolia (11155111) and Base Sepolia (84532). **K14 is blocked on both**
pending the provider 1 publisher revoker. No revocation was attempted.
This covers typed issuance only. The proof, revocation and expiry cases in
[the original v4 run](28-v4.md) were outside this rerun.

## Deployment and method

- Read-only `docker ps` checks confirmed the running provider issuers and
  signers on both chains were healthy on `e9602cab82b7-f32db9959cf5`.
  Both World ID issuers were healthy on `e9602cab82b7-34b98c9eef6e`.
  The deployment pins and tag prefixes identify the intended
  [issuer SDK revision](https://github.com/xochi-fi/xochi-sdk/commit/e9602cab82b7f6a6a1e0caab90feb121fc8cbe39)
  (`e9602cab82b7f6a6a1e0caab90feb121fc8cbe39`). The suffixes match
  [provider](https://github.com/xochi-fi/ERC-8262/commit/f32db9959cf58b480c3f3920a42a966a7f211fea)
  and [World ID](https://github.com/xochi-fi/ERC-8262/commit/34b98c9eef6e96e9e39a7b5a44117a90794a1711)
  ERC-8262 source commits, respectively. **Provenance limit:** We observed
  mutable tags and did not independently verify image digests. We found no
  public build attestation or immutable deployment record tying the running
  images to those commits. The [SDK CI build](https://github.com/xochi-fi/xochi-sdk/blob/e9602cab82b7f6a6a1e0caab90feb121fc8cbe39/.github/workflows/ci.yml#L163-L165)
  tests a separate `xochi-issuer:ci` image.
- All four staging
  `GET /healthz` checks returned OK for the expected chain and provider.
  Only provider 1 received credential requests.
- A temporary Node runner used `scripts/lib/credential-request.ts` at
  ERC-8262 `028d13aec730766d91f5712d9d1785de0b8fa745` and the issuance
  sequence from `scripts/qualify-credential.ts`. We used `cast wallet new` to create
  one fresh testnet holder for both chains and removed the encrypted keystore
  after the run.
- Per chain, `cast wallet sign --data` signed three EIP-712 requests with
  distinct nonces, the staging issuer origin, chain ID and v4 Oracle
  `0x8d4C0fE05503Fb2e693bC315fe617BB675A10557`. Each
  `POST /credentials` returned HTTP 200 for that holder, provider 1,
  credential type 1 and a distinct root. B preserves the three-request
  sequence for K13. No K12 proof was generated.
- For every root, `getCredentialRoot` returned provider 1, the timestamp
  below and `revoked=false`. Each linked publication receipt succeeded
  from `getProviderPublisher(1)` (`0x295549B486Ace7ca2DA74CAFc03A0D25245da9D3`)
  to the v4 Oracle. The `CredentialRootPublished` logs matched the provider,
  root and timestamp.

| Chain | Case | Root | registeredAt | Block and publication receipt |
| --- | --- | --- | ---: | --- |
| Ethereum Sepolia | K0 (A) pass | `0x01c38fa6c9e7425262c917d54e05209150d6d46e8bcfecfc0f00ee10dbd9ac37` | 1797468768 | [12352876](https://sepolia.etherscan.io/tx/0x8f36785fd20505857d15e9a283c0ec803b8a2fd270e65df16f4a71db49a6718f) |
| Ethereum Sepolia | B setup | `0x0c64be4cc1e7e4510e628d3706d2ce62ce103283bbf2ddcbcb4a2bb329c67d61` | 1797468780 | [12352877](https://sepolia.etherscan.io/tx/0x650765ae4d41218e8ce55dcca641ec0ea37f33c97fafa603a95063e0955b186b) |
| Ethereum Sepolia | K13 (C) pass | `0x0289ea7a52f6eef0c9a276bc7fab2de707dede77563f0b98e3306587186d2fb8` | 1797468792 | [12352878](https://sepolia.etherscan.io/tx/0xbec57c46a6fd25bd8cbb181d1920a39dc6d63068b3347647ff1d80662706d076) |
| Base Sepolia | K0 (A) pass | `0x1dc6082455f0777cf6368fd794af24215cf8f2d8ff4191dac0d23045c7fd7cc7` | 1797468769 | [72734505](https://sepolia.basescan.org/tx/0xe93bedf7f34ec7e9193600f4772c54f26dcc781348cdea5441844b0b8aa2cc09) |
| Base Sepolia | B setup | `0x1c48ff5a0457d76dfd1b23bc775d62776f55a9f299735ae39a5d795df7c10fef` | 1797468775 | [72734534](https://sepolia.basescan.org/tx/0x160e761039b288cb07f043df5969e753cb19edd74b5853864f54f35464041b89) |
| Base Sepolia | K13 (C) pass | `0x2c5330242cda1cdffcdbf23ab21b30ba67e14a73423e50ba8c5d3e5710a2b6cd` | 1797468779 | [72734554](https://sepolia.basescan.org/tx/0x3ed7bb0eace81bd05c9e0b28c437b06be1be5232e00a9c6eb81260a0d07720e9) |

## Reproduce K0 and K13 only

This procedure publishes three new testnet roots per chain at the publisher's
expense. Use an authorized staging issuer. The resulting roots and receipts
will differ. The [historical full suite](28-v4.md) runs additional proof and
revocation cases. Do not invoke `scripts/qualify-credential.ts` for this check.

From the ERC-8262 checkout at `028d13aec730766d91f5712d9d1785de0b8fa745`,
use Node 24, the locked `viem` dependency, OpenSSL and Foundry `cast` on PATH.
In a private Bash session with tracing disabled, create one encrypted testnet
keystore outside the repo. Pass the directory and account name explicitly
so `cast` writes the keystore to disk. Keep both files out of logs.

```bash
set -eu
set +x
umask 077
holder_dir=$(mktemp -d)
export KEYSTORE="$holder_dir/holder"
export PASSWORD_FILE="$holder_dir/password"
openssl rand -hex 32 > "$PASSWORD_FILE"
CAST_PASSWORD="$(cat "$PASSWORD_FILE")" cast wallet new "$holder_dir" holder >/dev/null
test -s "$KEYSTORE"
```

Save the following as `issue-only.mjs` in the checkout root. Run once per
row with `CHAIN_ID=<id> RPC_URL=<rpc> ISSUER=<provider-1-staging-origin> node issue-only.mjs`,
substituting the matching HTTPS issuer origin for each chain. Use the same
shell for both runs. Afterwards remove both files and the temporary directory.

| Network | CHAIN_ID | Example public RPC_URL |
| --- | ---: | --- |
| Ethereum Sepolia | 11155111 | `https://ethereum-sepolia-rpc.publicnode.com` |
| Base Sepolia | 84532 | `https://sepolia.base.org` |

```js
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { setTimeout as wait } from "node:timers/promises";
import { cast } from "./scripts/lib/cast.ts";
import { signCredentialRequest } from "./scripts/lib/credential-request.ts";

const { CHAIN_ID, RPC_URL, ISSUER, KEYSTORE, PASSWORD_FILE } = process.env;
assert(KEYSTORE && PASSWORD_FILE, "Export KEYSTORE and PASSWORD_FILE first");
const chainId = Number(CHAIN_ID);
const oracle = "0x8d4C0fE05503Fb2e693bC315fe617BB675A10557";
const issuer = new URL(ISSUER).origin;
assert(RPC_URL, "Set RPC_URL");
assert([11155111, 84532].includes(chainId) && issuer.startsWith("https://"));

// Keep RPC arguments and raw subprocess output out of error messages.
function rpc(args, context, timeout = 30_000, missing) {
  let run;
  try {
    run = spawnSync("cast", [...args, "--rpc-url", RPC_URL],
      { encoding: "utf8", timeout, killSignal: "SIGKILL" });
  } catch {
    throw Error(`${context} could not start cast`);
  }
  if (run.error) throw Error(`${context} cast failed (${run.error.code})`);
  if (run.status === 0) return run.stdout.trim();
  const stderr = run.stderr.toLowerCase();
  if (missing && stderr.includes(missing)) return null;
  const reason = /\b429\b|rate limit/.test(stderr) ? "rate limited"
    : /\b(401|403)\b/.test(stderr) ? "access denied"
    : /timed? out|timeout/.test(stderr) ? "timeout"
    : stderr.includes("execution reverted") ? "execution reverted"
    : "check RPC connectivity";
  throw Error(`${context} RPC failed (${run.signal ?? run.status}, ${reason})`);
}

assert(Number(rpc(["chain-id"], "chain-id")) === chainId, "Unexpected RPC chain");
const health = await (await fetch(issuer + "/healthz")).json();
assert(health.status === "ok" && Number(health.chainId) === chainId);
assert.equal(Number(health.providerId), 1);
const signer = ["--keystore", KEYSTORE, "--password-file", PASSWORD_FILE];
const holder = cast(["wallet", "address", ...signer]);
const seen = new Set();
for (const label of ["K0", "B setup", "K13"]) {
  const issuedAt = Number(rpc(["block", "latest", "-f", "timestamp"], "latest block"));
  assert(Number.isSafeInteger(issuedAt) && issuedAt > 0, "Invalid block timestamp");
  const request = signCredentialRequest({
    issuer, chainId, oracle, holder, issuedAt,
    nonce: "0x" + randomBytes(32).toString("hex"),
  }, signer);
  const response = await fetch(issuer + "/credentials", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request), redirect: "error",
  });
  assert.equal(response.status, 200);
  const c = await response.json();
  assert(c.submitter.toLowerCase() === holder.toLowerCase());
  assert(Number(c.providerId) === 1 && c.credentialType === 1);
  const root = c.credentialRoot;
  const word = /^0x[0-9a-f]{64}$/;
  assert(word.test(root) && !seen.has(root));
  assert(c.merklePath.length && c.merklePath.every(x => word.test(x)));
  seen.add(root);
  const context = `${chainId} ${label} getCredentialRoot(${root})`;
  const deadline = performance.now() + 60_000;
  const missing = "0x71d37d51" + root.slice(2); // CredentialRootNotFound(bytes32)
  for (;;) {
    const remaining = Math.ceil(deadline - performance.now());
    if (remaining <= 0) throw Error(`${context} still absent after 60s`);
    const read = rpc(["call", oracle,
      "getCredentialRoot(bytes32)(uint256,uint64,bool)", root, "--json"],
      context, remaining, missing);
    if (read === null) {
      await wait(Math.max(0, Math.min(2000, deadline - performance.now())));
      continue;
    }
    if (performance.now() >= deadline) throw Error(`${context} RPC exceeded 60s`);
    let info;
    try { info = JSON.parse(read); }
    catch { throw Error(`${context} invalid cast JSON`); }
    const [provider, registeredAt, revoked] = info;
    assert(Number(provider) === 1 && Number(registeredAt) > 0 && revoked === false);
    console.log(chainId, label, root, registeredAt);
    break;
  }
}
```

For receipt evidence, filter the Oracle's `CredentialRootPublished` logs
over the run's block range by indexed provider 1 and each printed root.
Use the same helper, `rpc(["receipt", txHash, "--json"], "receipt")`,
with each public transaction hash to check success, the Oracle
destination and the sender against `getProviderPublisher(1)`. Match each
event's registration time to the printed value. Stop after C on each chain.
