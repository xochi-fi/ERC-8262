# ERC-8262#28: 0x04 credential proofs on Base Sepolia (v2)

Run 2026-12-07 13:39-13:40 UTC against the `erc8262-testnet-v2` Oracle
`0x88CC9cd6C5df1E83f1629052d4E6610E9A4D4a18` (84532), repo `01b5ccb` (circuits
and verifiers unchanged since the deployed `23f7b98`; `verifier-drift` green).
Script `scripts/qualify-credential.ts`; raw output
`28-base-sepolia-v2-results.json`. **15 checks, 0 failed.**

## Setup

- Holder `0x30B4dbC3...2860804F` (keystore `qualifier`). Credential from the
  hosted issuer `https://issuer-stg.xochi.fi` (provider 1, image
  `cdc9bbb4e062-01b5ccbb75bd`) over the widget wire format: provider 1, type 1,
  index 2, root `0x05ee837f...2bb6ba`, published on 84532 at 1796650787 only.
- Proofs: `@xochi/sdk` `ProofBundler.attestation`, xochi-sdk `cdc9bbb4`, bb.js
  `4.0.0-nightly.20260120`, nargo `1.0.0-beta.20`.
- Other wallet (wrong wallet / submitter): `0xEbF3F262...BffB09Cd3`.
- "crafted": a valid proof with one public-input word edited (the Oracle
  validates inputs before it verifies). "fork": anvil fork of 84532 at block
  68644635; revocation needs provider 1's hosted publisher and expiry needs
  48 h, so both run there.
- A first invocation stopped after K5 on a script bug (unpublished-root read);
  its K0-K5 passed and its K1 is `0xfc556fc6...04fae1f8` (block 68644530).

## Results

| ID | Case | Expected | Observed | Path |
| -- | ---- | -------- | -------- | ---- |
| K1 | valid proof | accepted | status 1, `checkComplianceByType(holder, EU, 4)` true, tx `0xbf946e64...7efecf3b351f` (block 68644609, 4.05M gas) | ProofBundler |
| K2 | replay of K1 | `ProofAlreadyUsed` | `ProofAlreadyUsed(0x901c1167...)` | ProofBundler |
| K3 | control: fresh held proof | success | success | ProofBundler |
| K4 | wrong submitter | `SubmitterMismatch` | `SubmitterMismatch()` | ProofBundler |
| K5 | wrong wallet (holder's credential, other submitter) | no witness | circuit: `Credential not in tree` | raw witness |
| K6 | wrong chain (11155111) | `CredentialRootNotFound` | `CredentialRootNotFound(0x05ee...)` | ProofBundler |
| K7 | wrong Oracle (v1 `0xC07a6Cb8...` on 84532) | `CredentialRootNotFound` | `CredentialRootNotFound(0x05ee...)` | ProofBundler |
| K8 | unregistered provider: real proof over an unpublished provider-4 tree | `CredentialRootNotFound` | `CredentialRootNotFound(0x28940e52...)` | ProofBundler |
| K9 | unregistered provider: provider_id 4 on provider 1's root | `CredentialRootProviderMismatch` | `CredentialRootProviderMismatch(1, 4)` | crafted |
| K10 | `publishCredentialRoot` for provider 4 | `NotProviderPublisher` | `NotProviderPublisher(4, 0x30B4...)` | crafted |
| K11 | stale (MAX_PROOF_AGE + 60 s) | `ProofTimestampStale` | `ProofTimestampStale(1796647134, 1796650795)` | ProofBundler |
| K12 | fork control | success | success | fork |
| K13 | revoked root (publisher revokes on fork) | `CredentialRootExpired` | `CredentialRootExpired(0x05ee..., 1796650787)` | fork |
| K14 | expired root (registeredAt + 48 h + 1 s) | `CredentialRootExpired` | `CredentialRootExpired(0x05ee..., 1796650787)` | fork |

## Acceptance criteria

- [x] A valid 0x04 proof verifies: K1.
- [x] Wrong wallet, chain or Oracle, expired or revoked root, replay,
  unregistered provider and wrong submitter each revert with their named
  error: K5, K6, K7, K14, K13, K2, K8-K10, K4.
- [x] Results recorded with tx hashes: above and in the JSON.

## Notes for review

1. K13/K14 ran on a fork, not on the live chain.
2. A revoked root reverts `CredentialRootExpired` (no distinct error).
   Integrators cannot tell revocation from expiry by error.
3. 0x04 binds no chain (ERC-8262.md "Cross-chain replay"). K6 refuses because
   the issuer publishes per-holder roots on 84532 only. The hourly refresh
   publishes the same operator-holder root on both chains (e.g.
   `0x195fac7e...675485`, provider 1 on both), so a proof over such a root is
   valid on both. By design, but worth the auditor's eye.

## Rerun

`cd circuits && nargo compile --workspace`, `forge build`, `npm install` with
xochi-sdk at `cdc9bbb4` next to the repo (`npm run build -w @xochi/sdk`), then
`node scripts/qualify-credential.ts <qual.json> <results.json>`. `qual.json`
is the `qualify-quorum` signers file plus `issuer` and `otherWallet`. Each run
issues a fresh credential (a new root) and spends about 0.00003 ETH at 0.006
gwei.
