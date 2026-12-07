# ERC-8262#28: 0x04 credential proofs on Base Sepolia (v3)

Run 2026-12-07 19:51-19:52 UTC against the `erc8262-testnet-v3` Oracle
`0x1407215092f588e64fE67Fa9a3a067419fa3DD8D` (84532), deployed from main
`09eed14` (nargo 1.0.0, bb 6.0.0, optimizer runs 50). That is `09eed14`, before #54 (old `ComplianceVerified`, interfaceId `0x9da56d09`); `audit-candidate-1` needs a v4 deploy. Script
`scripts/qualify-credential.ts`; raw output `28-base-sepolia-v3-results.json`.
**18 checks, 0 failed.** Supersedes `28-base-sepolia-v2.md` for v3.

## Setup

- Holder `0x30B4dbC3...2860804F` (keystore `qualifier`).
- Credentials come from a **temporary qualification issuer** on the testnet
  host, not the staging issuer (which still serves v2). It is reachable only
  over an SSH tunnel at `http://127.0.0.1:18090`:
  - Image `erc8262-qualv3-issuer:fa4c88d2e14f-4e7c7274dbe7`, built with the
    staging Dockerfile from xochi-sdk `fa4c88d2e14f66c1085ef7b278c286c2d525eaa1`
    (branch `DROOdotFOO/deployments-v3`, xochi-fi/xochi-sdk#361, which
    publishes v3) and ERC-8262 `4e7c727` (this branch's v3 records). The
    issuer's published-deployment check passes as designed, with the real RPC
    `https://sepolia.base.org`.
  - Publisher: provider 1's hosted publisher `0x295549B4...45da9D3`.
  - Credential signer: provider 1's hosted SoftHSM key `0x2d14898c...3D1f`,
    through a v3-bound daemon (image `13b150688ccb`) with its own ledger.
  - Each request publishes a new epoch root on 84532 only:
    - A `0x1e790bb0...8be399` (registeredAt 1796673090)
    - B `0x0627d6f7...4a88`
    - C `0x1c8c10ac...a53d` (1796673105)
- Proofs: `@xochi/sdk` `ProofBundler.attestation`, xochi-sdk `183a6d4`
  (`.xochi-sdk-ref`), `@aztec-foundation/bb.js` 6.0.0, nargo 1.0.0.
- Wrong wallet / submitter: a fresh random address `0xC22E58d6...7638B7`.
- Alternate Oracle: v2 `0x88CC9cd6...4a18` on 84532.
- Revocation is live: the Oracle owner (`0x6926DF27...58594`, an EOA on
  testnet, Timelock 0) revokes root B after root C supersedes it. This used
  the owner/deployer key on purpose, and only on testnet. DEPLOYMENT.md
  otherwise keeps that key cold after Deploy. Next time, run K14 from provider
  1's publisher `0x295549B4...45da9D3`; `revokeCredentialRoot` also accepts the
  root's provider publisher.
- Expiry needs 48 h, so K17 runs on an anvil fork of 84532 at block 68756196.

## Results

| ID | Case | Expected | Observed | Path |
| -- | ---- | -------- | -------- | ---- |
| K0 | issuer credential, root A | registered to provider 1 | provider 1, 1796673090 | issuer |
| K1 | valid proof over A | accepted | status 1, `checkComplianceByType(holder, EU, 4)` true, `0x452eac03...15aaf7fe` (4.17M gas) | ProofBundler |
| K2 | replay of K1 | `ProofAlreadyUsed` | `ProofAlreadyUsed(0x3b13e308...)` | ProofBundler |
| K3 | control: fresh held proof over A | success | success | ProofBundler |
| K4 | wrong submitter | `SubmitterMismatch` | `SubmitterMismatch()` | ProofBundler |
| K5 | wrong wallet | no witness | circuit: `Credential not in tree` | raw witness |
| K6 | wrong chain (11155111, same Oracle address) | `CredentialRootNotFound` | `CredentialRootNotFound(A)` | ProofBundler |
| K7 | wrong Oracle (v2 on 84532) | `CredentialRootNotFound` | `CredentialRootNotFound(A)` | ProofBundler |
| K8 | unpublished provider-4 tree | `CredentialRootNotFound` | `CredentialRootNotFound(0x00cedd36...)` | ProofBundler |
| K9 | provider_id 4 on provider 1's root | `CredentialRootProviderMismatch` | `(1, 4)` | crafted |
| K10 | `publishCredentialRoot` for provider 4 | `NotProviderPublisher` | `(4, 0x30B4...)` | crafted |
| K11 | stale (MAX_PROOF_AGE + 60 s) | `ProofTimestampStale` | `(1796669438, 1796673100)` | ProofBundler |
| K12 | control: held proof over B | success | success | ProofBundler |
| K13 | third credential publishes C | registered | provider 1, 1796673105 | issuer |
| K14 | owner `revokeCredentialRoot(B)` (deployer key, testnet only; next time provider 1's publisher) | status 1 | `0xfa95a504...6a6564f10`, `revoked` true | admin |
| K15 | revoked root (live): K12's proof | `RevokedCredentialRoot` | `RevokedCredentialRoot(B)` | ProofBundler |
| K16 | fork control: K3's proof | success | success | fork |
| K17 | expired root: fork clock at A + 48 h + 1 s | `CredentialRootExpired` | `CredentialRootExpired(A, 1796673090)` | fork |

## Against v2

- **K15 now reverts `RevokedCredentialRoot(root)`** (v2: `CredentialRootExpired`),
  the #52 decision. It passes.
- K7's alternate Oracle is v2 (the v2 run used v1).
- Everything else matches v2 case for case.

K17 can be checked live after 2026-12-09 19:51:31 UTC (`liveExpiryCheckAfter`
1796845891) with the held proof in the JSON.

## Rerun

`node scripts/qualify-credential.ts <qual.json> <results.json>`. Use the
qualify-quorum signers file plus `"issuer"` and `keystores.owner`. The issuer
must serve the Oracle in `deployments/84532.json`. Until an `@xochi/sdk`
release publishes v3, that means an issuer built from xochi-sdk#361 or later.
