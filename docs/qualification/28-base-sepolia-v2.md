# ERC-8262#28: 0x04 credential proofs on Base Sepolia (v2)

Run 2026-12-07 14:37:26-14:37:53 UTC against the `erc8262-testnet-v2` Oracle
`0x88CC9cd6C5df1E83f1629052d4E6610E9A4D4a18` (84532), repo `01b5ccb` (circuits
and verifiers unchanged since the deployed `23f7b98`; `verifier-drift` green).
Script `scripts/qualify-credential.ts`; raw output
`28-base-sepolia-v2-results.json`. **18 checks, 0 failed.**

## Setup

- Holder `0x30B4dbC3...2860804F` (keystore `qualifier`). Credentials come from
  the hosted issuer `https://issuer-stg.xochi.fi` (provider 1, image
  `cdc9bbb4e062-01b5ccbb75bd`) over the widget wire format. Each request
  publishes a new epoch root on 84532 only:
  - A `0x10e9e315...4d3f4e` (registeredAt 1796654248)
  - B `0x0dbe02b1...82ac9b` (1796654258)
  - C `0x09bb9433...60d1f5` (1796654261)
- Proofs: `@xochi/sdk` `ProofBundler.attestation`, xochi-sdk `cdc9bbb4`, bb.js
  `4.0.0-nightly.20260120`, nargo `1.0.0-beta.20`.
- Wrong wallet / submitter: a fresh random address
  (`0xbCb6cE89...B0C0694A`) with no role and no credential.
- "crafted": a valid proof with one public-input word edited (the Oracle
  validates inputs before it verifies).
- Revocation is live: the Oracle owner (`0x6926DF27...58594`, an EOA on
  testnet, Timelock 0) revokes root B after root C supersedes it.
- Expiry needs 48 h, so K17 runs on an anvil fork of 84532 at block 68661973.
- Earlier invocations (superseded by this run, same results):
  - K1 `0xfc556fc6cf4669ffeb2720edacb18fbd6e7f07988363f309ecc7d2a904fae1f8`
  - K1 `0xbf946e64621b808cca3a1d518e87a41a2e94f6c621e0590e51307efecf3b351f`
  - The fork-only revoke in the second invocation is replaced by K14/K15 here.

## Results

| ID | Case | Expected | Observed | Path |
| -- | ---- | -------- | -------- | ---- |
| K1 | valid proof over A | accepted | status 1, `checkComplianceByType(holder, EU, 4)` true, `0xd7cd31a7...ba4d16d0` (block 68661917, 4.05M gas) | ProofBundler |
| K2 | replay of K1 | `ProofAlreadyUsed` | `ProofAlreadyUsed(0xd62ebaf2...)` | ProofBundler |
| K3 | control: fresh held proof over A | success | success | ProofBundler |
| K4 | wrong submitter | `SubmitterMismatch` | `SubmitterMismatch()` | ProofBundler |
| K5 | wrong wallet (holder's credential, other submitter) | no witness | circuit: `Credential not in tree` | raw witness |
| K6 | wrong chain (11155111) | `CredentialRootNotFound` | `CredentialRootNotFound(A)` | ProofBundler |
| K7 | wrong Oracle (v1 `0xC07a6Cb8...` on 84532) | `CredentialRootNotFound` | `CredentialRootNotFound(A)` | ProofBundler |
| K8 | unregistered provider: real proof over an unpublished provider-4 tree | `CredentialRootNotFound` | `CredentialRootNotFound(0x0553f680...)` | ProofBundler |
| K9 | unregistered provider: provider_id 4 on provider 1's root | `CredentialRootProviderMismatch` | `CredentialRootProviderMismatch(1, 4)` | crafted |
| K10 | `publishCredentialRoot` for provider 4 | `NotProviderPublisher` | `NotProviderPublisher(4, 0x30B4...)` | crafted |
| K11 | stale (MAX_PROOF_AGE + 60 s) | `ProofTimestampStale` | `ProofTimestampStale(1796650596, 1796654257)` | ProofBundler |
| K12 | control: held proof over B | success | success | ProofBundler |
| K13 | third credential publishes C | registered | provider 1, 1796654261 | issuer |
| K14 | owner `revokeCredentialRoot(B)` | status 1 | `0x79dc1fb6fdee02c80958acc9c5844057a9817d693da87ba18eb52cb2197f7d4d` (block 68661971, 30613 gas), `revoked` true | admin |
| K15 | revoked root (live): K12's proof | `CredentialRootExpired` | `CredentialRootExpired(B, 1796654258)` | ProofBundler |
| K16 | fork control: K3's proof | success | success | fork |
| K17 | expired root: fork clock at A + 48 h + 1 s | `CredentialRootExpired` | `CredentialRootExpired(A, 1796654248)` | fork |

## Acceptance criteria

- [x] A valid 0x04 proof verifies: K1.
- [x] Each case reverts with its named error:
  - wrong wallet: K5 (in-circuit, the leaf binds the holder)
  - wrong submitter: K4
  - replay: K2
  - revoked root: K15, live
  - expired root: K17, fork
  - unregistered provider: K8-K10
  - wrong chain and wrong Oracle: K6 and K7. These are refused because root A is
    not registered on that chain or Oracle, not because of any binding (0x04 has
    none; ERC-8262.md "Cross-chain replay"). A root registered on both chains
    is accepted on both (note 2).
- [x] Results recorded with tx hashes: above and in the JSON.

## Notes for review

1. A revoked root reverts `CredentialRootExpired(root, registeredAt)`; there is
   no distinct error. This is recorded as a pre-freeze decision in
   `docs/audit/freeze-plan.md`.
2. The hourly refresh publishes the same operator-holder root on both chains
   (e.g. `0x195fac7e...675485`, provider 1 on both), so a proof over that root
   is valid on both.
3. Live expiry check: after 2026-12-09 14:37:29 UTC, `eth_call` the
   `heldProof` in the JSON (`submitCompliance(0, 4, proof, publicInputs, 0x0)`
   from the holder). It should revert `CredentialRootExpired(A, 1796654248)`,
   because the root check runs before the timestamp check. Record the result
   on #28.

Deployer (owner) 0.001674106 -> 0.001673951 ETH; qualifier 0.000157651 ->
0.000133376 ETH.

## Rerun

`cd circuits && nargo compile --workspace`, `forge build`, `npm install` with
xochi-sdk at `cdc9bbb4` next to the repo (`npm run build -w @xochi/sdk`), then
`node scripts/qualify-credential.ts <qual.json> <results.json>`. `qual.json`
is the `qualify-quorum` signers file plus `issuer` and `keystores.owner`. A
run issues three credentials (the issuer allows 6 per holder per hour),
submits one proof and revokes one superseded root.
