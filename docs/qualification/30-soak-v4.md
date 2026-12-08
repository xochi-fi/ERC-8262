# ERC-8262#30: soak drills on v4 (runbook)

#30 acceptance criterion 2: the soak covers rotation, pause, stale proof,
outage, duplicate/delayed webhook and rollback. None of these drills has run
since v2 (`docs/audit/freeze-plan.md`, "Open risks"). This file is the drill
plan for the `erc8262-testnet-v4` Oracle
`0x8d4C0fE05503Fb2e693bC315fe617BB675A10557` and router
`0xeD7Af3a201343feC15DBca96D974C8c5DC41ACD0` (both chains). The script is
`scripts/soak-drills.ts`, built like `qualify-quorum.ts` and
`qualify-credential.ts`: it checks the SDK pin, records `ercRef` and
`xochiSdk`, writes the same results JSON, and guards `QUAL_SECTIONS` reruns.
Each check ID below is one record in the results.

**Status: prepared, not run.** Only the dry run has run (below). The testnet
operator holds the role keys and the v4 services and runs the live sections.
Results go to `30-base-sepolia-v4-results.json` and `30-sepolia-v4-results.json`,
with a results section added here.

## Drills at a glance

| Section | Drill | Runs on | Role key | Operator infra | Live state after |
| ------- | ----- | ------- | -------- | -------------- | ---------------- |
| X | Preflight: record, roles, pause flags, verifier versions, registry, constants, each admin call `eth_call`ed from its holder | live, reads | none | none | unchanged |
| S | Stale proof: past `MAX_PROOF_AGE`, expired attestation, expired credential root | S1-S4 live reads/`eth_call`; S5-S7 anvil fork | none | none | unchanged |
| P | Pause: Oracle and router, global and per proof type | live | GUARDIAN | none | restored (P99) |
| K | Rotation: signer key, overlap and restore, plus `invalidateAttestation` | live | REGISTRAR, GUARDIAN | provider 2's v4 daemon + a staging daemon on a new provider-2 key | restored (K99) |
| R | Rotation: credential signer and publisher | live | REGISTRAR | v4 issuer (provider 1) and its daemon | restored (R99) |
| C | Rotation: provider config | anvil fork | CONFIG, REGISTRAR, GUARDIAN (impersonated, no key) | none | unchanged |
| B | Rollback: verifier upgrade, rollback, version revocation | anvil fork | CONFIG, GUARDIAN (impersonated, no key) | none | unchanged |
| O | Outage: signal daemons, credential-root daemon, issuer down mid-flow | live | none | v4 issuer with 0x09 daemons 1-3; stop/start commands | services restarted |
| W | Duplicate/delayed delivery | W1-W2 live reads; W3-W10 live; W11-W13 anvil fork | none | v4 issuer, provider 2's v4 daemon | issuer roots only |

The owner key is needed by no drill. CONFIG acts only on forks: its live
actions are one-way on a shared Oracle (see C and B), so the live runs prove
CONFIG holds its role with `eth_call`s only (X7i, X7j).

## Webhooks: what exists

xochi-sdk `152b2dd` (`.xochi-sdk-ref`) has no webhooks in `packages/issuer` or
`packages/provider`: neither service sends a callback or accepts an event
delivery (no `webhook` or callback route in either; the only "callback" is the
audit log's stream write). Every hop is a request/response the caller may
repeat or deliver late, so the drill covers these deliveries and the guard on
each:

| Delivery | Duplicate | Delayed | Checks |
| -------- | --------- | ------- | ------ |
| holder -> issuer `POST /credentials`, `/compliance-signals` | nonce spent durably (fsync) before anything else, `409 NONCE_REPLAYED`, also after a restart | `issuedAt` outside 300 s old / 60 s ahead of chain time: `403 REQUEST_EXPIRED` | W6, W8-W10, O9, O25 |
| client/issuer -> daemon `/sign`, `/sign-multi` | `ReplayDb` returns the retained bundle (audited `replayed`); the reference daemon's `MemoryReplayDb` does not survive a restart | signal `timestamp` outside 300 s old / 30 s ahead: `403 TIMESTAMP_OUT_OF_WINDOW` | W3-W5, manual W-M2 |
| issuer -> daemon `/sign-credential-root` | persistent ledger: `409 REPLAY_REFUSED`, also after a restart | `notAfter` passed: `403 WINDOW_EXPIRED` | manual W-M1 |
| publisher -> Oracle `publishCredentialRoot` | `CredentialRootAlreadyPublished(root)` | outside `[notBefore, notAfter]`: `CredentialSignatureOutOfWindow` (checked first) | W1, W7, R9 |
| holder -> Oracle `submitCompliance` | `ProofAlreadyUsed(proofHash)`, keyed on the proof bytes | `ProofTimestampStale` after `MAX_PROOF_AGE` (validation precedes the replay key) | W2, W11-W13, S6 |

## Prerequisites

- **v4 services.** Staging still runs on v2. R, O and W need a v4-bound issuer
  for provider 1 on the chain under test and v4-bound daemons, as the 28-v4
  and 29-v4 runs used (`28-v4.md`, `29-v4.md`): `ISSUER_SIGNAL_DAEMONS` for
  providers 1-3 (O and W10 call `/compliance-signals`), and rate limits raised
  for the run (`ISSUER_RATE_LIMIT_PER_HOLDER=30`,
  `ISSUER_RATE_LIMIT_REJECTS_PER_IP=30`): section O sends 8 signed requests
  for one holder, and the defaults allow 6 an hour. No refresh timer on it,
  or keep R away from 03:00 and 15:00 UTC (a timer run while the signer or
  publisher is rotated away fails, as designed, and alerts).
- **p2new (K).** A new key on provider 2's token and a staging daemon on it,
  pinned to the v4 Oracle on the chain under test, with its own ledger
  directory (daemon README "Rotation (planned)" steps 1-2). Unregistered
  (`signerProvider` 0); K refuses to start otherwise.
- **Keystores.** A fresh, funded submitter (`soak` in the example): P and K
  submit about 4 proofs at 4-7M gas, and K19 invalidates its EU attestation.
  GUARDIAN (P, K) and REGISTRAR (K, R) send about 9 and 8 transactions. The
  dry run on 2026-12-08 read GUARDIAN with 0.0000468 ETH on Base Sepolia and
  0.0005 ETH on Sepolia, REGISTRAR with 0.0031 and 0.00029 ETH: top GUARDIAN up
  on Base Sepolia before P (about 50k gas per `pause`, `docs/DEPLOYMENT.md`
  "Funding and key use"). CONFIG holds nothing and needs nothing.
- **Build.** A clean checkout, `forge build` (ABIs), `cd circuits && nargo
  compile --workspace`, `@xochi/sdk` at `.xochi-sdk-ref` with `dist/` built
  (`lib/sdk-commit.ts`), and `anvil` for S, C, B and W.
- **Config.** `soak.example.json`; each section checks only the entries it uses.
- **Notice.** K and R change the shared v4 registry for minutes. While staging
  stays on v2 no consumer sees it; after the cutover, announce the window.

## Running

```bash
SOAK_DRY_RUN=1 QUAL_CHAIN=84532 node scripts/soak-drills.ts soak.json /tmp/dry-84532.json
QUAL_CHAIN=84532 QUAL_SECTIONS=S node scripts/soak-drills.ts soak.json docs/qualification/30-base-sepolia-v4-results.json
QUAL_CHAIN=84532 QUAL_SECTIONS=P node scripts/soak-drills.ts soak.json docs/qualification/30-base-sepolia-v4-results.json
# then C, B, W, K, R, O; then the same with QUAL_CHAIN=11155111 and 30-sepolia-v4-results.json
```

One section per invocation keeps a failure local: a `QUAL_SECTIONS` rerun
merges into the results file only when it records the same xochi-sdk and
ERC-8262 commits, chain, Oracle, submitter and mode, and replaces the records
of the sections it reruns. X runs first every time. Every live section that
changes live state restores it in a `finally` and records the read-back (P99,
K99, R99), so a crash mid-drill leaves the registry as it found it; check the
99 record before moving on. The run refuses uncommitted changes under
`scripts/`, `deployments/` or `circuits/` unless `QUAL_ALLOW_DIRTY=1`.

## Dry run (2026-12-08 17:12 UTC)

`SOAK_DRY_RUN=1` reads chain state only: X, and the read-only parts of S and W
(S1-S3, W1, W2), which reuse the 28-v4 qualification's held proof, roots and K1
submission. No key, proof, service or anvil. Run from `5d288a9` (`ercRef`
clean) with `xochiSdk` `152b2dd`, public RPCs (`sepolia.base.org` caps
`eth_getLogs` at 200 blocks; the script finds a root's publication by block
time instead of scanning). Both chains: 26 checks, 0 failed
(`30-base-sepolia-v4-dryrun.json`, `30-sepolia-v4-dryrun.json`). It found:
nothing paused; every type at verifier version 1, none pending or revoked;
providers 1-3, the config and both provider sets as recorded; each role's
admin calls succeed from its holder, and a REGISTRAR `pause()` is refused
`NotRole`. The 28-v4 held proof is refused `ProofTimestampStale`, K1's
attestation is live until 2026-12-08 23:51 UTC, and root A until 2026-12-09
23:51 UTC (84532; 11155111 about a minute later). After those times S1, S2, S3
and W2 flip to `CredentialRootExpired`, `false`, `false` and
`CredentialRootExpired`: rerun the dry run then to record the live expiries.
A `QUAL_SECTIONS=W` rerun merged into a copy of the 84532 file (26 records),
and one into a file naming another chain was refused.

## X. Preflight (every run)

| ID | Check | Expected |
| -- | ----- | -------- |
| X1 | `Oracle.verifier()` | the recorded router |
| X2a-d | `owner()` of both; GUARDIAN and CONFIG on both, REGISTRAR on the Oracle (`hasRole`) | the recorded holders |
| X3 | `paused()` and `isProofTypePaused(1..9)`, Oracle and router | none |
| X4 | per type: `getVerifier` = record, `getPendingVerifier` none, no version revoked | ok (records the versions) |
| X5 | `providerConfigHash`, provider sets, `signerProvider`, `getCredentialSigner`, `getProviderPublisher` | = record |
| X6 | `MAX_PROOF_AGE`, `CREDENTIAL_ROOT_TTL`, `attestationTTL`, `VERIFIER_TIMELOCK`, `REVOCATION_TIMELOCK` | 3600, 172800, 86400, 86400, 21600 |
| X7a-d | GUARDIAN `pause()`, `pauseProofType(1)` on Oracle and router (`eth_call`) | success |
| X7e | GUARDIAN `revokeVerifierVersion(1, current)` | `CannotRevokeCurrentVersion(1)` |
| X7f-h | REGISTRAR `setCredentialSigner(1, current)`, `setProviderPublisher(1, current)`; `registerSignerPubkeyHash(p1, 1)` | success, success, `AlreadyRegistered()` |
| X7i-j | CONFIG `updateAttestationTTL(24 h)`, router `proposeVerifier(1, current, codehash)` | success |
| X7k | REGISTRAR `pause()` | `NotRole(GUARDIAN, registrar)` |
| X8 | GUARDIAN and REGISTRAR balances | both > 0 |

## S. Stale proof

Role key: none. Infra: none. Live state: unchanged (S4 is an `eth_call` from a
throwaway subject; S5-S7 run on an anvil fork of the head).

| ID | Setup / action | Expected |
| -- | -------------- | -------- |
| S1 | 28-v4's held 0x04 proof (`heldProof` in `28-*-v4-results.json`), `eth_call` from its holder | `ProofTimestampStale` before `liveExpiryCheckAfter`, then `CredentialRootExpired(A, registeredAt)` |
| S2 | 28-v4 K1's attestation: `isAttestationValid`, `isAttestationRevoked` | `true false` until `expiresAt`, then `false false`: expired, not revoked |
| S3 | `isValidCredentialRoot` of 28-v4 root A (unrevoked) and B (revoked by K14) | `true false` until A's `registeredAt` + 48 h, then `false false` |
| S4 | 0x01 proof stamped `MAX_PROOF_AGE` + 60 s before the head | `ProofTimestampStale` |
| S5 | fork: a fresh held 0x01 proof (control) | success |
| S6 | fork: clock + `MAX_PROOF_AGE` + 1 s, the same held proof | `ProofTimestampStale` |
| S7 | fork: an attestation submitted at t0, clock past its `expiresAt` | `isAttestationValid` true then false; `isAttestationRevoked` false; `checkCompliance` false |

Pass: every row as expected. Off-chain: none. An expired credential root's
fork case is 28-v4 K17; S1 and S3 are the live ones.

## P. Pause

Role key: GUARDIAN (8 transactions), plus the submitter for two submissions.
Infra: none. Proofs: two 0x01 (EU, provider 1 alone), made locally.

| ID | Action | Expected on chain |
| -- | ------ | ----------------- |
| P1 | submit 0x01 A | accepted, attestation valid |
| P2 | held 0x01 B, `eth_call` | success (control) |
| P3, P4, P5 | `Oracle.pause()`; B; `submitComplianceBatch([B])` | B and the batch refused `ContractPaused()` |
| P6 | reads while paused | `checkCompliance(submitter, EU)` valid and holds A, `isAttestationValid(A)` true, `router.verifyProof(B)` true |
| P7, P8 | `Oracle.unpause()`; B | success |
| P9, P10 | `Oracle.pauseProofType(1)`; B | `ProofTypePaused(1)` |
| P11 | 0x02 with empty inputs | `InvalidPublicInputLength(2, 9, 0)`: past the pause gate, so other types still submit |
| P12 | reads | as P6 |
| P13, P14 | `Oracle.unpauseProofType(1)`; B | success |
| P15, P16 | `router.pause()`; B | `ContractPaused()` (from `resolveVerifier`) |
| P17 | reads while the router is paused | as P6, except `router.verifyProof(B)` refused `ContractPaused()` |
| P18, P19 | `router.unpause()`; B | success |
| P20-P23 | `router.pauseProofType(1)`; B; unpause; B | `ProofTypePaused(1)`, then success |
| P24 | `pause()` from the submitter | `NotRole(` |
| P25 | submit B | accepted: service resumes end to end |
| P90-P93, P99 | restore: unpause whatever is still paused; read back | `false false false false` |

Pass: submissions refuse under each of the four pauses, the reads in P6, P12
and P17 stay correct (an Oracle pause never hides an attestation; only the
router's own `verifyProof` stops under a router pause), and P99 reads nothing
paused. Off-chain: none. Restore: P90-P93 run in a `finally`; by hand,
`cast send <oracle|router> "unpause()"` / `"unpauseProofType(uint8)" 1` as
GUARDIAN.

## K. Rotation: signer key

Role keys: REGISTRAR (register/revoke, 4-6 transactions), GUARDIAN (K18).
Infra: `p2` (provider 2's v4 daemon, the recorded key) and `p2new` (the staging
daemon on the new key). Proofs: four 0x07 (EU, raw witness), stamped in the
order they are submitted, since the EU slot ratchets.

This follows the daemon README's planned rotation (register the new key next
to the old, switch, revoke the old) and then rolls it back, so the address
file and the SDK's published deployment stay true.

| ID | Action | Expected |
| -- | ------ | -------- |
| K1 | 0x07 by p2new before registration | `InvalidSignerPubkeyHash(new)` |
| K2, K3 | `registerSignerPubkeyHash(new, 2)` | `signerProvider(new)` 2 |
| K4 | submit 0x07 by the old key (overlap) | accepted |
| K5 | 0x07 by p2new (overlap) | success |
| K6, K7 | `revokeSignerPubkeyHash(old)` | `signerProvider(old)` 0 |
| K8 | held 0x07 by the old key | `InvalidSignerPubkeyHash(old)` |
| K9 | submit K5's p2new proof | accepted |
| K10 | `isAttestationValid(K4)` | true: revoking a key blocks new submissions only |
| K11-K13 | restore: `registerSignerPubkeyHash(old, 2)`; K8's held proof | `signerProvider(old)` 2; success |
| K14-K16 | `revokeSignerPubkeyHash(new)`; K9's proof again | `signerProvider(new)` 0; `InvalidSignerPubkeyHash(new)` (validation precedes `ProofAlreadyUsed`) |
| K17 | `isAttestationValid(K9)` after its key is revoked | true |
| K18, K19 | GUARDIAN `invalidateAttestation(K9)` (the compromise path) | `isAttestationValid` false, `isAttestationRevoked` true |
| K90, K91, K99 | restore in `finally`; read back | `signerProvider(old)` 2, `signerProvider(new)` 0 |

Pass: all rows. Off-chain: during K6-K11 provider 2's production key is
unregistered, so a 0x09 signed by it fails on chain (a US 2-of-3 still clears
with providers 1 and 3). After the run destroy the p2new key on the token
(README step 6). Restore by hand: `registerSignerPubkeyHash(<old>, 2)` and
`revokeSignerPubkeyHash(<new>)` as REGISTRAR.

## R. Rotation: credential signer and publisher

Role key: REGISTRAR (4 transactions). Infra: the v4 issuer for provider 1 and
its daemon. The "new" signer and publisher are a throwaway address no one
holds a key for, recorded in the R3/R13 titles: the drill shows the issuer
failing closed and existing roots staying provable, then rolls back.

| ID | Action | Expected on chain | Expected off chain |
| -- | ------ | ----------------- | ------------------ |
| R1 | | | issuer `/healthz` 200, `credentialSigner` ok |
| R2 | `POST /credentials`; held 0x04 proof over the new root | success | 200, root published |
| R3, R4 | `setCredentialSigner(1, stranger)` | `getCredentialSigner(1)` = stranger | |
| R5 | | | `/healthz` 503, `credentialSigner` "not the Oracle's signer" |
| R6 | `POST /credentials` | | `503 UNAVAILABLE` |
| R7 | provider 1 roots since R3 | none | |
| R8 | R2's held proof | success: published roots stay provable | |
| R9 | R2's publication sent again by the publisher | `InvalidCredentialSignature()` | |
| R10-R12 | restore `setCredentialSigner(1, original)`; `POST /credentials` | new root valid | `/healthz` 200 |
| R13, R14 | `setProviderPublisher(1, stranger)` | `getProviderPublisher(1)` = stranger | |
| R15 | | | `/healthz` 503, `publisher` "not the Oracle's publisher" |
| R16 | `POST /credentials` | | refused, 5xx, no witness |
| R17 | provider 1 roots since R13 | none | |
| R18 | held 0x04 proof over R12's root | success | |
| R19 | `revokeCredentialRoot` from the old publisher | `NotProviderPublisher(1, old)` | |
| R20-R22 | restore `setProviderPublisher(1, original)`; `POST /credentials` | new root valid | `/healthz` 200 |
| R90, R91, R99 | restore in `finally`; read back | signer and publisher = original | |

Pass: all rows. Note: R16 costs the daemon one credential-root signature for a
root that never publishes (the publish reverts); only the publisher could use
it, inside its 30-minute window. Restore by hand: `setCredentialSigner(1,
0x2d14898c63FddD059632B709A6ffeCdBD3f23D1f)` and `setProviderPublisher(1,
0x295549B486Ace7ca2DA74CAFc03A0D25245da9D3)` as REGISTRAR.

## C. Rotation: provider config (fork)

Role keys: CONFIG, REGISTRAR, GUARDIAN, impersonated on an anvil fork (no key
leaves the operator). Infra: none. Live state: unchanged.

A live config rotation cannot be rolled back: `updateProviderConfig` refuses
any hash ever registered (`AlreadyRegistered`, `ConfigPermanentlyRevoked`), so
`0x1857...8405` would never be current again and the address file and the
SDK's published deployment would go stale (a post-tag change to
`deployments/`). The fork runs the whole procedure of `docs/DEPLOYMENT.md`
"Rotating the provider config" with the throwaway hash `0x...50a4c0f1`.

| ID | Action | Expected |
| -- | ------ | -------- |
| C1 | held 0x01 under the current config (attestation A submitted first) | success |
| C2 | CONFIG `updateProviderConfig(current)` | `ConfigAlreadyCurrent()` |
| C3, C4 | CONFIG `updateProviderConfig(new, "soak", [1,2,3])` | current = new; old still valid |
| C5 | held proof under the old config | success: old proofs keep working |
| C6 | the proof with `config_hash` set to new (crafted) | `InvalidProviderSetHash(new, 0x14b6...)`: no set bound yet |
| C7 | CONFIG `updateProviderConfig(old)` | `AlreadyRegistered()` |
| C8, C9 | REGISTRAR `registerProviderSetHash(new, 0x14b6...)`; the crafted proof | past input validation, refused by the verifier |
| C10, C11 | GUARDIAN `revokeConfig(old)`; held proof | `InvalidConfigHash(old)` |
| C12 | attestation A after the revocation | `isAttestationValid` true, `checkCompliance` true |
| C13 | CONFIG `updateProviderConfig(old)` | `ConfigPermanentlyRevoked(old)`: rollback is a fresh hash |
| C14 | GUARDIAN `revokeConfig(new)` | `CannotRevokeCurrentConfig()` |

## B. Rollback: verifier version (fork)

Role keys: CONFIG, GUARDIAN, impersonated on an anvil fork. Infra: none. Live
state: unchanged.

The router has no "roll back" call: a rollback re-proposes the previous
verifier and waits out `VERIFIER_TIMELOCK` (24 h), the current version cannot
be revoked, and a revoked address can never be proposed again. Revoking a
version invalidates every attestation it verified (`_isLive` asks
`isVerifierRevoked(proofType, verifierUsed)`). Live, that is permanent for
every 0x01 holder on the shared Oracle and takes 48 h of timelocks, so the
drill runs on a fork: the "bad" v2 is v1's runtime code at a fresh address
(`anvil_setCode`, same codehash and linked libraries), and the attestation TTL
is raised to 30 days so attestations outlive the warps. X7e and X7j show the
live holders can make the same calls.

| ID | Action | Expected |
| -- | ------ | -------- |
| B1, B2 | CONFIG `updateAttestationTTL(30 d)`; submit A1 | A1 `verifierUsed` = v1 |
| B3, B4 | CONFIG `proposeVerifier(1, v2, codehash)`; execute at once | `TimelockNotElapsed(1, readyAt)` |
| B5, B6 | + 24 h; `executeVerifierUpdate(1)` | current v2, version 2 |
| B7 | submit A2 | `verifierUsed` = v2 |
| B8, B9 | incident: GUARDIAN router `pauseProofType(1)`; a fresh proof | `ProofTypePaused(1)` |
| B10 | GUARDIAN `revokeVerifierVersion(1, 2)` while v2 is current | `CannotRevokeCurrentVersion(1)` |
| B11-B13 | CONFIG `proposeVerifier(1, v1)`; + 24 h; execute | current v1, version 3 |
| B14 | A1, A2 before the revocation | both valid |
| B15, B16 | GUARDIAN `revokeVerifierVersion(1, 2)` (`VerifierVersionRevoked`) | version 2 revoked, `isVerifierRevoked(v2)` true, `(v1)` false |
| B17 | A2: `isAttestationValid`, `isAttestationRevoked`; `checkCompliance(subject, EU)` | `false true false`: the subject's slot holds A2 |
| B18 | A1 | `true false`: other versions' attestations stay |
| B19, B20 | GUARDIAN unpause; `verifyProofAtVersion(1, 2, ...)` | `VersionRevoked(1, 2)` |
| B21 | CONFIG `proposeVerifier(1, v2)` | `VerifierAddressRevoked(1, v2)` |
| B22 | the subject proves again | `verifierUsed` v1, `checkCompliance` true |

The routine path (`proposeVersionRevocation`, 6 h, CONFIG) ends in the same
state; B uses the GUARDIAN's immediate path, the incident one. After a real
revocation every subject whose current slot was minted by the revoked version
reads non-compliant until it proves again (B17): tell integrators before
revoking.

## O. Outage

Role key: none. Infra: the v4 issuer with signal daemons 1-3 and the `infra`
stop/start commands (`provider2`, `provider3`, `rootDaemon`, `issuer`).
Proofs: one 0x09 and one 0x04, `eth_call` only.

| ID | Action | Expected |
| -- | ------ | -------- |
| O1, O2 | baseline `/healthz`; US `/compliance-signals` | 200, signal providers ok; 200, M 2, slots 1,2,3 |
| O3-O6 | stop provider 3; `/healthz`; US request; prove 0x09 from its slots | `unreachable`/`unavailable`; 200, M 2, slots 1,2; the 2-of-3 proof `eth_call`s success |
| O7, O8 | stop provider 2; US request | `503 PROVIDER_UNAVAILABLE`, `Retry-After: 30` |
| O9 | O8's request again | `409 NONCE_REPLAYED`: the nonce stays spent |
| O10 | EU request (floor 1) | 200, M 1, slot 1 |
| O11-O13 | start providers 2, 3; US request | 200, slots 1,2,3 |
| O14-O16 | stop the credential-root daemon; `/healthz`; `POST /credentials` | not 200; refused or no answer, no witness |
| O17-O19 | start it; provider 1 roots published while it was down; `/healthz` | none; 200 |
| O20-O22 | holder has a credential and a proof; a signals request spends a nonce; stop the issuer; `POST /credentials`; `eth_call` the proof | no answer or refused; success: a holder that has its witness needs no issuer |
| O23-O25 | start the issuer; `/healthz`; the spent request again | 200; `409 NONCE_REPLAYED` (nonces survive the restart; must run within 300 s of signing) |
| O90+ | `finally`: start anything still stopped | exit 0 |

Pass: the client never gets a witness or a sub-M bundle while a provider it
needs is down (O8, O15, O16, O21), nothing is published while the signer is
down (O18), and everything recovers (O13, O19, O24). Fail-closed here is the
issuer as a client of the daemons and the holder as a client of the issuer;
the Oracle refuses anything else regardless.

If the issuer shares the daemon's network namespace (`network_mode:
container:erc8262-signer-<chain>`), stopping the root daemon also takes the
issuer offline: O15/O16 then see no answer (still a pass), and
`rootDaemon.start` must bring the issuer back too.

Manual (after the staging cutover to v4): repeat O14-O21 through the widget
(`widget-stg`): it must show the refusal and never ask the wallet to submit.

## W. Duplicate and delayed delivery

Role key: none. Infra: the v4 issuer, provider 2's v4 daemon (`p2`). W1, W2
read live state; W11-W13 run on a fork, so the only live change is the
issuer's root publications.

| ID | Delivery | Expected |
| -- | -------- | -------- |
| W1 | 28-v4 root A's `publishCredentialRoot` sent again by its publisher, long after | `CredentialSignatureOutOfWindow(notBefore, notAfter)` (inside the window it would be `CredentialRootAlreadyPublished`, W7) |
| W2 | 28-v4 K1's `submitCompliance` sent again by its holder | `ProofTimestampStale` (`CredentialRootExpired` after root A expires); `ProofAlreadyUsed` only inside `MAX_PROOF_AGE` |
| W3 | the same `/sign` body twice | the same signature (replay DB) |
| W4, W5 | `/sign` stamped 330 s before / 60 s after the head | `403 TIMESTAMP_OUT_OF_WINDOW` |
| W6 | the same signed `/credentials` request twice | 200, then `409 NONCE_REPLAYED` |
| W7 | W6's publication sent again inside its window | `CredentialRootAlreadyPublished(root)` |
| W8, W9 | `/credentials` issued 330 s before / 90 s after the head | `403 REQUEST_EXPIRED` |
| W10 | the same `/compliance-signals` request twice | 200, then `409 NONCE_REPLAYED` |
| W11 | fork: an accepted 0x04 proof delivered again | `ProofAlreadyUsed(proofHash)` |
| W12 | fork: a second proof over the same credential and timestamp | success (observation) |
| W13 | fork: that proof delivered `MAX_PROOF_AGE` + 1 s later | `ProofTimestampStale` |

W12 is the property to know: the replay key is the proof bytes, so a duplicate
delivery that leads a client to prove twice mints a second attestation (the
ratchet allows equal timestamps). It is the same subject and content and
overwrites the same slot; anything that must happen once per signed bundle
needs its own key off chain.

Manual, on the testnet host (bearer keys stay there):

- **W-M1** `/sign-credential-root`: send one body twice (`409
  REPLAY_REFUSED`), restart the daemon, send it again (still 409: the ledger
  is on disk), then the same root with a new `notAfter` (signs). Body fields:
  `chainId`, `oracleAddress`, `providerId`, `root`, `cid`, `notBefore`,
  `notAfter`; use a throwaway root and a window of minutes.
- **W-M2** `/sign` across a restart: send a body, restart the daemon, send it
  again. The reference daemon keeps its replay DB in memory, so the second
  answer may be a different valid signature: record which. Either is safe on
  chain (each proof is its own replay key, W12); a deployment that needs byte
  identity across restarts needs a persistent `ReplayDb`.

## Restoring by hand

If a run dies past its `finally` (killed process, lost RPC), compare the
chain to X's expectations with a dry run and undo with the role that made the
change: GUARDIAN `unpause()` / `unpauseProofType(1)` on Oracle and router;
REGISTRAR `registerSignerPubkeyHash(0x04956ec8...c6e7, 2)` and
`revokeSignerPubkeyHash(<p2new>)`, `setCredentialSigner(1, 0x2d14...3D1f)`,
`setProviderPublisher(1, 0x2955...a9D3)`. Forks need nothing. Then rerun the
dry run: X3 and X5 must pass.
