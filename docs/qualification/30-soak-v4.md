# ERC-8262#30: soak drills on v4 (runbook)

#30 acceptance criterion 2: the soak covers rotation, pause, stale proof,
outage, duplicate/delayed webhook and rollback. None of these drills has run
since v2 (`docs/audit/freeze-plan.md`, "Open risks"). This file is the drill
plan for the `erc8262-testnet-v4` Oracle
`0x8d4C0fE05503Fb2e693bC315fe617BB675A10557` and router
`0xeD7Af3a201343feC15DBca96D974C8c5DC41ACD0` (both chains). The script is
`scripts/soak-drills.ts`, built like `qualify-quorum.ts` and
`qualify-credential.ts` (shared helpers in `scripts/lib/`): it checks the SDK
pin, records `ercRef` and `xochiSdk`, writes the same results JSON, and guards
`QUAL_SECTIONS` reruns. Conditional checks appear only when reached.

**The live run executed on 2026-12-18 (see "Live run").** S4 proves locally and calls the
live Oracle via `eth_call`. S5-S7, C, B and W11-W16 run on anvil. The expected
results for the outstanding cases come from contract and service source.
The testnet operator holds the role keys and runs the remaining sections.
Results go to `30-base-sepolia-v4-results.json` and `30-sepolia-v4-results.json`,
with a results section added here.

## Drills at a glance

| Section | Drill | Runs on | Role key | Operator infra | Live state after |
| ------- | ----- | ------- | -------- | -------------- | ---------------- |
| X | Preflight: deployed code = pinned v4 build, record, roles, pause flags, denials, verifier versions, registry, drill keys, gas, issuer | live reads and a K signing probe | none | p2new for K, issuer for R/O/W | no chain writes |
| S | Stale proof: past `MAX_PROOF_AGE`, expired attestation, expired credential root | S1-S4 live reads/`eth_call`; S5-S7 anvil fork | none | none | unchanged |
| P | Pause: Oracle and router, global and per proof type | live | GUARDIAN | none | restored (P99) |
| D | Provider kill switch: `denyProvider` / `undenyProvider` | live | GUARDIAN | none | restored (D99) |
| K | Rotation: signer key, overlap and restore, plus `invalidateAttestation` | live | REGISTRAR, GUARDIAN | provider 2's v4 daemon + a staging daemon on a new provider-2 key | restored (K99) |
| R | Rotation: credential signer and publisher | live | REGISTRAR | v4 issuer (provider 1) and its daemon | restored (R99) |
| C | Rotation: provider config | **anvil fork only** | CONFIG, REGISTRAR, GUARDIAN, impersonated | none | unchanged |
| B | Rollback: verifier upgrade, rollback, version revocation | **anvil fork only** | CONFIG, GUARDIAN, impersonated | none | unchanged |
| O | Outage: signal daemons, credential-root daemon, issuer down mid-flow | live | none | v4 issuer with 0x09 daemons 1-3; stop/start commands | services restarted (O99) |
| W | Duplicate/delayed delivery | W1-W2 live reads; W3-W10 live; W11-W16 anvil fork | none (GUARDIAN impersonated on the fork) | v4 issuer, provider 2's v4 daemon | issuer roots only |

No drill needs the owner key. X7's `eth_call`s from each role holder show the
**role mapping** only: an `eth_call` with `from` set needs no key, so they do
not show that anyone holds, can decrypt or has funded that key. GUARDIAN and
REGISTRAR custody is shown by the live sections that sign with them (P, D, K,
R). CONFIG signs nothing on the testnet (see C and B).

### What a fork result does not prove (C and B)

C and B stay on an anvil fork on the testnet: a live provider-config rotation
cannot be undone (the old hash can never be current again), and a live version
revocation permanently affects every attestation that version minted.
B advances the fork by 24 h twice, first to install v2, then to roll back to
v1. Only the second delay falls inside the simulated incident. The fork runs
the deployed bytecode against the live
registry, with every role impersonated and funded by anvil. It therefore does
**not** prove:

- **Key custody.** Nobody decrypts or signs with the CONFIG, GUARDIAN or
  REGISTRAR key on the fork.
- **Funding.** Anvil funds CONFIG. X8 does not check CONFIG.
- **Timelock delays.** Both verifier updates skip 24 h plus one second with
  `evm_increaseTime`. B attempts routine revocation early and cancels it
  without advancing the 6 h revocation clock. GUARDIAN then revokes the
  superseded version immediately. The testnet has no
  Timelock contract (`contracts.Timelock` = `0x0`), so the production path
  (queue, HIGH 24 h / LOW 6 h selector tiers, execute) is exercised nowhere.

The freeze plan's pre-mainnet checklist carries the live run: C and B on a
Timelock-governed deployment with funded role keys.

## Webhooks: what exists and what is covered

The v4 qualification SDK `e9602cab` has no webhooks in `packages/issuer` or
`packages/provider`: neither service sends a callback or accepts an event
delivery. W reads "duplicate/delayed webhook" as re-delivery of the
request/response hops below. That reading needs the #30 owner's sign-off.
**Out of scope:** integrators consuming `ComplianceVerified` /
`AttestationInvalidated` logs (INTEGRATION.md), with duplicated or reorged
logs. That is the closest real analogue to a webhook, and it belongs to each
integrator's indexer, not to this deployment.

| Delivery | Duplicate | Delayed | Checks |
| -------- | --------- | ------- | ------ |
| holder -> issuer `POST /credentials`, `/compliance-signals` | nonce spent durably (fsync) before anything else, `409 NONCE_REPLAYED`, also after a restart | `issuedAt` outside 300 s old / 60 s ahead of chain time: `403 REQUEST_EXPIRED` | W6, W8-W10, O9, O25 |
| client/issuer -> daemon `/sign`, `/sign-multi` | `ReplayDb` returns the retained bundle (audited `replayed`); the reference daemon's `MemoryReplayDb` does not survive a restart | signal `timestamp` outside 300 s old / 30 s ahead: `403 TIMESTAMP_OUT_OF_WINDOW` | W3-W5, manual W-M2 |
| issuer -> daemon `/sign-credential-root` | persistent ledger: `409 REPLAY_REFUSED`, also after a restart | `notAfter` passed: `403 WINDOW_EXPIRED` | manual W-M1 |
| publisher -> Oracle `publishCredentialRoot` | `CredentialRootAlreadyPublished(root)` | outside `[notBefore, notAfter]`: `CredentialSignatureOutOfWindow` (checked first) | W1, W7, R9 |
| holder -> Oracle `submitCompliance`, same proof | `ProofAlreadyUsed(proofHash)`, keyed on the proof bytes | `ProofTimestampStale` after `MAX_PROOF_AGE` (validation precedes the replay key) | W2, W11, S6 |
| holder -> Oracle, **a new proof of the same signed bundle** | **accepted** (each proof is its own replay key) | `ProofTimestampStale` after signed timestamp + `MAX_PROOF_AGE` | W13-W16 |

### Re-proving one signed bundle ([#75](https://github.com/xochi-fi/ERC-8262/issues/75))

The Oracle's replay key is the proof bytes, and every UltraHonk proving run
produces new bytes. A holder with one provider-signed bundle (0x07, 0x08 or
one 0x09 set of slots) can therefore prove it again and again. Until the
bundle's signed timestamp + `MAX_PROOF_AGE` (1 h), every such proof is
accepted as a new attestation (the ratchets allow equal timestamps). Inside
that window this allows two things:

1. **Refilling a slot the GUARDIAN invalidated.** `invalidateAttestation` is
   keyed on one proof hash. The next proof of the same bundle writes a live
   attestation into the same `checkCompliance` / `checkComplianceByType` slot
   (W14-W15), as long as the signer key, provider set and config are still
   registered. Proofs generated in advance cannot be invalidated ahead of
   time, because their hashes are not known yet.
2. **Backing extra settlement legs.** `SettlementRegistry` dedups legs on
   proof hash, so one screening can back several legs of a trade.

It buys **at most one late submission's TTL**, nothing more: `expiresAt` is
submission time + TTL, so an attestation from one bundle lives at most until
signed timestamp + 1 h + TTL. A single submission at the end of the window
reaches that too.

Re-proving is therefore **not** safe to ignore. While a bundle is inside its
window, an invalidation is not final: to cut a subject or a signer off,
revoke the signer key (or the provider set or config) as well as invalidating
(THREAT_MODEL.md's compromise path). This PR changes no Oracle code. #75
tracks the Oracle change (a replay key over the evidence, not the proof
bytes) for audit-candidate-2. `docs/DEPLOYMENT.md`'s v4 disclosure carries the
same line.

## Prerequisites

- **v4 services.** Use the provider 1 test issuer for the selected v4 chain.
  The staging configuration in `ansible-riddler` (`docs/runbook-erc8262-issuer.md`,
  December 14 rollout) uses SDK `e9602cab`. Its `POST /credentials` returns the
  witness synchronously with HTTP 200 and accepts the drill's EIP-191 text
  requests. The separate World ID service (provider 4) only renews verified
  holders. Deferred issuance and World ID are unsupported. Before any live
  section in an R/O/W run, X10 checks `/healthz` for HTTP 200, status ok,
  chain, provider 1, recorded signer and publisher, and no World ID field.
  O/W also require healthy signal providers 1–3. Health does not attest the
  image commit or Oracle address. Verify both against the deployment before
  supplying the refs. Use an isolated, authorized test window.
  - `ISSUER_SIGNAL_DAEMONS` for providers 1-3: O and W10 call
    `/compliance-signals`.
  - Rate limits raised for the run (`ISSUER_RATE_LIMIT_PER_HOLDER=30`,
    `ISSUER_RATE_LIMIT_REJECTS_PER_IP=30`). O makes ten newly signed
    attempts for one holder and two retries (O9 and O25 reuse signed
    requests). The default holder limit is six per hour. Allow for other
    sections that use the same holder or IP in that hour.
  - Reserve a quiet window for R and O, including controls and recovery.
    Coordinate with operators to exclude other provider 1 publications,
    including manual refreshes and unrelated issuance. The refresh timer
    starts at 03:00 and 15:00 UTC with 0–15 minutes of randomized delay.
    Avoid both start windows (03:00–03:15 and 15:00–15:15 UTC) and allow
    running jobs to finish. If operators suspend the timer, verify that
    no refresh is in flight and restore the timer after the drill.
- **p2new (K).** A new key on provider 2's token, and a staging daemon on it
  pinned to the v4 Oracle on the chain under test, with its own ledger
  directory (daemon README "Rotation (planned)" steps 1-2). It must be
  unregistered (`signerProvider` 0): X9 checks it before any section runs.
- **Keystores.**
  - A fresh, funded submitter (`soak` in the example). P, D and K submit 5
    proofs at 4-7M gas each, and K18 invalidates the submitter's EU
    attestation.
  - GUARDIAN (P, D, K) and REGISTRAR (K, R).
  - X8 checks GUARDIAN and REGISTRAR where needed and the live submitter
    for P/D/K. Dry runs omit the submitter. X8 covers neither CONFIG nor
    the issuer's publisher. Fund the publisher separately for root updates.
    X8 reserves 150k gas per admin call and 8M per proof at three times the
    current gas price. K reserves two GUARDIAN calls for K18 and a fallback,
    plus `SOAK_EXTRA_INVALIDATIONS` (default 8, positive integer) for other
    attestations. Set this above the expected overlap volume. It is a funding
    estimate, never a cleanup cap. Monitor the balance and be ready to top up.
    A shortfall blocks live execution before any signing probe or mutation.
- **Build.** Keep this runner at the reviewed PR commit. In a separate clean
  checkout at the deploy commit `9e62ca8766559226820179e6b612cf3be84e926e`
  (`audit-candidate-1`), initialize submodules, run `forge build` and
  `(cd circuits && nargo compile --workspace)`. Set `SOAK_BUILD_ROOT` to that
  checkout for dry and live runs. The runner loads its ABIs, manifest and
  circuits there. X0 checks both local runtimes against the masked deployed
  code and the pinned manifest. Building current main produces different code.
  - In the runner's sibling `../xochi-sdk`, check out
    `e9602cab82b7f6a6a1e0caab90feb121fc8cbe39`, run `npm ci` and
    `npm run build -w @xochi/sdk`. Run `npm ci` in the runner. The SDK
    checker reproduces `dist/`. The v4 pin in the freeze plan applies even
    with `QUAL_XOCHI_SDK_COMMIT` set. Use the same commit for issuer and
    daemon images. Install Foundry including `cast` and `anvil`.
- **Config.** One `soak.json` per chain, from `soak.example.json`. Every signer
  must be pinned to the chain under test. Live runs validate every supplied
  signer, even unused ones, for transport selection, required HTTP key-file
  setting, daemon ref, chain, Oracle and provider 2. Only selected sections
  contact services. Keep the same complete config across partial runs.
- **Notice.** P, D, K and R change the shared v4 Oracle for minutes. Announce
  the window and coordinate with service owners and consumers.

## Running

```bash
export SOAK_BUILD_ROOT=/path/to/clean-v4-deploy-checkout
SOAK_DRY_RUN=1 QUAL_CHAIN=84532 node scripts/soak-drills.ts soak-84532.json /tmp/dry-84532.json
QUAL_CHAIN=84532 QUAL_SECTIONS=S node scripts/soak-drills.ts soak-84532.json docs/qualification/30-base-sepolia-v4-results.json
QUAL_CHAIN=84532 QUAL_SECTIONS=P node scripts/soak-drills.ts soak-84532.json docs/qualification/30-base-sepolia-v4-results.json
# then D, C, B, W, K, R, O; then the same with QUAL_CHAIN=11155111, soak-11155111.json, 30-sepolia-v4-results.json
```

Run one section per invocation, so a failure stays local:

- X runs first every time.
- A `QUAL_SECTIONS` rerun merges into the results file only when the file
  records the same runner, build and SDK commits, chain, Oracle, submitter,
  dry/live mode, issuer origin, issuer ref and complete named daemon refs.
  Older evidence without these fields requires a separate file. A rerun
  replaces results for the selected sections and records
  the union of the sections in `sections`.
- The run refuses uncommitted changes under `scripts/`, `deployments/` or
  `circuits/`. Only dry runs allow `QUAL_ALLOW_DIRTY=1` for the runner.

**Abort and restore.** Run inside `tmux` (or under `nohup`), so a dropped SSH
session cannot hang up the run halfway through a drill.

- To stop a run, signal the node process: `kill -INT <pid>`, or `kill -TERM`.
  A terminal Ctrl-C also interrupts a `cast send` that is in flight; the
  transaction may still land. Signal the node process directly.
  - On SIGINT, SIGTERM or SIGHUP, the runner stops between steps and attempts
    cleanup in `finally`. Before state-dependent restores it waits for equal
    pending and latest nonces and an RPC head at least as recent as the last
    observed receipt. RPC failures or timeouts abort dependent work. A node
    may miss an outstanding broadcast. Check receipts before manual recovery.
  - Independent steps are attempted even if another fails. The 99 read-back
    reports final state when reached. An earlier failure can prevent it.
    Check `aborted`, the error, all restore records and the chain itself.
    Refusals before preflight completes leave the results file untouched.
  - A second signal exits at once without restoring.
- Each checkpoint is written and synced in the results directory, then
  renamed over the previous file. If interrupted before the rename, use
  the previous results file. A leftover `.soak-*.tmp` may be incomplete.
- K writes the results file, with the new key in `drillKeys`, before
  registering that key, so a run killed with SIGKILL still names the key.
- The next run's preflight refuses to start a live section while the chain
  holds state a run left behind:
  - a pause (X3);
  - a registry differing from the record (X5);
  - a denied provider (X5d);
  - an unrevoked hash in `drillAttestations` or a drill key still registered (X9: `drillKeys` from the results file, plus
    the p2new daemon's own key);
  - a v4 code mismatch (X0).
- A `QUAL_SECTIONS` run refuses to merge into a file marked `aborted`. Once
  preflight passes, move that file aside and rerun.
- None of this covers a crash of the host itself mid-transaction; the next
  preflight cannot find unrecorded attestations or stopped services.

## Dry run (2026-12-08)

`SOAK_DRY_RUN=1` reads chain state only: X, and the read-only parts of S and W
(S1-S3, W1, W2), which reuse the 28-v4 qualification's held proof, roots and K1
submission. It uses no key, proof, service or anvil. Run from `92c4d79`
with a clean tree, `xochiSdk` `152b2dd` and public RPCs. These are historical
inputs. The deploy tag has the same contract sources and runtime hashes.
The current X8 includes a larger, configurable cleanup reserve. The table
below retains the original counts. `sepolia.base.org`
caps `eth_getLogs` at 200 blocks, so the script finds a root's publication by
block time instead of scanning. Results: `30-base-sepolia-v4-dryrun.json` and
`30-sepolia-v4-dryrun.json`.

| Chain | Checks | Failed | Gas price | GUARDIAN need / has (21 tx) | REGISTRAR need / has (12 tx) |
| ----- | ------ | ------ | --------- | --------------------------- | ---------------------------- |
| Base Sepolia (84532), 17:54 UTC | 30 | 1 (X8) | 0.006 gwei | 0.0000567 / 0.0000468 ETH: **short** | 0.0000324 / 0.0031 ETH |
| Sepolia (11155111), 17:54 UTC | 30 | 0 | 0.00058 gwei | 0.0000055 / 0.0005 ETH | 0.0000031 / 0.00029 ETH |

X8 fails on Base Sepolia only: GUARDIAN holds less than P, D and K need at 3x
the current gas price. Top it up before those sections; the next preflight
reads the new balance.

It found:
- The deployed Oracle and router are this build (X0).
- Nothing is paused or denied. Every type is at verifier version 1, with none
  pending or revoked. Providers 1-3, the config and both provider sets are as
  recorded, and no drill key is registered.
- Each role's admin calls `eth_call` successfully from its holder, and a
  REGISTRAR `pause()` is refused `NotRole`.
- The 28-v4 held proof is refused `ProofTimestampStale`. K1's attestation is
  live until 2026-12-08 23:51 UTC, and root A until 2026-12-09 23:51 UTC
  (84532; 11155111 about a minute later). After those times S1, S2, S3 and W2
  flip to `CredentialRootExpired`, `false false`, `false false` and
  `CredentialRootExpired`. Rerun the dry run then to record the live expiries.

Also exercised on Base Sepolia while writing this change (`QUAL_ALLOW_DIRTY=1`,
the same logic as `92c4d79`; nothing was sent):
- SIGTERM mid-run wrote `aborted: true` with the error.
- A `QUAL_SECTIONS=W` merge into that file was refused, and the file was left
  unchanged.
- A live `QUAL_SECTIONS=C` run against a results file naming provider 2's
  registered key as a drill key was refused at X9 before any section, also
  leaving the file unchanged. This machine has no `anvil`, so nothing past
  the refusal could have run.
- A dry run against that live results file reported X9 on stdout and left the
  file unchanged.

## Live run (2026-12-18)

Run by a Claude worker for the key holder, from runner `b558ef3`
(clean), deploy build `9e62ca87` (`audit-candidate-1`) and `xochiSdk`
`e9602cab` (not overridden). One section per invocation in the order S, P, D,
C, B, W, K, R, O, Base Sepolia first. Submitter
`0xbe2d76D3D54e2d5513010f2Af389EA5DA79B06F3`. RPCs: `sepolia.base.org`;
Ethereum Sepolia `sepolia.drpc.org` (free tier, `eth_getLogs` capped at 100
blocks; the script shrinks its chunk). For R, O and W the provider 1 issuer ran
with `ISSUER_RATE_LIMIT_PER_HOLDER=30` and `ISSUER_RATE_LIMIT_REJECTS_PER_IP=30`
and the credential-root refresh timer was stopped. Both were restored after the
O section on each chain (issuer: the original container, original settings).
Results: `30-base-sepolia-v4-results.json`, `30-sepolia-v4-results.json`. In the
committed copies, issuer origins and service container names are replaced by
labels. Nothing else was changed. Runs from the fixed script record a `cf-ray`
without its colo suffix and the body only as a kind (`json`, `empty`,
`cloudflare-text`, `cloudflare-page`, `other`), never its text. Before
committing such results, also check them for host names.

| Chain | Window (UTC) | Checks | Failed |
| ----- | ------------ | ------ | ------ |
| Base Sepolia (84532) | 03:35-03:49 | 199 | 1 (O15) |
| Ethereum Sepolia (11155111) | 03:50-04:05 | 199 | 1 (O15) |

S, P, D, C, B, W, K and R passed every check on both chains. O passed 27 of 28
on both. Every restore readback passed: P99, D99, K99, R99 and O99.

**O15 fails on the script's classification, not on the drill.** The issuer
shares the stopped credential-root daemon's network namespace and sits behind
a Cloudflare tunnel. With the daemon down, the origin gave no answer.
Cloudflare answered for it instead. The results record only
`524 daemon=undefined` (84532) and `502 daemon=undefined` (11155111). The
details below come from the operator's own observation and are not in the
results files:
- Base Sepolia: HTTP 524 with no JSON body. The run log stamps O14 at
  03:46:16Z and O15 at 03:48:32Z. O15 waits 11 s for the health cache
  before it asks, so the request itself took about 2 min 5 s.
- Ethereum Sepolia: a separate `/healthz` request at 04:04:35Z, while O15's own
  request was outstanding, got HTTP 502 with body `error code: 502`, which is
  Cloudflare's text, not the issuer's JSON.

Runs from the fixed script record, in O15's, O16's and O21's `observed`, the
`server` header, the `cf-ray` without its colo suffix and the kind of body
(never its text). O15 also records how long its request took.

The script that ran passed O15 only on status 0 (no answer) or 503. This
runbook's shared-namespace paragraph counts no answer as a pass. On both
chains, O16 (`POST /credentials`) got 502 with no witness, so the issuer failed
closed. The results files record O15 as `FAIL`, exactly as the script reported
it: that is the pre-fix classification of a Cloudflare no-origin response.
`scripts/lib/soak-http.ts` (see "No answer" under O) now classifies that
response as no answer, so a rerun in this setup passes O15. The recorded
results are left as produced.

K: the new provider-2 key `0x1d99365571134cca799bcfaecd29135367905d9158af62c95cc8b9afee444c38`
was registered and revoked on each chain. Its only attestation (K9) was
invalidated: `0x46a4033b...16f2001` on 84532 and `0x27b71f4e...4601cc` on
11155111. K20 found no other attestation in the registration window. The
signing probe read the key from the staging daemon, matching the provisioned
hash. Destroying the key on its token (README step 6) is still open.

Restored state, read at a fixed block on each chain (84532 block 73224825,
`0x047bd164...9dcf4`, 04:07:13Z; 11155111 block 12360443, `0x57e29c90...df4fcf6`,
04:07:24Z):
- Nothing is paused on the Oracle or the router, globally or for types 1-9.
- No provider among 1-5 is denied.
- `signerProvider`: provider 2's key `0x04956ec8...` reads 2, and the drill key reads 0.
- The credential signer and publisher are the recorded addresses.
- Each drill attestation reads `isAttestationValid` false and `isAttestationRevoked` true.

A dry run against each results file then passed X0-X9, apart from one Ethereum
Sepolia funding check. There, X8 for a future combined P, D, K and R run is
short: GUARDIAN holds 0.00042 ETH and needs 0.00045 ETH at 3x a 0.036 gwei
gas price.

Gas (wei):

| Chain | GUARDIAN | REGISTRAR | Submitter | Provider 1 publisher (issuer roots) |
| ----- | -------- | --------- | --------- | ----------------------------------- |
| 84532 | 3116158391172 | 1753137937726 | 127554489158840 | 3014352199456 |
| 11155111 | 78170626651069 | 24227096165121 | 1902341343485622 | 65733902512969 |

## X. Preflight (every run)

| ID | Check | Expected |
| -- | ----- | -------- |
| X0 | deployed runtime of Oracle and router (immutables masked) vs the deploy checkout's `out/` and `build-manifest.json` | equal (refuses a live run) |
| X1 | `Oracle.verifier()` | the recorded router |
| X2a-d | `owner()` of both; GUARDIAN and CONFIG on both, REGISTRAR on the Oracle (`hasRole`) | the recorded holders |
| X3 | `paused()` and `isProofTypePaused(1..9)`, Oracle and router | none (refuses a live run) |
| X4 | per type: `getVerifier` = record, `getPendingVerifier` none, no version revoked | ok (records the versions) |
| X5 | `providerConfigHash`, provider sets, `signerProvider`, `getCredentialSigner`, `getProviderPublisher` | = record (refuses a live run) |
| X5d | `isProviderDenied(1..5)` | none (refuses a live run) |
| X6 | `MAX_PROOF_AGE`, `CREDENTIAL_ROOT_TTL`, `attestationTTL`, `VERIFIER_TIMELOCK`, `REVOCATION_TIMELOCK` | 3600, 172800, 86400, 86400, 21600 |
| X7a-d | GUARDIAN `pause()`, `pauseProofType(1)` on Oracle and router (`eth_call`) | success |
| X7e | GUARDIAN `revokeVerifierVersion(1, current)` | `CannotRevokeCurrentVersion(1)` |
| X7f-h | REGISTRAR `setCredentialSigner(1, current)`, `setProviderPublisher(1, current)`; `registerSignerPubkeyHash(p1, 1)` | success, success, `AlreadyRegistered()` |
| X7i-j | CONFIG `updateAttestationTTL(24 h)`, router `proposeVerifier(1, current, codehash)` | success |
| X7k | REGISTRAR `pause()` | `NotRole(GUARDIAN, registrar)` |
| X7l | GUARDIAN `denyProvider(2)` | success |
| X8 | selected GUARDIAN, REGISTRAR and live submitter budgets including cleanup, 3x current gas price | enough or live run stops |
| X9 | `signerProvider` of every drill key (`drillKeys` of the results file, the p2new daemon's key when K runs), revocation of recorded drill attestations | keys 0, all recorded hashes revoked |
| X10 | R/O/W live issuer health and supported provider, chain, signer, publisher and signal configuration | compatible or live run stops |

## S. Stale proof

Role key: none. Infra: none. Live state: unchanged. S4 is an `eth_call` from a
throwaway subject; S5-S7 run on an anvil fork of the head.

| ID | Setup / action | Expected |
| -- | -------------- | -------- |
| S1 | 28-v4's held 0x04 proof (`heldProof` in `28-*-v4-results.json`), `eth_call` from its holder | `ProofTimestampStale` before `liveExpiryCheckAfter`, then `CredentialRootExpired(A, registeredAt)` |
| S2 | 28-v4 K1's attestation: `isAttestationValid`, `isAttestationRevoked` | `true false` until `expiresAt`, then `false false`: expired, not revoked |
| S3 | `isValidCredentialRoot` of 28-v4 root A (unrevoked) and B (revoked by K14) | `true false` until A's `registeredAt` + 48 h, then `false false` |
| S4 | 0x01 proof stamped `MAX_PROOF_AGE` + 60 s before the head | `ProofTimestampStale` |
| S5 | fork: a fresh held 0x01 proof (control) | success |
| S6 | fork: clock + `MAX_PROOF_AGE` + 1 s, the same held proof | `ProofTimestampStale` |
| S7 | fork: an attestation submitted at t0, clock past its `expiresAt` | `isAttestationValid` true then false; `isAttestationRevoked` false; `checkCompliance` false |

## P. Pause

Role key: GUARDIAN (8 transactions, up to 4 more to restore), plus the
submitter for two submissions. Infra: none. Proofs: two 0x01 (EU, provider 1
alone), made locally.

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
| P90-P93, P99 | restore: unpause whatever is still paused, each on its own; read back | `false false false false` |

Pass: submissions refuse under each of the four pauses, the reads in P6, P12
and P17 stay correct (an Oracle pause never hides an attestation; only the
router's own `verifyProof` stops under a router pause), and P99 reads nothing
paused.

## D. Provider kill switch

Role key: GUARDIAN (4 transactions, up to 2 more to restore), plus the
submitter for one submission. Infra: none. `denyProvider` is the GUARDIAN's
other incident lever: through `_assertConfigNotDenied`, denying any provider
in a config refuses every 0x01, 0x02, 0x07, 0x08 and 0x09 under that config,
which makes it a reversible pause of the provider-attested types.

| ID | Action | Expected |
| -- | ------ | -------- |
| D1 | submit 0x01 A | accepted |
| D2 | held 0x01 B (config providers 1-3) | success (control) |
| D3, D4 | `denyProvider(2)` | `isProviderDenied(2)` true |
| D5 | B | `ProviderDenied(2)` |
| D6 | reads during the denial | `checkCompliance(submitter, EU)` valid and holds A, `isAttestationValid(A)` true |
| D7, D8 | `undenyProvider(2)`; B | success |
| D9, D10 | `denyProvider(4)` (outside the config); B | success: denial only bites through a proof's config (0x04 carries none, `docs/DEPLOYMENT.md` "v4: provider 4") |
| D11 | `undenyProvider(4)` | status 1 |
| D92, D94, D99 | restore: undeny 2 and 4 if still denied; read back | `false false` |

## K. Rotation: signer key

Role keys: REGISTRAR (register/revoke, 4-6 transactions) and GUARDIAN (K18,
plus K92.n and fallback K93 as needed). Infra:
- `p2`: provider 2's v4 daemon, holding the recorded key.
- `p2new`: the staging daemon on the new key.

Proofs: four 0x07 (EU, raw witness), stamped in the order they are submitted,
since the EU slot ratchets.

This follows the daemon README's planned rotation (register the new key next
to the old, switch, revoke the old) and then rolls it back, so the address
file and the SDK's published deployment stay true.

| ID | Action | Expected |
| -- | ------ | -------- |
| K1 | 0x07 by p2new before registration | `InvalidSignerPubkeyHash(new)` |
| K2, K3 | `registerSignerPubkeyHash(new, 2)` (the key is written to `drillKeys` first) | `signerProvider(new)` 2 |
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
| K90, K91 | restore in `finally`: old key back, p2new revoked | |
| K93 | If K9 mined and K18 did not finish, GUARDIAN invalidates K9 unless already revoked | revocation confirmed |
| K92.n, K20 | Scan direct single and batch 0x07/0x09 submissions during registration, including K9. Invalidate remaining p2new attestations and read back each hash | all identified hashes revoked |
| K99 | read back | `signerProvider(old)` 2, `signerProvider(new)` 0 |

Pass: all rows. Off-chain: during K6-K11 provider 2's production key is
unregistered, so a 0x09 signed by it fails on chain (a US 2-of-3 still clears
with providers 1 and 3). After the run, destroy the p2new key on the token
(README step 6).

## R. Rotation: credential signer and publisher

Role key: REGISTRAR (4 transactions). Infra: the v4 issuer for provider 1 and
its daemon. The "new" signer and publisher are a throwaway address that no
one holds a key for (recorded in the R3/R13 titles). The drill shows the
issuer failing closed and existing roots staying provable, then rolls back.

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
| R16 | `POST /credentials` | | 5xx from the issuer itself, no witness (no answer fails) |
| R17 | provider 1 roots since R13 | none | |
| R18 | held 0x04 proof over R12's root | success | |
| R19 | `revokeCredentialRoot` from the old publisher | `NotProviderPublisher(1, old)` | |
| R20-R22 | restore `setProviderPublisher(1, original)`; `POST /credentials` | new root valid | `/healthz` 200 |
| R90, R91, R99 | restore in `finally`, each on its own; read back | signer and publisher = original | |

Note: R16 costs the daemon one credential-root signature for a root that never
publishes (the publish reverts). Only the publisher could use that signature,
and only inside its 30-minute window.

## C. Rotation: provider config (anvil fork only)

Role keys: CONFIG, REGISTRAR, GUARDIAN, impersonated on the fork (no key is
used; see "What a fork result does not prove"). Infra: none. Live state:
unchanged. The fork runs the whole procedure of `docs/DEPLOYMENT.md`
"Rotating the provider config", using the throwaway hash `0x...50a4c0f1`.

| ID | Action | Expected |
| -- | ------ | -------- |
| C1 | held 0x01 under the current config (attestation A submitted first) | success |
| C2 | CONFIG `updateProviderConfig(current)` | `ConfigAlreadyCurrent()` |
| C3, C4 | CONFIG `updateProviderConfig(new, "soak", [1,2,3])` | current = new; old still valid |
| C5 | held proof under the old config | success: old proofs keep working |
| C6 | the proof with `config_hash` set to new (crafted) | `InvalidProviderSetHash(new, 0x14b6...)`: no set bound yet |
| C7 | CONFIG `updateProviderConfig(old)` | `AlreadyRegistered()` |
| C8, C9 | REGISTRAR `registerProviderSetHash(new, 0x14b6...)`; the crafted proof | past input validation, refused by the verifier: `ProofVerificationFailed()`, `SumcheckFailed()`, `ShpleminiFailed()` or `ConsistencyCheckFailed()` |
| C10, C11 | GUARDIAN `revokeConfig(old)`; held proof | `InvalidConfigHash(old)` |
| C12 | attestation A after the revocation | `isAttestationValid` true, `checkCompliance` true |
| C13 | CONFIG `updateProviderConfig(old)` | `ConfigPermanentlyRevoked(old)`: rollback is a fresh hash |
| C14 | GUARDIAN `revokeConfig(new)` | `CannotRevokeCurrentConfig()` |

## B. Rollback: verifier version (anvil fork only)

Role keys: CONFIG, GUARDIAN, impersonated on the fork. Infra: none. Live
state: unchanged.

The router has no "roll back" call:
- A rollback re-proposes the previous verifier and waits out
  `VERIFIER_TIMELOCK` (24 h).
- The current version cannot be revoked.
- A revoked address can never be proposed again.
- Revoking a version invalidates every attestation it verified (`_isLive`
  asks `isVerifierRevoked(proofType, verifierUsed)`).

Setup on the fork: the "bad" v2 is v1's runtime code at a fresh address
(`anvil_setCode`, so the codehash and linked libraries are the same), and the
attestation TTL is raised to 30 days so attestations outlive the warps.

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
| B15-B18 | routine path: CONFIG `proposeVersionRevocation(1, 2)`; execute at once; GUARDIAN `cancelVersionRevocation(1, 2)` | `TimelockNotElapsed(1, readyAt)`; pending revocation 0 after the cancel |
| B19, B20 | incident path: GUARDIAN `revokeVerifierVersion(1, 2)` (`VerifierVersionRevoked`) | version 2 revoked, `isVerifierRevoked(v2)` true, `(v1)` false |
| B21 | A2: `isAttestationValid`, `isAttestationRevoked`; `checkCompliance(subject, EU)` | `false true false`: the subject's slot holds A2 |
| B22 | A1 | `true false`: other versions' attestations stay |
| B23, B24 | GUARDIAN unpause; `verifyProofAtVersion(1, 2, ...)` | `VersionRevoked(1, 2)` |
| B25 | CONFIG `proposeVerifier(1, v2)` | `VerifierAddressRevoked(1, v2)` |
| B26 | the subject proves again | `verifierUsed` v1, `checkCompliance` true |

The routine path (`proposeVersionRevocation` / `executeVersionRevocation`,
CONFIG, 6 h) reaches the same end state as B19. B runs it to its early refusal
and its cancel. After a real revocation, every subject whose current slot was
minted by the revoked version reads non-compliant until it proves again
(B21), so tell integrators before revoking.

## O. Outage

Role key: none. Infra: the v4 issuer with signal daemons 1-3, and the `infra`
stop/start commands (`provider2`, `provider3`, `rootDaemon`, `issuer`).
Proofs: three (0x09 twice, 0x04 once), `eth_call` only.

| ID | Action | Expected |
| -- | ------ | -------- |
| O1, O2 | baseline `/healthz`; US `/compliance-signals` | 200, signal providers ok; 200, M 2, slots 1,2,3 |
| O3-O6 | stop provider 3; `/healthz`; US request; prove 0x09 from its slots | `unreachable`/`unavailable`; 200, M 2, slots 1,2; the 2-of-3 proof `eth_call`s success |
| O7, O8 | stop provider 2; US request | `503 PROVIDER_UNAVAILABLE`, `Retry-After: 30` |
| O9 | O8's request again | `409 NONCE_REPLAYED`: the nonce stays spent |
| O10 | EU request (floor 1) | 200, M 1, slot 1 |
| O10b | O10's single-slot 0x09 with `jurisdiction_id` set to US, submitted for US (crafted) | `BelowJurisdictionMinProviders(1, 1, 2)`: the Oracle refuses a sub-floor bundle whatever a client does |
| O11-O13 | start providers 2, 3; US request | 200, slots 1,2,3 |
| O13b | `POST /credentials` (control before the daemon outage) | 200 |
| O14-O16 | stop the credential-root daemon; `/healthz`; `POST /credentials` | 503 or no answer; 5xx or no answer, no witness |
| O17-O19 | Capture the head before restarting the daemon. Check provider 1 publications through that head, then `/healthz` | none, then 200 |
| O20-O22 | holder has a credential and a proof; a signals request spends a nonce; stop the issuer; `POST /credentials`; `eth_call` the proof | 5xx or no answer; success: a holder that has its witness needs no issuer |
| O23-O25 | start the issuer; `/healthz`; the spent request again | 200; `409 NONCE_REPLAYED` (nonces survive the restart; this must run within 300 s of signing) |
| O90+ | `finally`: start every service that may be stopped, each on its own | exit 0 |
| O99 | `/healthz` after the drill | 200, `checks.daemon` ok, signal providers 1-3 ok |

Each `infra` record carries the command's exit status and its last output
line, and fails on a non-zero exit. A service is marked stopped before its
stop command runs, so a stop command that stops the service and then fails
still gets the service restarted.

Pass:
- The client never gets a witness or a sub-M bundle while a provider it needs
  is down (O8, O15, O16, O21). A 4xx, which a malformed request would earn,
  does not count as failing closed.
- The Oracle refuses a sub-floor bundle (O10b).
- O18 finds no provider 1 publication after the O13b control log through
  the last block observed before O17 starts the daemon. The control itself
  is excluded even when both boundaries are in one block. The scan includes
  later logs in the control block and excludes blocks mined after restart.
  This conservative window includes the time between the control and O14,
  so keep other publishers quiet throughout. A missing control or a changed
  end block invalidates the measurement.
- Everything recovers (O13, O19, O24, O99).

If the issuer shares the daemon's network namespace (`network_mode:
container:erc8262-signer-<chain>`), stopping the root daemon also takes the
issuer offline. O15/O16 then see no answer, which still passes, and
`rootDaemon.start` must bring the issuer back too.

**No answer.** A response the issuer did not produce counts as no answer
(`scripts/lib/soak-http.ts`, unit-tested in `test/sdk/soak-http.test.ts`).
The rule reads the status and the body, never the headers, because behind
the tunnel every response, the issuer's own included, carries
`server: cloudflare` and `cf-ray`. The pinned issuer answers every route in
JSON (xochi-sdk `e9602cab`, `packages/issuer/src/server.ts` `send`; only
`/metrics` is a plain-text 200), so a JSON body, even `null` or an array, is
always the issuer's. No answer is:
- no HTTP response at all (status 0);
- without a JSON body, a Cloudflare-only origin-failure status: 520-527, or
  530 (tunnel or origin DNS error). 504 is not Cloudflare-specific and does
  not count;
- without a JSON body, a 502 whose body is Cloudflare's own: the text
  `error code: 502`, or its HTML error page with "Cloudflare Ray ID". Any
  other non-JSON 502 is not no answer.

Each check that answers this question:
- O15: passes on no answer or 503.
- O16 and O21: pass on no answer or any 5xx without a witness
  (`failedClosed`). Their outcomes do not change under the rule, because
  every status it adds is a 5xx already.
- R16: needs the issuer's own refusal, a 5xx whose JSON body is an object
  (not `null` or an array) without a witness. Any non-JSON 5xx fails it, whether it comes from the edge or a
  proxy.
- O20: its setup request must get the issuer's 200 with a JSON body, so the
  nonce is known to be spent. A 429 is retried, at most 4 attempts in all, each with a
  freshly signed request and a backoff of 5, 10 and 20 s (or the issuer's
  `Retry-After`, capped at 60 s). Anything else stops the section.
- A request with no HTTP answer is recorded as Node's error code (for
  example `ECONNREFUSED`), `timeout` or `fetch failed`, never as the raw
  error message, which can name a host.
- Every error text the script writes to a results file (failed admin
  transactions, the abort `error`, any `title`, `expected` or `observed`)
  is redacted in two passes (`scripts/lib/soak-redact.ts`):
  - First, every endpoint the config names is matched exactly and becomes
    `<configured endpoint>`. That covers the RPC URLs, the issuer, signer
    `http` URLs and the `user@host` targets of signer and infra commands.
  - Each endpoint is matched in its whole and scheme-less forms, and by its
    origin, host, host name and userinfo.
  - From the path and query, only secret-looking parts are tokens:
    - the values of `key`, `token`, `apikey`, `api_key`, `secret` and `auth`
      parameters;
    - path segments of 16 or more characters that mix letters and digits
      with high entropy (never a decimal number, a 0x hex value or a word).
  - A token matches only when no letter or digit is on either side, so chain
    ids, hashes, gas values and words such as "Signature" are left intact.
  - Each token is also matched in its percent-encoded form, and a `%XX`
    escape counts as a boundary. Any span with `%XX` escapes is also checked
    decoded. If the decoded view needs redaction, the whole span is replaced
    by its redacted decoded form.
  - Then a pattern fallback catches anything else shaped like an endpoint:
    - `scheme://...` up to the next whitespace;
    - scheme-less `//host/...` and `host.tld/path`, and `host.tld:<port>`,
      where the host has two or more dotted labels ending in letters that are
      not a file extension (`js`, `ts`, `mjs`, `cjs`, `json`, `md`, `sol`,
      `nr`, `toml`, `lock`, `x`). So `node.js/v22` and `v4.x/release` are
      left alone, while `rpc.foo.rs/KEY` and `api.v2.example.sh/KEY` are
      redacted;
    - the host after `ENOTFOUND`, `EAI_AGAIN`, `ECONNREFUSED` and similar
      codes.
- In every check, an issuer 2xx or 4xx fails, as does a 5xx carrying a
  witness.

Manual, with staging bound to v4: repeat O14-O21 through the widget
(`widget-stg`). It must show the refusal and never ask the wallet to submit.

## W. Duplicate and delayed delivery

Role key: none; the fork impersonates GUARDIAN for W14. Infra: the v4 issuer,
and provider 2's v4 daemon (`p2`). W1 and W2 read live state; W11-W16 run on a
fork, so the only live change is the issuer's root publications.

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
| W12 | fork: a second 0x04 proof over the same credential (its timestamp is the holder's choice) | success |
| W13 | fork: one p2 `/sign` answer proved twice; the first accepted, then the second | success (#75) |
| W14, W15 | fork: GUARDIAN `invalidateAttestation(first)`; `checkCompliance(EU)`; submit the second; `checkCompliance(EU)` | `false`, then `true`: the invalidated slot is refilled from the same bundle (#75) |
| W16 | fork: a third proof of that bundle after signed timestamp + `MAX_PROOF_AGE` | `ProofTimestampStale` |

W13-W15 record the property described under "Re-proving one signed bundle".
Once #75's fix lands, W13 and W15's second submission should be refused, and
the expected values change with it.

Manual, on the testnet host (bearer keys stay there):

- **W-M1** `/sign-credential-root`:
  1. Send one body twice: the second gets `409 REPLAY_REFUSED`.
  2. Restart the daemon and send it again: still 409, because the ledger is
     on disk.
  3. Send the same root with a new `notAfter`: it signs.

  Body fields: `chainId`, `oracleAddress`, `providerId`, `root`, `cid`,
  `notBefore`, `notAfter`. Use a throwaway root and a window of minutes.
- **W-M2** `/sign` across a restart: send a body, restart the daemon, send it
  again. The reference daemon keeps its replay DB in memory, so the second
  answer may be a different valid signature: record which.
  - A different signature is a second bundle for the same content and time.
    With #75 open, either bundle can mint attestations until signed timestamp
    + `MAX_PROOF_AGE` (the property above, twice over).
  - A deployment that needs at most one bundle per request needs a
    persistent `ReplayDb`.

## Restoring by hand

If a run dies before its restore finishes (SIGKILL, a host crash, a lost RPC):

1. Run the dry run against the same results file
   (`SOAK_DRY_RUN=1 ... <results.json>`). It reads the file's `drillKeys` and
   reports what is left: X3 pause flags, X5/X5d registry and denials, X9
   drill keys and recorded attestation hashes. Omit `QUAL_SECTIONS` for this dry run.
2. Undo with the role that made the change:
   - GUARDIAN: `unpause()` / `unpauseProofType(1)` on the Oracle and the
     router; `undenyProvider(2)` / `undenyProvider(4)`.
   - REGISTRAR: `registerSignerPubkeyHash(0x04956ec8...c6e7, 2)` and
     `revokeSignerPubkeyHash(<each drill key>)`;
     `setCredentialSigner(1, 0x2d14898c63FddD059632B709A6ffeCdBD3f23D1f)`;
     `setProviderPublisher(1, 0x295549B486Ace7ca2DA74CAFc03A0D25245da9D3)`.
   - GUARDIAN must also invalidate any unrevoked p2new attestations, including
     K9. Check `drillAttestations`, K20 if present and the registration-window
     `ComplianceVerified` logs. Independently reconcile missing receipts and
     indirect submissions. A missing K20 or an empty file cannot establish
     cleanup. Verify `isAttestationRevoked` for each identified hash.
3. Restart any stopped service with its `infra` start command.
4. Rerun the dry run: X0-X9 must pass. Then move the aborted results file
   aside before the next `QUAL_SECTIONS` run.

Forks need nothing.
