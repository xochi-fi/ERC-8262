# Audit freeze plan (ERC-8262#30)

Status 2026-12-07. Owner sign-off required before the tag.

## Candidate

`main` after #64. Tag that merge as `audit-candidate-1`.

## Pre-freeze decisions (owner)

| Decision | Recommendation | Oracle bytes | Outcome |
| -------- | -------------- | ------------ | ------- |
| A revoked root reverts `CredentialRootExpired(root, registeredAt)` | Add `RevokedCredentialRoot(bytes32)`; the name `CredentialRootRevoked` is taken by the event | -21 (measured; one argument fewer) | Done in #52 (-21 B confirmed) |
| 0x04 wrong chain/Oracle are refused only because the root is not registered there (ERC "Cross-chain replay") | Keep as specified; note it in the audit scope. Binding needs new circuit inputs, a new verifier and an SDK change | +12 for the Oracle check alone (measured) | Kept; stated in [`scope.md`](scope.md) |
| Attestation invalidation is implementation-only: `isAttestationValid` and `AttestationInvalidated` are not in `IERC8262Oracle` | Add both to the interface and the ERC ("Attestation Lifecycle"); `invalidateAttestation` stays implementation-only (guardian admin). `interfaceId` `0x9da56d09` -> `0x7eaed86a` | 0 (measured: 24,317 B before and after) | Done in #54 |
| `ComplianceVerified` has no proof type; indexers call `getProofType(proofHash)` per log | Add `uint8 proofType` (unindexed, last) only if the Oracle stays under 24,576 B. topic0 changes for indexers | +10 (measured: 24,327 B, 249 B margin) | Done in #54 |
| threshold_m not stored; receipt carries public inputs | No contract change; doc + test vector (ERC "Attestation Lifecycle": a reader checks a receipt's public inputs against `publicInputsHash`, then decodes `threshold_m`) | 0 | Done in #54 |
| SettlementRegistry does not yet support XIP-1 anti-structuring (#37) | Exclude; audit after #38-#40, which also change the Oracle and circuits | 0 | Excluded; stated in [`scope.md`](scope.md) |

## Toolchain bump (#52, before the tag)

| Item | Today | Target |
| ---- | ----- | ------ |
| nargo | 1.0.0-beta.20 | 1.0.0 (2026-10-29) |
| bb | 4.0.0-nightly.20260120 | 6.0.0 |
| bb.js | `@aztec/bb.js` 4.0.0-nightly.20260120 | `@aztec-foundation/bb.js` 6.x (package renamed) |
| noir_js (SDK) | 1.0.0-beta.19 | 1.0.0 |
| xochi-sdk | `cdc9bbb4` (0.8.0; #51 moved `.xochi-sdk-ref` here from `e593d66`) | `152b2dd` (0.9.0, signed tag `sdk-v0.9.0`, #67; replaces `527ca690` under [After the tag](#after-the-tag)) |

Measured on a scratch copy with nargo 1.0.0 and bb 6.0.0:

- All 126 circuit tests pass, including the pinned canonical set
  `0x1e31...6f5b`, so the Pedersen outputs are unchanged.
- The three signed `Prover.toml` fixtures still `nargo execute`, so their
  signatures need no re-signing. Re-check this in the bump.
- bb 5.1.0 and 6.0.0 both fail to read beta.20 artifacts, so nargo has to move
  with bb.
- The 6.0.0 template adds an `Errors` library and
  `require(v < MODULUS, ValueGeFieldOrder())`.
- Verifier size, measured for 0x01, 0x04 and 0x07 (today the nine verifiers
  are within 2 B of each other):

| Template | Unpatched | After `patch-pairing-yul.sh` | Margin |
| -------- | --------- | ---------------------------- | ------ |
| today (4.0.0-nightly) | over EIP-170 | 24,453-24,455 B | 121-123 B |
| bb 6.0.0 | 18,576-18,640 B | 18,390-18,454 B (the patch still applies) | about 6 KB |

Gate: the bump PR fails if any verifier is over 24,576 B or if the patch stops
matching. Fallback: ship unpatched (about 5.9 KB margin).

Steps:

1. Bump `.tool-versions`, `package.json` and the SDK.
2. `nargo compile`, then `make fixtures`.
3. `make test-all`, `make parity-check` and `make mutate`.
4. `forge build --sizes`.

**#41 fix 2: do it here.** Fix 1 covers the Oracle and router paths. Fix 2
covers direct calls to a generated verifier, and the bump regenerates all nine
verifiers anyway.

## Oracle size

Before #52 the runtime was 24,465 B, 111 B under EIP-170. Measured options:
- `optimizer_runs` 200 -> 50 gives a 238 B margin.
- `optimizer_runs` 200 -> 1 gives 462 B.
- `via_ir` gives 5,340 B.

**Outcome (#52): `optimizer_runs` 50 for every contract, not
`via_ir`.** Current sizes are in [`build-manifest.json`](build-manifest.json). Method and full figures are in
[`compiler-settings.md`](compiler-settings.md). `via_ir` for the Oracle only was
built and measured on the same tree, and it failed on two counts:

- **It spreads.** A per-file `compilation_restrictions` entry also applies to every
  file that imports the Oracle. That is 71 files, including `Deploy.s.sol`,
  `DeployLogic.sol`, every file in `src/` and 15 tests. The `Deploy` artifact
  embeds the via-IR initcode of every verifier, the router, the Timelock and the
  Oracle, while `out/` held legacy artifacts for most of them.
- **Gas** (forge gas report, per-function median, via_ir vs runs 200): 30 of the
  Oracle's 76 called functions grew by more than 5%. Examples: `hasRole` and
  `getProofType` +25%, constant getters +42-72%. `submitCompliance` moved -0.46%.

runs 50 vs runs 200 on the same tree (`make snapshot` both ways):

- 0x07 and 0x09 real-proof submits: +0.21% and +0.20%.
- Largest `ERC8262OracleTest` entry: +1.95%.
- Over +5%: only the four `JurisdictionThresholdParity` library calls (+66 gas each).
- Verification-heavy entries rise +2.5-3.1%, because the verifiers are at runs 50 too.

Against main (bb 4, runs 200), which mixes the toolchain and the setting:

- 0x07 submit -0.06%; 0x09 submit +0.01%.
- The three `CheckVerifierArity` entries that run real verifiers: +22-25%, from the
  bb 6 verifiers (+18.5-21.4% already at runs 200), not from runs.

The verifiers are 17.5 KB at runs 50 (7 KB margin), so one setting covers
everything, and the artifacts in `out/` are the bytecode the deploy script ships.

The original recommendation, kept for the record: `via_ir` for the Oracle only.
Under `via_ir` a verifier is 28.1 KB with the bb 4 template (18.3 KB with bb 6),
so the setting cannot apply globally. It
implies:

- **Build:** a per-file profile in `foundry.toml`
  (`additional_compiler_profiles` plus `compilation_restrictions`). That file is
  frozen.
- **Source verification:** Basescan/Etherscan submit `viaIR: true` for the
  Oracle only. The manifest records the settings per contract, and the audit
  scope names them.
- **Bytecode:** the Oracle's runtime keccak changes, and so does its CREATE2
  address under `deploySalt`. v4 is a new deployment either way.
- **Gas:** every snapshot entry moves. Accept the regenerated `.gas-snapshot`
  only if `submitCompliance` for 0x07/0x09 stays within +2% of today's
  4.44-4.75M and no Oracle entry grows by more than 5%. Otherwise use runs = 50.

## Frozen at the tag

- `src/` (including `src/generated/` and the VK_HASHes) and `circuits/`.
- `script/`, `foundry.toml`, `.tool-versions` and the package manifests.
- `.xochi-sdk-ref` = `527ca690459b18705ac1acb19e247afb086e3933` (xochi-sdk#362)
  is the SDK for CI; the v4 qualification and the issuer/daemon image are
  rebuilt from `.xochi-sdk-ref` (527ca690, then the release commit X) after the
  tag; moved to `152b2dd` (`@xochi/sdk` 0.9.0) in #67. The `@xochi/provider`
  daemon commit is `527ca690`; the hosted v2 image (`cdc9bbb4e062-01b5ccbb75bd`)
  moves with v4. Build the v4 issuer and daemon images for providers 1-3, and
  every qualification image, from the full SHA in `.xochi-sdk-ref` (now
  `152b2dd`), never from xochi-sdk main. The staging-only World ID issuer
  (provider 4, outside `providerConfig`) is built from a recorded xochi-sdk main
  commit; it is outside the audit pin and recorded separately in
  `DEPLOYMENT.md`.
- `package-lock.json`'s `../xochi-sdk/packages/sdk` entry is npm link metadata
  and does not pin the SDK; `.xochi-sdk-ref` does. Refresh it with
  `npm install --package-lock-only` at the next audit tag.
- The normative ERC sections.
- The tag is the commit. The manifest records each contract's runtime keccak
  and compiler settings, every VK_HASH, and the nargo, bb, bb.js, noir_js,
  solc, forge and xochi-sdk pins. After the tag the manifest follows
  `.xochi-sdk-ref`; the tag's manifest is
  `git show audit-candidate-1:docs/audit/build-manifest.json`.

## After the tag

Only these change:

- docs, tests, qualification scripts and CI workflows;
- `deployments/<chainId>.json`, written by `RecordDeployment` for v4;
- `.xochi-sdk-ref`, only to an SDK release commit X where
  `git diff 527ca690 X -- packages/sdk/src packages/sdk/circuits packages/sdk/package.json packages/sdk/scripts packages/sdk/test/deployments-drift.test.ts packages/provider packages/issuer package-lock.json .github/actions/erc8262`
  is empty apart from:
  - `"version"` and CHANGELOG lines, and exact `"@xochi/sdk": "<v>"`
    dependency lines in `packages/*/package.json` and `package-lock.json` where
    `<v>` is X's `packages/sdk` `"version"`, provided `package-lock.json` at X
    still resolves `@xochi/sdk` only as `node_modules/@xochi/sdk` =
    `{resolved: "packages/sdk", link: true}` (no
    `packages/*/node_modules/@xochi/sdk` entry);
  - `ERC_8262_REF` in `.github/actions/erc8262/action.yml`, naming the ERC-8262
    commit that adds the v4 `deployments/<chainId>.json`;
  - `packages/sdk/src/deployments.published.ts`, which must be byte-identical to
    the output of `node packages/sdk/scripts/sync-deployments.mjs <ERC-8262 at
    that commit>` and contain only the `PUBLISHED_DEPLOYMENTS` literal.
    `deployments-drift.test.ts` passes in X.

and the full `git diff --stat 527ca690 X` touches nothing else under
`packages/sdk`, `packages/provider`, `packages/issuer`, the root manifests or
`.github/workflows/release.yml`, apart from CHANGELOG files and tests under
`packages/sdk/test` that name the published deployment (for `152b2dd`:
`packages/sdk/test/deployments.test.ts`, v2 -> v4 Oracle); tests don't ship in
the package.

For X = `152b2dd` (#67), the lockfile check prints exactly one line:

```console
$ git show 152b2dd:package-lock.json | jq -c '.packages|to_entries[]|select(.key|test("@xochi/sdk$"))'
{"key":"node_modules/@xochi/sdk","value":{"resolved":"packages/sdk","link":true}}
```

CI's "Post-tag freeze" step fails if `src`, `circuits`, `script`, `lib`,
`foundry.toml`, `.tool-versions`, the package manifests or the manifest's
`contracts` differ from `FREEZE_TAG` (`audit-candidate-1`).

Audit fixes go one PR per finding (#30). A critical or high finding blocks E8.

Steps:

1. Release the SDK and deploy testnet v4 (v3 was superseded; #61 closed).
2. Rerun both qualification scripts. Done for v4 at `527ca690` (28-v4, 29-v4);
   the results carry over to `152b2dd` with no rerun: it is `527ca690` plus
   `a87eb3c` (`deployments.published.ts`, byte-identical to the v4 issuer
   image's `90544f0`) plus version and pin lines, and `packages/provider` is
   unchanged, so the qualified runtime is the pinned one.

Follow-ups:

- [x] `qualify-quorum.ts` defaults its SDK commit to `.xochi-sdk-ref`.
- [x] `qualify-credential.ts` gets `checkSdkCommit` and records the SDK commit.
- [x] A CI check that `build-manifest.json` is fresh.
- [x] An xochi-sdk tag on `527ca690`: `erc8262-audit-candidate-1`, signed.
- [x] `sdk-v0.9.0` on `152b2dd` is signed by the key in
  [`allowed_signers`](allowed_signers) (the `ssh-ed25519` key GitHub lists for
  DROOdotFOO). From this repo, with xochi-sdk checked out beside it:

  ```console
  $ git -C ../xochi-sdk -c gpg.ssh.allowedSignersFile="$PWD/docs/audit/allowed_signers" tag -v sdk-v0.9.0
  Good "git" signature for drew@axol.io with ED25519 key SHA256:zNcEpit2Ymi2iEgpPSC1qpaEklojotUVuEsENCBT/dc
  object 152b2ddf966af71ad26f1074d4bb6efbaa713d22
  type commit
  tag sdk-v0.9.0
  tagger DROOdotFOO <drew@axol.io> 1796691032 +0100

  sdk-v0.9.0
  ```

## Open risks

- The bump changes every VK, so the SDK, the issuer image and the testnet must
  move together.
- Soak drills (#30 criterion 2) have not been run on v2 or v4. The v4 runbook
  and script are prepared (`docs/qualification/30-soak-v4.md`); only the dry
  run has executed, so no live or fork section has run yet.
- A provider-signed bundle can be proved and accepted more than once until its
  signed timestamp + `MAX_PROOF_AGE` (#75, audit-candidate-2).
- Provider sets are trust-on-publish: any registered set passes, whoever signed
  (#50 O1).
- Testnet runs with Timelock 0 and providers 2 and 3 on one host. Production
  attestors (#24) are not qualified.
- v1 still maps provider 1's old key `0x0c627941...` (runbook step 6).
- #30 is blocked on xochi-sdk#39/#40 and xochi#661. The audit firm is not
  chosen.

## Pre-mainnet checklist

- [ ] Run the provider-config rotation (soak C) and the verifier rollback and
      version revocation (soak B) live, on a Timelock-governed deployment whose
      role keys are funded: queue, wait out the HIGH/LOW delays and execute
      through the Timelock, signing with the custody the deployment uses. The
      testnet runs them on an anvil fork only, which proves the contract logic
      on the deployed bytecode but not key custody, funding or the timelock
      delays (`docs/qualification/30-soak-v4.md`, C and B).
