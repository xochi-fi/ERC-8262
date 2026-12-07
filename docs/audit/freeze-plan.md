# Audit freeze plan (ERC-8262#30)

Status 2026-12-07. Owner sign-off required before the tag.

## Candidate

Freeze `main` once these three have merged, in order: #50 (v2 qualification),
this PR (#17 / #26 / #41 decision) and the toolchain-bump PR below. Tag the
merge as `audit-candidate-1`. If the bump slips, the fallback candidate is
`01b5ccb` plus #50 plus this PR, on today's toolchain, with #41 fix 2 logged as
an accepted residual.

## Toolchain bump (before the tag)

| Tool | Today | Target |
| ---- | ----- | ------ |
| nargo | 1.0.0-beta.20 | 1.0.0 (stable, 2026-10-29) |
| bb / `@aztec/bb.js` | 4.0.0-nightly.20260120 | a stable bb whose Solidity template refuses inputs >= r |
| xochi-sdk `.xochi-sdk-ref` | `e593d66` | the SDK commit on the same bb.js |

- The bb 5.1.0 and 6.0.0 templates have
  `require(v < MODULUS, Errors.ValueGeFieldOrder())` in `FrLib.fromBytes32`.
  Today's template reduces mod r.
- bb 6.0.0 cannot read beta.20 artifacts (`error converting into field
  Circuit::opcodes`), so nargo must move with it.
- Steps: bump `.tool-versions` and `package.json`, `nargo compile`,
  `make fixtures`, then `make test-all`, `make parity-check`, `make mutate`,
  `make snapshot` and `forge build --sizes`. Release the SDK, then redeploy
  testnet as v3. The input layout is unchanged, so rotating verifiers is
  possible, but v3 is cleaner. Rerun `qualify-credential.ts` and
  `qualify-quorum.ts`.

**#41 fix 2: do it here.** Fix 1 (`decodePublicInputs` refuses words >= r on
the Oracle and router paths) already closes the issue for every supported
path. A direct call to a generated verifier still reduces inputs mod r until
fix 2. Fix 2 costs nothing extra, because the bump regenerates all nine
verifiers anyway.

## Contract size

`ERC8262Oracle` runtime is 24,465 B, 111 B under EIP-170. Any audit fix that
adds code will not fit. Measured options:

| Option | Oracle margin | Cost |
| ------ | ------------- | ---- |
| `optimizer_runs` 200 -> 50 | 238 B | small gas increase |
| `optimizer_runs` 200 -> 1 | 462 B | more gas per call |
| `via_ir`, scoped to the Oracle | 5,340 B | new codegen; the generated verifiers grow to 28.1 KB under via_ir, so the setting must be Oracle-only |
| drop duplicate views (`isValidSignerPubkeyHash`, ...) | tens of B each | ABI break for the SDK |
| split the registries into their own contract | large | more audit surface |

Recommendation: scope `via_ir` to the Oracle in the bump PR. Keep it only if
`make test-all`, `make mutate` and the gas snapshot stay green. Otherwise fall
back to runs = 50 plus dropping the duplicate views.

## Frozen at the tag

- `src/` (including `src/generated/` and its VK_HASHes) and `circuits/`.
- `script/`, `foundry.toml`, `.tool-versions`, `package.json` and
  `package-lock.json`.
- `.xochi-sdk-ref`, the `@xochi/provider` daemon commit (the issuer image) and
  the normative sections of `ERC-8262.md`.
- A manifest committed at the tag: the commit, each contract's runtime
  bytecode keccak, every VK_HASH, and the nargo, bb, bb.js, solc and forge
  versions.

After the tag, only docs, tests and qualification scripts change. Audit fixes
go one PR per finding issue (#30). A critical or high finding blocks E8.

## Open risks

- Size: 111 B until the bump PR lands.
- The bump changes every VK, so the SDK, the issuer image and the testnet
  deployment must move together.
- Soak drills (rotation, pause, stale proof, outage, duplicate/delayed webhook,
  rollback) have not been run on v2 (#30 criterion 2).
- Trust-on-publish provider sets: any set registered under the config passes,
  whoever signed (`29-base-sepolia-v2.md` O1).
- 0x04 has no chain binding. The refresh publishes the same root on both
  testnets (`28-base-sepolia-v2.md` note 3).
- A revoked root reverts `CredentialRootExpired`, so integrators cannot tell
  revocation from expiry.
- Testnet runs with `Timelock` = 0 and providers 2 and 3 on one host. The
  production timelock and independent attestors (#24) are not qualified.
- v1 still maps provider 1's old key `0x0c627941...` (runbook step 6).
- #30 is still blocked on xochi-sdk#39, xochi-sdk#40 and xochi#661. The audit
  firm is not chosen.
