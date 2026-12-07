# Compiler settings for the audit freeze: measurements

Why `audit-candidate-1` builds every contract with `optimizer_runs` 50 and no
`via_ir`. The plan proposed `via_ir` for the Oracle alone
([`freeze-plan.md`](freeze-plan.md), "Oracle size"), and it was rejected for two
reasons: the setting did not stay with the Oracle, and the gas rule failed. All
measurements below use the toolchain this PR pins (nargo 1.0.0, bb 6.0.0, forge
1.5.1, solc 0.8.28) on the same tree.

## 1. A per-file via_ir profile spreads to every importer

**Method.** Add to `foundry.toml` (runs 200, as on main):

```toml
additional_compiler_profiles = [{ name = "oracle-via-ir", via_ir = true }]
compilation_restrictions = [{ paths = "src/ERC8262Oracle.sol", via_ir = true }]
```

Then run `forge build`, and read `cache/solidity-files-cache.json` for the profile
of each file's artifacts. Last, sample 100-byte chunks of each contract's initcode
and search for them in the `Deploy` script artifact.

**Result.** 71 files got an `oracle-via-ir` artifact. They are every file in
`src/` (all nine generated verifiers included), every script in `script/` and
`script/lib/` (`Deploy.s.sol` and `DeployLogic.sol` among them), and 15 test files.
`Deploy.s.sol` exists only in the via-IR profile, because it imports the Oracle.
The `Deploy` artifact embeds the via-IR initcode of ComplianceVerifier (33/33
chunks), ERC8262Verifier (12/12), Timelock (1/1) and ERC8262Oracle (36/36), and
none of their legacy builds (0 chunks). So the deploy script would have shipped
every contract via IR, while `out/<File>.sol/<Contract>.json` held legacy
artifacts for all but the Oracle and SettlementRegistry. Source verification and
the manifest would then have described bytecode that was never deployed.

## 2. Gas: via_ir vs runs 200 (same tree)

**Method.** Run `forge test --no-match-contract InvariantTest --no-match-test
"testFuzz_" --gas-report --json` twice, with and without the restriction above.
Compare the per-function **median** for `src/ERC8262Oracle.sol:ERC8262Oracle`.

**Result.** 30 of the Oracle's 76 called functions grew by more than 5%. All are
views, getters or role checks:

| Function | Median, runs 200 | Median, via_ir | Change |
| -------- | ---------------- | -------------- | ------ |
| `MAX_BATCH_SIZE` | 918 | 1,575 | +71.6% |
| `REGISTRAR_ROLE` | 1,108 | 1,861 | +68.0% |
| `pendingOwner` | 2,447 | 3,856 | +57.6% |
| `CONFIG_ROLE` | 856 | 1,333 | +55.7% |
| `CREDENTIAL_ROOT_TTL` | 786 | 1,223 | +55.6% |
| `MAX_CONFIG_HISTORY` | 710 | 1,091 | +53.7% |
| `MAX_TIME_WINDOW` | 621 | 893 | +43.8% |
| `MAX_PROOF_AGE` | 528 | 751 | +42.2% |
| `getProofType` | 4,813 | 6,023 | +25.1% |
| `hasRole` | 2,919 | 3,642 | +24.8% |
| `DOMAIN_SEPARATOR` | 743 | 917 | +23.4% |
| `isValidSignerPubkeyHash` | 3,181 | 3,859 | +21.3% |
| `hashAttestation` | 2,318 | 2,786 | +20.2% |
| `providerConfigHash` | 2,359 | 2,798 | +18.6% |
| `isProviderDenied` | 3,140 | 3,711 | +18.2% |
| `isRevokedConfig` | 3,162 | 3,733 | +18.1% |
| `MIN_TIME_WINDOW` | 386 | 443 | +14.8% |
| `lastProofTimestampByType` | 3,442 | 3,911 | +13.6% |
| `isRevokedProviderSetHash` | 3,029 | 3,436 | +13.4% |
| `verifier` | 423 | 474 | +12.1% |
| `attestationTTL` | 2,776 | 3,106 | +11.9% |
| `configHistoryAt` | 5,218 | 5,796 | +11.1% |
| `GUARDIAN_ROLE` | 372 | 409 | +9.9% |
| `isValidMerkleRoot` | 2,989 | 3,264 | +9.2% |
| `paused` | 2,654 | 2,876 | +8.4% |
| `isValidCredentialRoot` | 5,036 | 5,433 | +7.9% |
| `getAttestationHistoryPaginated` | 7,809 | 8,342 | +6.8% |
| `checkCompliance` | 24,672 | 26,327 | +6.7% |
| `configHistoryLength` | 2,590 | 2,754 | +6.3% |
| `getAttestationHistory` | 8,173 | 8,686 | +6.3% |

`submitCompliance` itself moved -0.46% at the median (353,525 to 351,883). The
Oracle's runtime fell from 24,465 B to 19,256 B. At the snapshot level, the
whole-test gas for the real-proof 0x07/0x09 submits fell by about 6%. But the
test contracts are via-IR too under the restriction, so a snapshot entry mixes
Oracle and harness changes. 128 snapshot entries grew by more than 5%.

## 3. runs 50 vs runs 200 (same tree)

**Method.** Run `make snapshot` on this tree with `optimizer_runs` 200 and with 50,
then compare entry by entry.

| Entry | runs 200 | runs 50 | Change |
| ----- | -------- | ------- | ------ |
| 0x07 `test_realProof_complianceSigned_submitAndCheck` | 3,177,037 | 3,183,572 | +0.21% |
| 0x09 `test_realProof_complianceMultiSigned_submitAndCheck` | 3,310,151 | 3,316,848 | +0.20% |
| 0x08 `test_realProof_riskScoreSigned_submitAndCheck` | 2,881,019 | 2,953,779 | +2.53% |
| `test_gas_submitCompliance_COMPLIANCE` | 3,075,585 | 3,081,692 | +0.20% |
| `test_gas_submitCompliance_MEMBERSHIP` | 2,778,794 | 2,851,201 | +2.61% |
| `test_gas_verifyProof_MEMBERSHIP` | 2,353,104 | 2,425,054 | +3.06% |

- Largest `ERC8262OracleTest` entry: +1.95% (`test_transferOwnership_revert_zeroAddress`, +259 gas).
- Largest `ValidatorChecksTest` entry: +0.88%.
- Entries over +5%: only the four `JurisdictionThresholdParityTest` library calls,
  +66 gas each (+6.6-8.5%).
- The verifiers are compiled at runs 50 too. Verification-heavy entries
  (membership, pattern, risk_score and non_membership verify and submit, and 0x08)
  rise +2.5-3.1%. The other proof types rise about +0.2%.

The plan's rule (0x07/0x09 within +2%, no Oracle entry over +5%) holds for runs 50.

## 4. This PR vs main (toolchain and settings together)

These figures mix the bb 4 to bb 6 verifier change with runs 200 to 50, so they
do not measure the compiler setting alone:

- 0x07 submit: -0.06%. 0x09 submit: +0.01%.
- The three `CheckVerifierArityTest` entries that run real verifiers grow
  +21.7-24.9% (`test_check_acceptsMatchingArity` +24.89%,
  `test_check_acceptsWhenNoLiveVerifier` +24.77%,
  `test_check_refusesLiveArityMismatch` +21.73%). +18.5-21.4% of that comes from
  the bb 6 verifiers at runs 200, so it is the verifier change, not runs.
