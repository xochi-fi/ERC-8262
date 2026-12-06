# ERC-8262#29: signed 0x07 and 2-of-3 0x09 on Base Sepolia

Run on 2026-12-06 against the
`erc8262-testnet-v1` Oracle `0xC07a6Cb873135474674c3eFb4769573583558386` on
Base Sepolia (84532), commit `3165865` (no circuit, verifier or Oracle change
since). Every case is a real UltraHonk proof over signatures from the
providers' `@xochi/provider` signing daemons. Accepted cases were submitted
and read back; rejected cases were simulated with `eth_call` from the
submitter against the live Oracle, and the decoded revert is recorded.
Script: `scripts/qualify-quorum.ts`; machine-readable results:
`29-base-sepolia-results.json`. 51 checks, 0 failed, but two criteria hold
only in the narrower sense set out under "Acceptance criteria".

On chain the run spans funding at 18:40:26 UTC (block 68302790) and the
qualification transactions from 18:40:58 to 18:44:17 UTC (blocks
68302950-68303941). Base Sepolia produced about five blocks per second in that
window, so block counts below are not seconds.

## Versions

| Component | Version |
| --------- | ------- |
| ERC-8262 (deployed contracts, circuits) | `3165865bf18693b510186862db3c8d6d7178671f`; the circuits were compiled from it with nargo 1.0.0-beta.20 |
| `@xochi/sdk` (ProofBundler, input builders) | xochi-sdk `7f76420f2afaebde9f7628ecfb53c760c257b658` (0.6.0, main after #320 and #334); the script refuses any other checkout unless `QUAL_XOCHI_SDK_COMMIT` names it |
| Provider 1 daemon (`@xochi/provider` 0.2.0) | xochi-sdk `c1163a3d693bd10ab67d3a3ae32e96eb184aabce`, image `erc8262-issuer:c1163a3d693b-efbb51137032` |
| Providers 2, 3, p1old, p2rot and the Sepolia / alternate-Oracle daemons (`@xochi/provider` 0.2.0) | xochi-sdk `49c975b116d9d016e65fa2c7228721cf8c0a953d` |

Each signer in the config now has to name its daemon's commit (`daemonRef`),
and the results record it with the SDK commit. The published results
predate that field: the commits above are what ran. Sections A-E ran under an
earlier revision of the script than the one committed (before section reruns,
the F4 witness check, the version pins and the guaranteed rotation-key
revoke); F-G ran under the section-rerun revision. `scripts/` is outside the
tsconfig `include`; the script was type-checked by hand with
`tsc --noEmit --strict`.

## Plan

**Trust domains.** On-chain a trust domain is a provider ID:
`signerProvider(signerPubkeyHash)` maps each signer key to one provider, and
the 0x09 validator counts providers, not keys (`DuplicateSignerProvider`).
The testnet config `0x1857...8405` expands to providers 1, 2 and 3.

| Provider | Signer pubkey hash | Custody (testnet) |
| -------- | ------------------ | ----------------- |
| 1 | `0x304c6649...cac6ad33` | SoftHSM `provider1-signer-ovh` on ovh-solver (riddler test issuer), daemon `erc8262-signer-84532`, reached over SSH; the bearer key stays on the host |
| 1 (pre-rotation) | `0x0c627941...22cbfe5f` | SoftHSM `provider1-signer`, owner's workstation; still registered until the issuer runbook's step 6 |
| 2 | `0x2d5a39cd...5741cb07` | SoftHSM `provider2-signer`, owner's workstation |
| 3 | `0x22fe804d...1e48e522` | SoftHSM `provider3-signer`, owner's workstation |

Providers 2 and 3 share one custodian (same token, same PIN), so on testnet
they are separate registry entries, not independent operators. The launch plan
accepts fixture keys on testnet and #29's non-goal is production keys; the
production requirement of independently controlled attestors (#24) is not
qualified here.

**Signals.** Every slot signs the same screening payload: signals
`[25,0,0,0,0,0,0,0]`, weights `[100,0,...]` (score 2500 bps, under every
jurisdiction's high-risk floor), provider-set hash `0x14b6becf...f30a94b2`
(the SDK's single-provider set), the registered config hash, the chain's
latest block timestamp, and the submitter. 0x07 uses `/sign` (proof type 7);
0x09 uses `/sign-multi`, one call per slot, the slot index, jurisdiction and
config hash bound into each digest.

**Registrations.** All three providers' signer hashes were already
registered by Bootstrap and the provider-1 rotation, and the config hash is
valid, so the 2-of-3 path needed nothing new. The run registered one
temporary key for the rotation vector and revoked it again (S1, S2), and the
GUARDIAN denied and restored provider 3 for the denial vector (S3, S4).
Jurisdiction floors are fixed in `JurisdictionConfig.minMultiProviderThreshold`
(US, SG, UAE 2; EU, UK 1); nothing to register.

**Proving paths.** "ProofBundler" cases use `@xochi/sdk` `ProofBundler`
(xochi-sdk #320) with the address file's deployment, provider 1's entry
replaced by its on-chain-verified current key (the file predates the
rotation). "raw witness" cases build the witness with the SDK's input builders
and prove with noir_js/bb.js directly: keys the address file does not list
(p1old, p2rot), other deployments (Sepolia, alternate Oracle), and inputs the
SDK refuses (M below the floor, a duplicate signer), as a non-SDK prover would.

## Setup transactions and balances (Base Sepolia)

| Step | From | Tx | Gas |
| ---- | ---- | -- | --- |
| Fund submitter `0x30B4dbC3264aeCdc6ccA4648f3C682412860804F` (new keystore `qualifier`) 0.0008 ETH | deployer | `0xeaaa32ba6489fc2db17e2c7801daac3fc17501403fc386765e62a52d69e1933e` | 21000 |
| Fund GUARDIAN 0.00005 ETH | deployer | `0x31fd4d110554dcd914489bfeff3f174144e9a0e69af1199a05ce9117c685949b` | 21000 |
| S1 `registerSignerPubkeyHash(0x2cea550c...b19e3a15, 2)` | REGISTRAR | `0xb9c46f81a725c45a42d438389796998d321dea54427937ba9061dd12b2827258` | 50363 |
| S2 `revokeSignerPubkeyHash(0x2cea550c...b19e3a15)` | REGISTRAR | `0xcde9f22bb14d7dd8a8b30fa744890a1e4db3d43569c2722d0e9087db31c6a09e` | 27944 |
| S3 `denyProvider(3)` | GUARDIAN | `0x93939d15c432aeee29bc43e6f7add7f1b35358a43034c3fa5a7f47038aa09631` | 49548 |
| S4 `undenyProvider(3)` | GUARDIAN | `0xe9daebec5304d8966de14a79b3cf357a9f4f5ef4656897ea64aeda80a3d72927` | 27613 |

Provider 3 was denied from block 68303427 (18:42:34 UTC) to block 68303434
(18:42:35 UTC), about one second; during that window every compliance proof
under the testnet config would have been refused.

**Rotation key cleanup.** The temporary key `provider2-rotation-q29`
(`0x2cea550c05346cb0d8ee9162e4fa1a506bf967f79c1c45d7f461c0f3b19e3a15`,
SoftHSM ID 0x21 on the workstation token) was registered at S1 and revoked at
S2; `signerProvider` for it reads 0 after the run. The run's only revoke was
inline in section D, so a run of section C alone, or a crash between S1 and S2,
would have left it registered. The script now revokes it in a `finally` around
all sections whenever it is still registered and records the registry read
(`S2b`, expected 0). That path was exercised once with `QUAL_SECTIONS=C`
(`29-base-sepolia-cleanup-check.json`): it registered the key at
`0x3b2fbcb48ec388eebbcc79ca0f31cb14793b548b0ffc0a6354a5790794ecefbc` (block
68307456), ran C1-C5 (all pass), revoked it from the `finally` at
`0x1041c5c45c29abb851d7dfa9a1d2b6fd4f49e81dfe957d1811bff564e7e8b4d0` (block
68307541), and recorded `S2b` = 0. The key can be destroyed on the token.

Balances after the run: deployer 0.002526 ETH, REGISTRAR 0.000296, GUARDIAN
0.0000495, submitter 0.000478. A 0x07/0x09 `submitCompliance` used 4.35-4.73M
gas.

## Results

| ID | Criterion | Case | Expected | Observed | Tx |
| -- | --------- | ---- | -------- | -------- | -- |
| A1 | single | 0x07 provider 2 alone, EU (floor 1) | accepted | status 1, attestation live | `0x09e24ffc3248c0c224ead84bc8df449278f20742740ace6ee221e8598b3460f9` |
| A1b | single | `checkCompliance(EU)` after A1 | true | true | |
| A2 | single | 0x07 provider 2 alone, US | accepted to the typed slot | status 1; `checkComplianceByType(US, 0x07)` true | `0xe7c3f16c76417fd34e4ddc5f8d30c2f0c91963cd68c46b611e38ab35ccee0d28` |
| A2b | single | `checkCompliance(US)` after A2 | false | false | |
| A3 | single | 0x07 provider 3 alone, SG | accepted to the typed slot | status 1; `checkComplianceByType(SG, 0x07)` true | `0x0487bca0148039f5996811bc9a89cbba89213e45ecfe1c5e9892a3847744a993` |
| A3b | single | `checkCompliance(SG)` after A3 | false | false | |
| B1 | quorum | 0x09 {1,2} US | accepted | status 1 | `0xe85fc0cfac1f8f097576e2e922bc809ec676690502981fda169c16a2d7ab6cff` |
| B2 | quorum | 0x09 {1,3} US | accepted | status 1 | `0x35fffa9af71f78184866a9791b947d6d279d48e3de426fcd9f33e2b82c8b159f` |
| B3 | quorum | 0x09 {2,3} US | accepted | status 1 | `0x9f379142d4c54c5600ad38f09a5373abd280d6641c945f4739cea5d290921632` |
| B4 | quorum | `checkCompliance(US)` after the pairs | true | true | |
| B5 | quorum | 0x09 {1,2} SG | accepted | status 1 | `0xf2e5174bf615fc340709f9761cbf5454e0cb1939c0c779791fcb7241c5cdae54` |
| B6 | quorum | 0x09 {1,3} SG | accepted | status 1 | `0x50632f3aca80cce5de6e7ca05f5fce5c18e6a6355a5047ccd0d2e5cb67b6687e` |
| B7 | quorum | 0x09 {2,3} SG | accepted | status 1 | `0xad176a0a60fefb19c394252e44a6ee341c174d1674cabadd1b84da38b9ad4602` |
| B8 | quorum | `checkCompliance(SG)` after the pairs | true | true | |
| B9 | quorum | 0x09 {1,2,3}, M=2, US | accepted | status 1 | `0x74309c9118ea84541f5cf9fbb60063d37248dd3b1ed98b1be26409d5c3c3bd3c` |
| B10 | single | 0x09 provider 1 alone, M=1, US | revert | `BelowJurisdictionMinProviders(1, 1, 2)` | |
| B11 | single | 0x09 provider 2 alone, M=1, SG | revert | `BelowJurisdictionMinProviders(3, 1, 2)` | |
| B12 | single | control: 0x09 provider 1 alone, M=1, EU | eth_call success | success | |
| B13 | single | 0x09 provider 1 alone claiming M=2, US | no witness | circuit: `fewer active signers than threshold_m` | |
| C1 | duplicate domain | 0x09 provider 1 twice (current + pre-rotation key), US | revert | `DuplicateSignerProvider(1)` | |
| C2 | duplicate domain | 0x09 provider 2 twice (registered + rotation key), US | revert | `DuplicateSignerProvider(2)` | |
| C3 | duplicate id | same signer in slots 0 and 1: SDK builder | refused | `duplicate signerPubkeyHash ... across active slots` | |
| C4 | duplicate id | same signer in slots 0 and 1 (both slot signatures valid): circuit | no witness | circuit: `duplicate signer across active slots` | |
| C5 | duplicate id | B3's proof with slot 1's hash set to slot 0's: Oracle | revert | `DuplicateSigner(0x2d5a39cd...5741cb07)` | |
| D1 | rotation | 0x09 {1, provider 2 rotation key} US while registered | accepted | status 1 | `0x261c8a3c03a49c0b6cc62babf6835764979073fe1ef8a713bb637c4863a08229` |
| D2 | rotation | a second such proof, held | eth_call success | success | |
| D3 | rotation | D2's held proof after S2 revoked the key | revert | `InvalidSignerPubkeyHash(0x2cea550c...b19e3a15)` | |
| D4 | rotation | fresh 0x09 with the revoked key | revert | `InvalidSignerPubkeyHash(0x2cea550c...b19e3a15)` | |
| D5 | rotation | fresh 0x07 with the revoked key, EU | revert | `InvalidSignerPubkeyHash(0x2cea550c...b19e3a15)` | |
| D6 | observation | 0x09 {provider 1 pre-rotation key, 2} US | eth_call success | success (see Findings 1) | |
| E1 | denial | 0x09 {2,3} US while provider 3 denied | revert | `ProviderDenied(3)` | |
| E2 | denial | 0x09 {1,2} US while provider 3 denied | revert | `ProviderDenied(3)` (the config includes 3) | |
| E3 | denial | 0x07 provider 2, EU, while provider 3 denied | revert | `ProviderDenied(3)` | |
| E4 | denial | E1's proof after undeny | eth_call success | success | |
| F1 | provider-set drift | 0x09 {2,3} US submitted with another `providerSetHash` | revert | `PublicInputMismatch()` | |
| F2 | provider-set drift | 0x07 provider 2 EU submitted with another `providerSetHash` | revert | `PublicInputMismatch()` | |
| F3 | config drift | 0x09 {2,3} US signed and proved over unregistered config `0x...c0ff1e` | revert | `InvalidConfigHash(0x...c0ff1e)` | |
| F4 | config drift | 0x07 provider 2 EU over config `0x...c0ff1e` | no witness | circuit: `Config hash mismatch` | |
| G1 | chain binding | 0x09 {2,3} signed and proved for 11155111, submitted on 84532 | revert | `PublicInputMismatch()` | |
| G2 | chain binding | the same proof on the Sepolia Oracle | eth_call success | success | |
| G3 | chain binding | 0x07 provider 2 for 11155111, submitted on 84532 | revert | `PublicInputMismatch()` | |
| G4 | Oracle binding | 0x09 {2,3} signed and proved for Oracle `0xD70b6e1C...3Ebf4DC9e`, submitted to `0xC07a6Cb8...83558386` | revert | `PublicInputMismatch()` | |
| G5 | Oracle binding | 0x07 provider 2 for the alternate Oracle | revert | `PublicInputMismatch()` | |
| G6 | chain binding | provider 1 daemon (pinned 84532) asked to sign for 11155111 | refused | `403 CHAIN_MISMATCH` | |
| G7 | Oracle binding | provider 1 daemon asked to sign for the alternate Oracle | refused | `403 ORACLE_MISMATCH` | |
| G8 | chain binding | provider 2 daemon (pinned 84532) asked to sign for 11155111 | refused | `403 CHAIN_MISMATCH` | |
| G9 | binding | 0x09 {1,3} US bound to 84532 and this Oracle | accepted | status 1 | `0xeda2851c17209f2c9030c12ab3ad637432ffad66ba30964897f8d92696a3069a` |

The alternate Oracle `0xD70b6e1CB23A9A91f5A1fC287b148bb3Ebf4DC9e` is the dry
run's predicted address (DEPLOYMENT.md, Preflight), standing in for another
deployment. All submissions came from `0x30B4dbC3...2860804F`; their
receipts were re-read after the run (status 1, to the Oracle).

## Acceptance criteria

Two criteria are met only in a narrower sense than their wording; both need
the owner's sign-off before #29 can close.

- [ ] **Any 2 of the 3 providers pass; one alone fails in US and SG: met for
  0x09 and for `checkCompliance`, not for the 0x07 typed slot.** Every pair
  passes in US and SG (B1-B9). One provider alone is refused as 0x09 (B10,
  B11, B13; sampled as provider 1 in US and provider 2 in SG). A
  single-provider 0x07 is *accepted* in US and SG (A2, A3):
  `checkCompliance(US|SG)` stays false (A2b, A3b), but
  `checkComplianceByType(US, 0x07)` and `checkComplianceByType(SG, 0x07)`
  return true. "Fails" holds only for consumers that read `checkCompliance`
  (Finding 2).
- [x] A duplicate trust domain or duplicate ID fails: C1, C2 (two keys of one
  provider), C3-C5 (one key twice: SDK, circuit and Oracle).
- [ ] **Rotation, denial and config/provider-set hash drift fail: rotation,
  denial and config drift are met; provider-set drift is met only as argument
  consistency.** Rotation: D3-D5 (a temporary key; provider 1's own rotation is
  still open, Finding 1). Denial: E1-E3. Config drift: F3, F4. Provider-set
  drift: F1, F2 show only that the proof's `provider_set_hash` must equal the
  caller's `providerSetHash` argument. The Oracle does not check
  `provider_set_hash` against the registered config or any provider set
  (`ERC8262Oracle` `_configProviders` NatSpec, and the validators compare it
  only with the argument), and every accepted proof in this run carries the
  SDK's single-provider hash `0x14b6...` rather than a commitment to providers
  {1,2,3}. A proof signed over any provider set, submitted with a matching
  argument, is accepted (Finding 4).
- [x] Chain and Oracle binding vectors pass: G1-G9.

## Findings

1. **Provider 1's rotation is not finished (D6).** Its pre-rotation key
   `0x0c627941...22cbfe5f` still produces accepted 0x09 slots for provider 1.
   axol-io/ansible-riddler `docs/runbook-erc8262-issuer.md` step 6 revokes it
   after the last workstation root expires (2026-12-07 16:35 UTC); until then a
   rotation is only as good as that revoke. D3-D5 show revocation takes effect
   immediately, including for already-signed proofs.
2. **0x07 alone is accepted in US/SG (A2, A3).** The quorum floor is enforced
   by `checkCompliance`, not by refusing the submit: after A2,
   `checkComplianceByType(subject, US, 0x07)` is true. Integrators that read
   the typed slot for a strict jurisdiction get a single-provider result.
   Whether that is accepted design is the owner's call.
3. **Denial is per config, not per signer (E2, E3).** Denying provider 3
   refuses every proof under a config that includes it, including pairs and
   0x07 proofs that never used provider 3.
4. **`provider_set_hash` is not validated on-chain.** 0x09 binds
   `provider_set_hash` and `config_hash` only through the signatures (the
   circuit computes neither; 0x07 recomputes the config hash from the weights,
   F4). The Oracle checks the config hash against the registry (F3) but the
   provider-set hash only against the caller's argument (F1, F2), so
   provider-set drift is detected only when the argument and the proof
   disagree.
5. **`deployments/84532.json` predates provider 1's rotation.** It lists the
   pre-rotation publisher, credential signer and signer hash, so `ProofBundler`
   with the published deployment refuses provider 1's current key. Rerun
   `RecordDeployment.s.sol` on both chains with the rotated `.env` and resync
   `@xochi/sdk`'s copy.

## Open items before #29 can close

- Provider 1 step-6 revoke: `revokeSignerPubkeyHash(0x0c627941...22cbfe5f)`
  on both chains after 2026-12-07 16:35 UTC (issuer runbook step 6).
- Rerun D6 after that revoke, expecting `InvalidSignerPubkeyHash(0x0c62...)`.
- Resync `deployments/84532.json` and `11155111.json` (`RecordDeployment.s.sol`
  with the rotated `.env`) and `@xochi/sdk`'s copy (Finding 5).
- Owner sign-off on the provider-set drift scope (criterion 3, Finding 4) and
  on the single-provider 0x07 typed-slot acceptance (criterion 1, Finding 2).

## Rerunning

Needs the compiled circuits (`cd circuits && nargo compile --workspace`),
`forge build` (for the error ABI), `npm install` with xochi-sdk checked out
next to this repo at the pinned commit (see Versions) and `@xochi/sdk` built,
one signing daemon
per signer in `signers.example.json`, Foundry keystores for a fresh submitter,
the REGISTRAR and the GUARDIAN, and a funded submitter (about 0.0004 ETH on
Base Sepolia at 0.006 gwei).

```bash
node scripts/qualify-quorum.ts <signers.json> <results.json>
QUAL_SECTIONS=FG node scripts/qualify-quorum.ts <signers.json> <results.json>  # rerun sections, merge
```

Section A requires a submitter with no US/SG compliance attestation. The
results come from two invocations: A-E from the first, F-G from the second, after
the 0x07 config-drift case was changed from an Oracle check to a witness check
(the 0x07 circuit refuses a config hash that does not match its weights, so
that proof cannot be built).
