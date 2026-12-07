# ERC-8262#29: signed 0x07 and 2-of-3 0x09 on Base Sepolia (v2)

Run 2026-12-07 13:35-13:39 UTC (blocks 68643339-68644344) against the
`erc8262-testnet-v2` Oracle `0x88CC9cd6C5df1E83f1629052d4E6610E9A4D4a18`
(84532), repo `01b5ccb`; observation O1 at 13:40. Script
`scripts/qualify-quorum.ts` (v2 revision); raw output
`29-base-sepolia-v2-results.json`. **66 checks, 0 failed.** Supersedes the v1
run (`29-base-sepolia.md`) for v2.

## Setup

| Signer | Hash | Where |
| ------ | ---- | ----- |
| p1, p2, p3 | `0x304c6649...`, `0x04956ec8...`, `0x02773061...` | hosted SoftHSM daemons on the Riddler testnet host (`erc8262-signer[-pN]-84532`), image `cdc9bbb4e062-01b5ccbb75bd`, over SSH |
| p2s, p3s | same keys | hosted daemons pinned to 11155111 |
| p1old | `0x0c627941...` | provider 1's pre-rotation key, workstation SoftHSM |
| p2rot | `0x0a80f7cd...` | throwaway key `q-rot-v2`, created on the workstation token for this run, registered to provider 2 then 4, revoked, then deleted from the token |

- Submitter `0x30B4dbC3...2860804F`, fresh on v2.
- `@xochi/sdk` xochi-sdk `cdc9bbb4` (0.8.0). bb.js `4.0.0-nightly.20260120`.
- Provider sets: 0x07 carries `0x14b6...` (`H([1],[100])`), 0x09 carries the
  canonical `0x1e31...`. Both are registered under config `0x1857...8405`.
- Alternate Oracle: v1 `0xC07a6Cb8...` on 84532. It registers the same keys
  and config, so a v2-bound proof gets as far as its binding check.
- "crafted": a valid proof with one public-input word edited.

## Admin transactions (Base Sepolia)

| Step | From | Tx | Gas |
| ---- | ---- | -- | --- |
| S1 `registerSignerPubkeyHash(p2rot, 2)` | REGISTRAR | `0xb9c09d09...b7ea9e6` | 50450 |
| S2 `revokeSignerPubkeyHash(p2rot)` | REGISTRAR | `0x355f3e0a...820201c` | 27944 |
| S3 `denyProvider(3)` | GUARDIAN | `0xfa5ea66f...2395122` | 49548 |
| S4 `undenyProvider(3)` | GUARDIAN | `0xb7f7591f...d8fb178` | 27702 |
| S5 `registerProviderSetHash(config, 0x...071b5e7d)` | REGISTRAR | `0x677c35cc...a1f3aae` | 55060 |
| S6 `revokeProviderSetHash(config, 0x...071b5e7d)` (permanent) | REGISTRAR | `0x8c2f3915...134c1b4f5` | 35715 |
| S7 `registerSignerPubkeyHash(p2rot, 4)` | REGISTRAR | `0x624b65a0...a8ecfef` | 50450 |
| S8 `revokeSignerPubkeyHash(p2rot)` | REGISTRAR | `0x8d80a264...778996f5` | 27944 |

Provider 3 was denied for 10 blocks (68643955-68643965, about 2 s). S10
reads `signerProvider(p2rot) = 0` after the run. The throwaway set
`0x...071b5e7d` stays tombstoned under the config (intended, harmless).

## Results

Full hashes and messages are in the JSON.

| ID | Case | Expected | Observed |
| -- | ---- | -------- | -------- |
| A1 | 0x07 p2 alone, EU | accepted | `0x72571da2...` |
| A1b | `checkCompliance(EU)` | true | true |
| A2 | 0x07 p2 alone, US: ProofBundler | refused | `MultiProviderRequiredError` |
| A3, A4 | 0x07 p2 alone US, p3 alone SG | `MultiProviderRequired` | `(1, 7, 2)`, `(3, 7, 2)` |
| A5, A6 | `checkCompliance` / `checkComplianceByType(.., 7)`, US and SG | false/false | false/false |
| A7 | unsigned 0x01, US (crafted) | `SignedSignalsRequired` | `(1, 1)` |
| B1-B3 | 0x09 {1,2} {1,3} {2,3}, US | accepted | `0xa196351d...`, `0x37a196af...`, `0x552e6889...` |
| B4 | `checkCompliance(US)` | true | true |
| B5-B7 | same pairs, SG | accepted | `0xbe1b305c...` and two more (JSON) |
| B8 | `checkCompliance(SG)` | true | true |
| B9 | 0x09 {1,2,3} M=2, US | accepted | status 1 |
| B10, B11 | 0x09 one provider M=1, US / SG | `BelowJurisdictionMinProviders` | `(1, 1, 2)`, `(3, 1, 2)` |
| B12 | control: same, EU | success | success |
| B13 | 0x09 one provider claiming M=2 | no witness | `fewer active signers than threshold_m` |
| C1 | 0x09 provider 2 twice (two keys) | `DuplicateSignerProvider` | `(2)` |
| C2-C4 | one key in two slots: SDK, circuit, Oracle (crafted) | refused | `duplicate signerPubkeyHash`, `duplicate signer across active slots`, `DuplicateSigner(0x0495...)` |
| D1 | 0x09 {p1, p2rot} with p2rot registered | accepted | `0x4141bcae...` |
| D2 | second such proof, held | success | success |
| D3-D5 | held proof, fresh 0x09, fresh 0x07 after revoke | `InvalidSignerPubkeyHash` | `(0x0a80...)` x3 |
| D6 | 0x09 {p1old, p2} | `InvalidSignerPubkeyHash` | `(0x0c62...)` |
| E1-E3 | {2,3}, {1,2}, 0x07 p2 while provider 3 denied | `ProviderDenied` | `(3)` x3 |
| E4 | E1's proof after undeny | success | success |
| F1, F2 | 0x09 / 0x07 with another `providerSetHash` argument | `PublicInputMismatch` | `PublicInputMismatch()` |
| F3 | 0x09 signed over unregistered config | `InvalidConfigHash` | `(0x...c0ff1e)` |
| F4 | 0x07 over unregistered config | no witness | `Config hash mismatch` |
| F5 | 0x09 signed and proved over unbound set `0x...5e7e`, argument matching | `InvalidProviderSetHash` | `(config, 0x...5e7e)` |
| F6 | 0x07 p2 proving `provider_ids [2]` (`0x098a7f5f...`, unbound) | `InvalidProviderSetHash` | `(config, 0x098a...)` |
| F7 | 0x09 over the registered throwaway set, held | success | success |
| F8 | F7's proof after the set is revoked | `InvalidProviderSetHash` | `(config, 0x...071b5e7d)` |
| F9 | REGISTRAR re-registers the revoked set | `ProviderSetPermanentlyRevoked` | `(config, 0x...071b5e7d)` |
| G1, G3 | 0x09 / 0x07 signed and proved for 11155111, on 84532 | `PublicInputMismatch` | `PublicInputMismatch()` |
| G2 | G1's proof on the Sepolia Oracle | success | success |
| G4, G5 | 0x09 / 0x07 bound to v2, submitted to v1 | `PublicInputMismatch` | `PublicInputMismatch()` |
| G6, G8 | p1, p2 daemons asked to sign for 11155111 | `CHAIN_MISMATCH` | 403 `CHAIN_MISMATCH` |
| G7, G9 | p1, p3 daemons asked to sign for v1 | `ORACLE_MISMATCH` | 403 `ORACLE_MISMATCH` |
| G10 | 0x09 {1,3} US bound to 84532 and v2 | accepted | `0x1ddf6e80...` |
| H1, H2 | 0x07 / 0x09 with a key registered to provider 4 (not in config) | `SignerProviderNotInConfig` | `(4, config)` |
| O1 | observation: 0x09 {2,3} over registered set `0x14b6...` (provider-1-single) | success | success |

0x07 and 0x09 `submitCompliance` used 4.44-4.75M gas.

## Acceptance criteria

- [x] Any 2 of the 3 providers pass; one alone fails in US and SG: B1-B9;
  B10, B11, B13 (0x09); A2-A6 (0x07 refused with `MultiProviderRequired`,
  both slots stay false). The v1 typed-slot gap is closed.
- [x] Duplicate trust domain or duplicate ID fails: C1-C4.
- [x] Rotation, denial and config/provider-set hash drift fail: D1-D6, E1-E4,
  F1-F9. Provider-set drift is now an on-chain check (F5, F6, F8), not only
  argument consistency.
- [x] Chain and Oracle binding vectors pass: G1-G10.

New v2 refusals covered: `MultiProviderRequired` (A3, A4),
`InvalidProviderSetHash` (F5, F6, F8), `SignerProviderNotInConfig` (H1, H2),
`ProviderSetPermanentlyRevoked` (F9).

## Notes for review

1. O1: the Oracle accepts any set registered under the config, whoever
   signed. A {2,3} quorum can carry provider 1's single set. The set is
   trust-on-publish (REGISTRAR). A1 shows the same for 0x07: provider 2 signs
   over `H([1],[100])`.
2. Providers 2 and 3 are separate tokens on one host, so they are not
   independent operators (#29 non-goal: production keys).
3. v1 still maps p1old `0x0c627941...` to provider 1. Its step-6 revoke falls
   due after 2026-12-07 16:35 UTC. v2 never registered it (D6).

## Rerun

As `29-base-sepolia.md`, with xochi-sdk at `cdc9bbb4` and the signers file
shaped like `signers.example.json`. A fresh run needs a submitter with no
US/SG attestation, an unused `TOMBSTONE_SET_HASH` and an unregistered p2rot
key. `QUAL_SECTIONS=O` reruns the observation alone.
