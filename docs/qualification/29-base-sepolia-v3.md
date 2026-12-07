# ERC-8262#29: signed 0x07 and 2-of-3 0x09 on Base Sepolia (v3)

Run 2026-12-07 19:47-19:50 UTC against the `erc8262-testnet-v3` Oracle
`0x1407215092f588e64fE67Fa9a3a067419fa3DD8D` (84532), deployed from main
`09eed14`; observation O1 at 19:52. Script `scripts/qualify-quorum.ts`;
raw output `29-base-sepolia-v3-results.json`. **66 checks, 0 failed**,
including O1. Supersedes `29-base-sepolia-v2.md` for v3. The cases and their
expectations are unchanged from v2; see that file for the case-by-case table.

## Setup

| Signer | Hash | Where |
| ------ | ---- | ----- |
| p1, p2, p3 | `0x304c6649...`, `0x04956ec8...`, `0x02773061...` | the hosted SoftHSM keys on the Riddler testnet host, in temporary v3-bound daemons (`erc8262-qualv3-p{1,2,3}-84532`, image `13b150688ccb`, own ledgers), reached over SSH. The staging daemons stay bound to v2 and were not touched. |
| p2s, p3s | same keys | temporary daemons pinned to 11155111 and v3 |
| p1old | `0x0c627941...` | provider 1's pre-rotation key, workstation SoftHSM, never registered on v3 |
| p2rot | `0x2c8ea276...` | throwaway key `q-rot-v3`, created on the workstation token for this run, registered to provider 2 then 4, revoked, then deleted from the token |

- Submitter `0x30B4dbC3...2860804F`, fresh on v3.
- `@xochi/sdk` xochi-sdk `183a6d4` (`.xochi-sdk-ref`, `XOCHI_SDK_COMMIT`),
  `@aztec-foundation/bb.js` 6.0.0, nargo 1.0.0.
- Provider sets: 0x07 carries `0x14b6...` and 0x09 carries the canonical
  `0x1e31...`. Both are bound to config `0x1857...8405` by Bootstrap.
- Alternate Oracle: v2 `0x88CC9cd6...4a18` on 84532, which registers the same
  keys and config.

## Admin transactions (Base Sepolia)

| Step | From | Tx |
| ---- | ---- | -- |
| S1 `registerSignerPubkeyHash(p2rot, 2)` | REGISTRAR | `0x34d497a5...f2172d0b` |
| S2 `revokeSignerPubkeyHash(p2rot)` | REGISTRAR | `0x14785de1...43deca26` |
| S3 `denyProvider(3)` | GUARDIAN | `0x9752e4b7...c8543f36e` |
| S4 `undenyProvider(3)` | GUARDIAN | `0x8022a43d...e4b5d031` |
| S5 `registerProviderSetHash(config, 0x...071b5e7d)` | REGISTRAR | `0x10eebed0...b739ba0f` |
| S6 `revokeProviderSetHash(config, 0x...071b5e7d)` (permanent) | REGISTRAR | `0x801bc5dc...33d890f0` |
| S7 `registerSignerPubkeyHash(p2rot, 4)` | REGISTRAR | `0x983aa165...07ae4710c` |
| S8 `revokeSignerPubkeyHash(p2rot)` | REGISTRAR | `0xeaa6a09b...2e88807a` |

S10 reads `signerProvider(p2rot) = 0` after the run. The throwaway set
`0x...071b5e7d` stays tombstoned under the v3 config.

## Results by group

| Group | Cases | Outcome |
| ----- | ----- | ------- |
| A: 0x07 alone; refused in US/SG | A1-A7 | pass (A1 `0x074df419...`) |
| B: 2-of-3 0x09 in US and SG | B1-B13 | pass (B1-B3, B5-B7, B9 accepted) |
| C: duplicate signer or provider | C1-C4 | pass |
| D: rotation | D1-D6 | pass |
| E: provider denial | E1-E4 | pass |
| F: config and provider-set drift | F1-F9 | pass |
| G: chain and Oracle binding (alternate = v2) | G1-G10 | pass (G10 `0xc8d4357e...`) |
| H: signer outside the config | H1, H2 | pass |
| O1: observation, any registered set accepted | O1 | success (same as v2) |
| Setup reads | S1-S10 | pass |

0x07 and 0x09 `submitCompliance` used 4.44-4.75M gas (v2: 4.44-4.75M).

## Against v2

- Same 66 checks and outcomes. G4/G5/G7/G9 use v2 as the alternate Oracle.
- O1 (trust-on-publish provider sets) and the one-host caveat for providers
  2 and 3 still hold, as in v2.

## Rerun

As `29-base-sepolia-v2.md`, with xochi-sdk at `183a6d4`, daemons bound to the
v3 Oracle, a submitter with no US/SG attestation on v3, an unused
`TOMBSTONE_SET_HASH` and an unregistered p2rot key.
