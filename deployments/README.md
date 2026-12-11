# Deployments

Machine-readable deployment inputs and outputs, one file per chain ID. Consumers
(`@xochi/sdk`, Xochi staging) read `deployments/<chainId>.json`; nothing else in
this directory is an interface.

| Path                              | Written by                     | Committed | Purpose                                   |
| --------------------------------- | ------------------------------ | --------- | ----------------------------------------- |
| `config/<chainId>.json`           | hand-edited                    | yes       | Per-chain inputs for the deploy scripts   |
| `<chainId>.json`                  | `RecordDeployment.s.sol`, from verified on-chain state | yes | Deployed addresses, roles, providers |
| `dry-run/<chainId>.json`          | `DryRun.s.sol` (fork simulation) | no (gitignored) | Preview of the file above      |
| `credential-issuers/test-issuer.example.json` | hand-edited     | yes       | Issuance-file format for `scripts/credential-tree.ts` (test issuer, provider 1) |
| `config/sanctions-demo-testnet.json` | hand-edited           | yes       | Made-up testnet NON_MEMBERSHIP (0x06) demo list for staging: leaves, root, v2's `registerMerkleRoot` tx (v4's are in `docs/DEPLOYMENT.md`, "v4"). Not a real sanctions list |
| `config/sanctions-ofac-sdn-<publish date>-<sha256[:8]>.json` | `scripts/sanctions-tree.ts build` | yes | EVM addresses on OFAC's SDN list and their NON_MEMBERSHIP (0x06) root, with the source's URL, download time, ETag and sha256 (rotation: `docs/DEPLOYMENT.md`, "v4: OFAC sanctions root") |
| `config/sanctions-registrations.json` | `scripts/sanctions-root.sh rotate` | yes | Each 0x06 root rotation per chain: root, list file, OFAC publish date and sha256, register and revoke transactions |

Configured chains: `84532` (Base Sepolia), `11155111` (Ethereum Sepolia). A
script run against any other chain reverts with
`no deployment config for this chain`.

## `config/<chainId>.json` (inputs)

| Field                 | Type      | Meaning                                                                                     |
| --------------------- | --------- | ------------------------------------------------------------------------------------------- |
| `chainId`             | number    | Must equal `block.chainid` of the RPC; the scripts refuse a mismatch                        |
| `network`             | string    | Network label copied to the output                                                          |
| `explorer`            | string    | Block explorer base URL copied to the output                                                |
| `deploySalt`          | string    | CREATE2 salt (UTF-8, at most 32 bytes, right-padded); `DEPLOY_SALT` (bytes32) overrides     |
| `useTimelock`         | bool      | Deploy the Timelock and start the ownership handoff; `USE_TIMELOCK` overrides              |
| `deploySettlementRegistry` | bool | Deploy SettlementRegistry. Absent means false; `true` reverts off the test chains (84532, 11155111, 31337) until its audit closes |
| `initialConfigHash`   | bytes32   | Provider weight config hash (Pedersen over the weights; the default is the SDK default, weights `[100, 0, ...]`) |
| `providerIds`         | number[]  | Provider expansion of `initialConfigHash`; each ID also gets publisher / signer keys in Bootstrap |
| `providerSetHashes`   | `{label, hash}`[] | `provider_set_hash` values Bootstrap binds to `initialConfigHash` (`registerProviderSetHash`); proofs of 0x01, 0x02, 0x07, 0x08 and 0x09 must carry one. `provider-1-single` (`0x14b6...94b2`) is the SDK's single-provider witness, Pedersen over `[1, 100, 0, ...]`. `providers-1-2-3-canonical` (`0x1e31...6f5b`) is the config's canonical set, Pedersen over `[1, 100, 2, 0, 3, 0, 0, ...]` (expansion {1, 2, 3} under the config weights `[100, 0, ...]`), which every 0x09 proof carries whichever providers sign (ERC-8262.md, "Which set a proof commits to") |
| `reportingThresholds` | number[]  | Reporting threshold per jurisdiction id (entry `j` is jurisdiction `j`'s); Bootstrap calls `registerReportingThreshold(j, value)`, which adds it to the PATTERN set and makes it the threshold a SettlementRegistry trade in `j` must be analysed against. A jurisdiction past the end has none, so the registry refuses split trades there |

Unknown keys revert.

Addresses of key holders are never stored here; they come from env (see
`.env.example` and `docs/DEPLOYMENT.md`).

## `<chainId>.json` (output, schema version 2)

```jsonc
{
  "schemaVersion": 2,          // 2 added providerConfig.providerSetHashes
  "chainId": 84532,
  "network": "base-sepolia",
  "explorer": "https://sepolia.basescan.org",
  "gitCommit": "<40-hex HEAD>",  // "-dirty" suffix if the tree differed from HEAD when recorded
  "recordedAtBlock": 0,          // block RecordDeployment read the chain at (>= deploy block)
  "deploySalt": "0x...",         // bytes32 CREATE2 salt
  "contracts": {
    "ERC8262Verifier": "0x...",  // verifier router (IERC8262Verifier)
    "ERC8262Oracle": "0x...",    // IERC8262Oracle; the oracle_address bound in 0x07-0x09
    "SettlementRegistry": "0x...", // zero address when deploySettlementRegistry is false; consumers must treat zero as not deployed
    "Timelock": "0x000...0",     // zero address when useTimelock is false
    "proofTypeVerifiers": {      // generated UltraHonk verifier per proof type
      "COMPLIANCE": "0x...", "RISK_SCORE": "0x...", "PATTERN": "0x...",
      "ATTESTATION": "0x...", "MEMBERSHIP": "0x...", "NON_MEMBERSHIP": "0x...",
      "COMPLIANCE_SIGNED": "0x...", "RISK_SCORE_SIGNED": "0x...",
      "COMPLIANCE_MULTI_SIGNED": "0x..."
    }
  },
  "roles": {
    "owner": "0x...",            // deployer; implicitly holds every role
    "pendingOwner": "0x...",     // timelock while the handoff is pending, else zero
    "registrar": "0x...", "config": "0x...", "guardian": "0x..."
  },
  "providerConfig": {
    "configHash": "0x...",
    "providerIds": [1, 2, 3],
    "providerSetHashes": [       // accepted under configHash; empty until Bootstrap
      { "hash": "0x...", "label": "provider-1-single" },
      { "hash": "0x...", "label": "providers-1-2-3-canonical" }  // what 0x09 proofs carry
    ]
  },
  "reportingThresholds": [10000],
  "providers": [                 // empty until every configured provider is registered on-chain
    {
      "id": 1,
      "publisher": "0x...",        // broadcasts publishCredentialRoot
      "credentialSigner": "0x...", // EIP-712 CredentialRootPublication signer (HSM)
      "signerPubkeyHash": "0x..."  // signer_pubkey_hash for 0x07 / 0x08 / 0x09
    }
  ]
}
```

Keys are emitted in alphabetical order. Addresses are EIP-55 checksummed; bytes32
values are lowercase `0x` hex. A field is only ever added in a later schema
version, never renamed or removed without bumping `schemaVersion`.

The committed `84532.json` and `11155111.json` are schema version 2 and record
the `erc8262-testnet-v4` Oracle (`0x8d4C0fE05503Fb2e693bC315fe617BB675A10557`,
deployed from `audit-candidate-1`, `9e62ca8`). The `erc8262-testnet-v2` Oracle
(`0x88CC9cd6C5df1E83f1629052d4E6610E9A4D4a18`), which staging uses until its
cutover, and the unrecorded v3 Oracle stay deployed; v2's files are in git
history. The `erc8262-testnet-v1` Oracle
(`0xC07a6Cb873135474674c3eFb4769573583558386`, schema 1, no provider-set
registry) is still deployed but no longer recorded here; its files are in git
history.

Credential roots are not in this file: each lives 48 hours and is replaced by a
new one, so read the Oracle's `CredentialRootPublished` events (see
`docs/DEPLOYMENT.md`, "Credential roots").

The on-chain state is the source of truth: a consumer that needs certainty reads
`ERC8262Oracle.providerConfigHash()`, `getProviderPublisher(id)`,
`getCredentialSigner(id)` and `signerProvider(hash)` at the address above. The
raw transactions in `broadcast/{Deploy,Bootstrap,PublishCredentialRoot}.s.sol/<chainId>/`
are v2's; v4's are listed by block range in `docs/DEPLOYMENT.md`, "v4".
