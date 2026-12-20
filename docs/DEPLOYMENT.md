# Testnet deployment runbook

The same deployment runs on Base Sepolia (`84532`) and Ethereum Sepolia
(`11155111`). The scripts carry no chain constants: every chain-specific value
comes from `deployments/config/<chainId>.json`, chosen by the RPC's
`block.chainid`, and every key holder comes from env (`.env.example`). Mainnet
is out of scope (ERC-8262#31); the dev-only signing path runs only on the
allowlisted test chains `84532`, `11155111` and `31337`. SettlementRegistry deploys
only where `deploySettlementRegistry` is true, which those test chains alone allow.
That gates our deploy only: anyone can CREATE2 the registry at its predicted address,
so `deployments/<chainId>.json` is the only official address list.

| Script                                | Broadcasts as          | Does                                                                                   |
| ------------------------------------- | ---------------------- | -------------------------------------------------------------------------------------- |
| `script/Deploy.s.sol`                 | `DEPLOYER_ADDRESS`     | Router, Oracle, SettlementRegistry (if `deploySettlementRegistry`), 9 verifiers; grants roles; optional timelock. Refuses a dirty working tree |
| `script/RecordDeployment.s.sol`       | nothing (reads chain)  | Writes `deployments/<chainId>.json` from verified on-chain state: code at every CREATE2 address, wiring re-checked, providers only when all are registered |
| `script/Bootstrap.s.sol`              | `REGISTRAR_ADDRESS`    | Per provider: publisher, credential signer, signer pubkey hash; reporting thresholds (`reportingThresholds[j]` for jurisdiction j, 0 skips it; needs an Oracle with `jurisdictionReportingThreshold`, so not the v4 testnet Oracle); optional merkle roots. Writes only to a fresh Oracle |
| `script/PublishCredentialRoot.s.sol`  | provider publisher     | Publishes one credential root with a signature from the provider's credential signer  |
| `script/DryRun.s.sol`                 | nothing (simulation)   | Deploy, Bootstrap and a dev-signed root in one run against a fork; writes a preview to `deployments/dry-run/`; refuses `--broadcast` |
| `scripts/verify-deployment.py`        | nothing (explorers)    | Source-verifies an address file on explorers |

## Role holders

Four distinct addresses, checked by the scripts (`role holders must be distinct`).
Each operational role is granted to exactly one holder, and the post-deploy
assertions fail if any holder also has another role.

| Holder (env)        | Contract roles                                     | Used for                                                                                       | Custody (testnet)              |
| ------------------- | -------------------------------------------------- | ---------------------------------------------------------------------------------------------- | ------------------------------ |
| `DEPLOYER_ADDRESS`  | owner of Oracle and Verifier router                | Deploy; `grantRole` / `revokeRole`; `setVerifierInitial` (Deploy only)                         | keystore or Ledger, cold after deploy |
| `REGISTRAR_ADDRESS` | `REGISTRAR_ROLE` on the Oracle                     | Bootstrap: publishers, credential signers, signer pubkey hashes, thresholds, merkle roots      | keystore or Ledger             |
| `CONFIG_ADDRESS`    | `CONFIG_ROLE` on the Oracle and the router         | `updateProviderConfig`, attestation TTL, `proposeVerifier` / `executeVerifierUpdate`           | Safe or Ledger                 |
| `GUARDIAN_ADDRESS`  | `GUARDIAN_ROLE` on the Oracle and the router       | `pause`, `pauseProofType`, `denyProvider`, `revokeVerifierVersion`                             | on-call EOA                    |

The owner implicitly satisfies every role (`AccessControl._hasRole`) and that
cannot be revoked. With `useTimelock: false` (both testnet configs) the deployer
key therefore remains a superuser: keep it offline after Deploy and use the
role keys for day-to-day work. With `useTimelock: true` Deploy also deploys the
Timelock (`TIMELOCK_PROPOSER`, optional `TIMELOCK_GUARDIAN`) and starts the
ownership handoff; the proposer must schedule and execute `acceptOwnership()`
for both contracts within 48 hours ([Ownership handoff](#ownership-handoff-usetimelock-true)).
Bootstrap needs only `REGISTRAR_ROLE`, so it works either way.

### Current testnet holders (`erc8262-testnet-v4`)

The same holders on Base Sepolia and Ethereum Sepolia, unchanged since v2,
except provider 4 (v4 only);
contract addresses are in `deployments/84532.json` and
`deployments/11155111.json` (v4 Oracle
`0x8d4C0fE05503Fb2e693bC315fe617BB675A10557` on both chains, deployed from
`audit-candidate-1`; see [v4](#v4-audit-candidate-1-9e62ca8-2026-12-07)).
Staging still runs on v2 (`0x88CC9cd6C5df1E83f1629052d4E6610E9A4D4a18`) until
its cutover. Testnet-only keys:
the role and publisher keys are Foundry encrypted keystores, the provider
signer keys live on SoftHSM tokens behind hosted `@xochi/provider` daemons.

| Role                | Address                                      |
| ------------------- | -------------------------------------------- |
| Owner (deployer)    | `0x6926DF278752D71CF3f67EcF1B85EeA74c758594` |
| `REGISTRAR_ROLE`    | `0xEbF3F26258a31Cde816bCFD730183DDBffB09Cd3` |
| `CONFIG_ROLE`       | `0x2B1838c7de0dd09735e53fAc480ED86b0849a96D` |
| `GUARDIAN_ROLE`     | `0x29db3697c99Ece503fCA11efAe4DaE19AD37e297` |

| Provider | Publisher                                    | Credential signer (HSM)                      | Signer pubkey hash                                                   |
| -------- | -------------------------------------------- | -------------------------------------------- | -------------------------------------------------------------------- |
| 1        | `0x295549B486Ace7ca2DA74CAFc03A0D25245da9D3` | `0x2d14898c63FddD059632B709A6ffeCdBD3f23D1f` | `0x304c6649b766797ff9be48b538458543ff2063ac0cce009bf4cda198cac6ad33` |
| 2        | `0x5616E6C334453212ae740BB2eCa7028A06862c78` | `0xF427B4547b85C2AF8D74e189a6f7e7Fee0b1d289` | `0x04956ec810208952312b4fab57db1636d44b29ecaf9e2f29b32e50c85b13c6e7` |
| 3        | `0x47B9840F96e7D0DBB111811E3C807ec28DCA8e75` | `0x98daE27513C52580C0A798d2e575d5d33A1F039E` | `0x02773061ff97d0ffbad6611e63685ec8487a927acb6799f36254c984e0f4d996` |
| 4        | `0x84c0aFCccABdeB060FB8528518305554B890AFF3` | `0xeD4d3b6F54A35a257306FEF0d0114d8c275A57A3` | none (0x04 only)                                                     |

Bootstrap registered these hosted keys directly; none of the workstation or
revoked v1 keys (provider 1's old `0x0c627941...`) is registered on v2 or v4.
Providers 2 and 3's publishers are the workstation keystores and are unused.
Provider 4 (v4 only, registered 2026-12-08; see [v4: provider
4](#v4-provider-4-2026-12-08)): the testnet operator's proof-of-personhood
issuer. It issues a 0x04 credential (credential_type 1, which on-chain reads as
KYC basic; private attribute XOCHI_WORLD_ORB) to a wallet that presented a World
ID Orb proof (staging environment: simulator identities). It attests uniqueness
of a person per action, not identity, KYC or sanctions status. Its credential
signer and publisher run under the same operator as providers 1-3, so its 0x04
credentials are the same single attestor. Integrators who need KYC rather than
personhood must filter 0x04 on `provider_id`.

The `erc8262-testnet-v1` Oracle `0xC07a6Cb873135474674c3eFb4769573583558386`
stays deployed on both chains; nothing points at it any more.

### Trust tier disclosure (`erc8262-testnet-v2`)

Oracle `0x88CC9cd6C5df1E83f1629052d4E6610E9A4D4a18` and Verifier router
`0x00c098BF41A6772a9F86D90c739015041E95AEeC` on both chains
([`84532.json`](https://github.com/xochi-fi/ERC-8262/blob/7ed3407/deployments/84532.json),
[`11155111.json`](https://github.com/xochi-fi/ERC-8262/blob/7ed3407/deployments/11155111.json), v2's files at `7ed3407`; the
files on this branch now record v4); providers and signer pubkey
hashes in the table above. The Oracle enforces the policy at submission
(`JurisdictionConfig`).

| Jurisdiction (ID) | Accepted by policy | ERC tier | Refused |
| --- | --- | --- | --- |
| EU (0), UK (2) | 0x01-0x09 | self-, provider- and credential-attested | none |
| US (1), SG (3), UAE (4) | 0x03-0x06, 0x08, 0x09 with M >= 2 | provider- and credential-attested; self-attested only 0x03 | 0x01, 0x02 (`SignedSignalsRequired`), 0x07 (`MultiProviderRequired`), 0x09 with M < 2 (`BelowJurisdictionMinProviders`) |

Self-attested: 0x01-0x03; credential-attested: 0x04; provider-attested:
0x07-0x09. 0x04-0x06 also need a registered root (0x05: none; 0x06: the demo
root `0x0d1b...4192` on v2/84532, and on v4 on both chains the OFAC SDN root
`0x121f...c72c`).
UAE stays compiled in; Xochi's launch scope is EU, UK, US and Singapore. v4
enforces the same policy (the same `JurisdictionConfig`) with the same keys and
provider sets, plus provider 4 (0x04 only). Since 2026-12-08 0x06 on v4 is
live against the OFAC SDN root ([v4: OFAC sanctions root](#v4-ofac-sanctions-root));
the made-up demo root (`config/sanctions-demo-testnet.json`) is revoked there.
0x06 on v4 shows only that the submitter is not one of the EVM-format
addresses on OFAC's SDN list at the operator's last refresh. It does not cover
TRON or other non-EVM addresses, counterparties, funds received or non-OFAC
lists, and its root is trusted on publish: the testnet operator (REGISTRAR)
registers it and the Oracle cannot check it against OFAC. This section moves to
v4 at the staging cutover.

On the testnet all registered signer keys sit on one host under one operator
(Xochi, on axol-io infrastructure), so it has one attestor: an M >= 2 proof
shows M registry entries signed, not independent parties. Mainnet signers run on
separate hosts. No Timelock: the REGISTRAR or owner can register a signer key or
provider set at once, so those keys are part of the attestor. Providers 1 and
4's publishers and credential signers run on the same host under the same
operator, so 0x04 credentials are the same single attestor. Provider 4 issues
proof-of-personhood credentials, not KYC (see [v4: provider
4](#v4-provider-4-2026-12-08)).

v4 accepts a provider-signed bundle (0x07, 0x08, 0x09) more than once until its signed timestamp + `MAX_PROOF_AGE` (1 h): each proof of it is a new replay key, so a re-proof can refill a slot the GUARDIAN invalidated or back another settlement leg ([#75](https://github.com/xochi-fi/ERC-8262/issues/75), fix planned for audit-candidate-2); to cut a signer off, revoke its key as well.

### Funding and key use (v1)

- **GUARDIAN and CONFIG are unfunded.** Neither has sent a transaction or holds
  ETH on either chain (nonce 0), so GUARDIAN cannot `pause` until someone funds
  it. For an incident, send it gas from a funded wallet (the operator's faucet
  wallet, not the deployer), then act, e.g.

  ```bash
  cast send "$GUARDIAN_ADDRESS" --value 0.001ether --rpc-url <rpc> --account <funded-wallet>
  cast send <oracle> "pause()" --rpc-url <rpc> --account guardian
  ```

  `pause()` estimates at about 50k gas on each contract on Base Sepolia and
  about 132k on Sepolia (state gas). Check with
  `cast estimate --from "$GUARDIAN_ADDRESS" <contract> "pause()"`, and remember
  that funding covers `gasLimit x maxFeePerGas`. Fund CONFIG the same way
  before `updateProviderConfig`, `updateAttestationTTL` or `proposeVerifier`. If the
  deployment must be pausable without that delay, fund GUARDIAN ahead of time.
- **The deployer sent two transactions per chain after Deploy**, both plain
  transfers that forwarded gas: 0.0003 ETH to the REGISTRAR and 0.0001 ETH to
  provider 1's publisher (Base Sepolia deployer nonces 35-36, Sepolia 36-37).
  The owner funded only the deployer, so it paid for the registrar's Bootstrap and
  the first root publication. It called no owner function after Deploy, and has
  stayed unused since. Next time, fund role holders directly so the deployer
  goes cold right after Deploy.

### Provider keys

Each provider ID in the chain config needs three values in env:

| Env                              | What                                                                                              | Source                                             |
| -------------------------------- | ------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| `PROVIDER_<id>_PUBLISHER`        | EOA that broadcasts `publishCredentialRoot`                                                       | provider's publisher wallet                        |
| `PROVIDER_<id>_CREDENTIAL_SIGNER`| address of the key that signs `CredentialRootPublication` (EIP-712)                               | `signer` from the provider daemon's `/sign-credential-root` |
| `PROVIDER_<id>_SIGNER_PUBKEY_HASH`| `signer_pubkey_hash` for signed signals (0x07 / 0x08 / 0x09)                                     | provider daemon `GET /pubkey-hash`                 |

Bootstrap refuses a publisher equal to its credential signer, any key shared
between two providers, any provider key that is also a role holder, and a
signer pubkey hash already registered to another provider. The publisher alone
cannot mint a root: the Oracle verifies the signer's EIP-712 signature (audit
C-1). The three test providers on both testnets are IDs `1`, `2` and `3`, the
provider expansion of the initial config.

## Run order (per chain)

`<rpc>` is `base_sepolia` or `sepolia` (aliases in `foundry.toml`). Load the env
first (`set -a; source .env; set +a`).

1. **Preflight.**
   - `make test` and `forge build --sizes` pass on the commit you deploy.
   - `make deploy-dry-run` with the real role env exported: it runs Deploy,
     Bootstrap (with throwaway provider keys) and a dev-signed credential root
     against forks of both chains and prints every address. CREATE2 makes the
     Router, Oracle, verifier and (where deployed) SettlementRegistry addresses equal to the real
     ones when `DEPLOYER_ADDRESS` and the salt match, so the preview in
     `deployments/dry-run/<chainId>.json` is the deployment to expect. Start each
     provider daemon with `SIGNER_CHAIN_ID` and that predicted
     `SIGNER_ORACLE_ADDRESS`. The prediction changes with any Oracle bytecode
     change (for example ERC-8262#43) as well as with the deployer and salt, so
     re-run the dry run on the exact commit you deploy before pinning daemons.
     For reference, with the dry run's built-in dev roles (no role env set) and
     salt `erc8262-testnet-v1`, the Oracle predicts at
     `0xD70b6e1CB23A9A91f5A1fC287b148bb3Ebf4DC9e` on both chains at the #42 head
     stacked on #43; the real address differs because `DEPLOYER_ADDRESS` does.
   - Fund the deployer (the dry run prints the estimate: about 100M gas, mostly
     the nine 24 KB verifiers), the registrar and each publisher.
   - **Ethereum Sepolia charges EIP-8037 state gas (Glamsterdam, live on Sepolia
     since 2026-10-06); forge 1.5.1 simulates pre-fork gas.** Its gas limits for
     contract creation are therefore about 5x too low on Sepolia, and the first
     CREATE2 runs out of gas. Measured for v1: a 24 KB verifier used 38.0M gas
     on-chain against a 7.39M forge limit (5.1x), a `ZKTranscriptLib` 9.45M
     against 1.86M (5.1x), the Oracle 4.8x, Bootstrap's registry writes 2.6x.
     Pass `--gas-estimate-multiplier 800` to every broadcast on `sepolia`
     (Deploy, Bootstrap, PublishCredentialRoot; `scripts/publish-credential-root.sh`
     does it for you). Re-check this on each forge upgrade and drop the flag once
     forge simulates the fork: `cast estimate` the first Deploy transaction
     against the Sepolia RPC and compare it with forge's limit.
   - **Funding must cover every transaction's gas limit times its `maxFeePerGas`,
     not the gas actually used.** The node checks `gasLimit x maxFeePerGas`
     against the balance before it accepts each transaction, and forge refuses to
     start when the sum exceeds the balance. With the multiplier, v1 Deploy on
     Sepolia carried about 612M gas of limits; forge required 0.0030 ETH at
     0.0049 gwei while only 0.0020 ETH was spent, and at 1 gwei it would require
     about 0.61 ETH. The dry run's Sepolia figure ignores both effects. Base
     Sepolia matches forge's estimates and needs no multiplier.

2. **Deploy** (deployer):

   ```bash
   forge script script/Deploy.s.sol --rpc-url <rpc> --account deployer \
     --sender "$DEPLOYER_ADDRESS" --broadcast --verify
   ```

   `--verify` uses the `[etherscan]` entry for the chain (Basescan for 84532,
   Etherscan for 11155111; one Etherscan API v2 key covers both). If
   verification fails partway, re-run with `--resume --verify`. Deploy refuses
   to broadcast from a working tree that differs from `HEAD` (`broadcast/` and
   `deployments/` excepted), so the recorded commit is the deployed code.

   Then record the addresses. This sends nothing; it refuses unless every
   contract has code at its CREATE2 address and the wiring holds on-chain, so a
   partial broadcast (out of funds, dropped RPC) never yields an address file:

   ```bash
   forge script script/RecordDeployment.s.sol --rpc-url <rpc>
   ```

   Then verify the source on Sourcify and Blockscout, where wallets (Ambire, for
   one) read it; `--verify` above covers only Etherscan / Basescan. From main:

   ```bash
   make verify-deployment CHAIN=<chainId> DEPLOY_ROOT=<checkout of the deployed commit>
   ```

   It proves the build is the deployed code, submits only what does not match
   yet, and fails until every contract and library is verified as itself, wired
   and owned as the address file says (`eth_call`), and built as
   `build-manifest.json` records at `gitCommit`. A `Timelock` of zero is caught
   hiding only a Timelock built at `gitCommit`, not one from another build. Re-run
   it until it passes. CI's `Explorer verification` re-checks every address file
   on each PR that changes one, and weekly.

   Provider 4 is recorded in this document, not in the address file.

   v1 on Sepolia: the first Deploy attempt mined only its first transaction,
   `0x670cac3347483a44bbf804d54a2842af009d856fc8cee0c3d17d7c56392eb4a0`
   (deployer nonce 0, status 0, out of gas under EIP-8037, no state change);
   forge never sent the other 34. That run file is not committed, so every hash
   under `broadcast/` is a mined transaction; the rerun is
   `broadcast/Deploy.s.sol/11155111/run-latest.json` (nonces 1-35).

3. **Bootstrap** (registrar):

   ```bash
   forge script script/Bootstrap.s.sol --rpc-url <rpc> --account registrar \
     --sender "$REGISTRAR_ADDRESS" --broadcast
   ```

   Reads the Oracle address from `deployments/<chainId>.json` (override with
   `ORACLE_ADDRESS`). Besides the provider keys, thresholds and roots, it binds
   each `providerSetHashes` entry of the chain config to `initialConfigHash`
   (provider 1's single-provider set and the config's canonical {1, 2, 3} set,
   which 0x09 proofs carry; see `deployments/README.md`)
   (`registerProviderSetHash`); until then the Oracle refuses every proof that
   carries a `provider_set_hash` (0x01, 0x02, 0x07, 0x08, 0x09) with
   `InvalidProviderSetHash`. Then run `RecordDeployment.s.sol` again to fill
   `providers` and `providerConfig.providerSetHashes` in the address file.
   Provider 4 is recorded in this document, not in the address file.

   **Bootstrap writes only to a fresh Oracle.** The Oracle keeps no record of
   revocations: a revoked signer hash, provider set or threshold, or a cleared
   publisher, reads exactly like one never registered. So once any configured provider has
   a publisher, credential signer or signer hash, Bootstrap only reconciles: it
   checks every value against env and refuses anything missing (possibly
   revoked) or different (possibly rotated), without writing. A re-run can never
   restore a revoked key or undo a rotation. Update `.env` after a rotation so
   the reconcile passes. To finish a first run that stopped partway, set
   `BOOTSTRAP_RESUME=true`: it registers what is missing but still refuses any
   difference, and is refused once the address file records the providers. Add
   a root, threshold or provider set later with the REGISTRAR's
   `registerMerkleRoot` / `registerReportingThreshold` /
   `registerProviderSetHash` directly. Bootstrap never touches provider
   configs.

   Every registry value the scripts take (config hash, signer pubkey hashes,
   merkle and credential roots, thresholds) must be a BN254 field element
   (`< r`), as the circuits expose them; anything else is refused, because the
   Oracle rejects non-canonical public inputs and no proof could ever match it.

4. **Publish a credential root** (one provider's publisher, signed by that
   provider's credential signer):

   ```bash
   export PROVIDER_ID=1 CREDENTIAL_ROOT=0x... CREDENTIAL_CID=bafy...
   export CREDENTIAL_NOT_BEFORE=$(date +%s) CREDENTIAL_NOT_AFTER=$(( $(date +%s) + 3600 ))
   # a) print the digest and the daemon request body (no broadcast)
   forge script script/PublishCredentialRoot.s.sol --rpc-url <rpc>
   # b) the provider operator POSTs that body to the daemon's /sign-credential-root
   #    (HSM-backed DigestSigner, xochi-fi/xochi-sdk#38) and returns `signature`
   export CREDENTIAL_SIGNATURE=0x...
   # c) verify the signature against the registered signer, then broadcast
   forge script script/PublishCredentialRoot.s.sol --rpc-url <rpc> \
     --account provider1-publisher --sender "$PROVIDER_1_PUBLISHER" --broadcast
   ```

   The window `[CREDENTIAL_NOT_BEFORE, CREDENTIAL_NOT_AFTER]` must contain the
   publish block, and the daemon caps its length
   (`SIGNER_CREDENTIAL_ROOT_MAX_VALIDITY_SECONDS`). Check it is readable:

   ```bash
   cast call <oracle> "isValidCredentialRoot(bytes32)(bool)" "$CREDENTIAL_ROOT" --rpc-url <rpc>
   ```

   A published root stays valid for `CREDENTIAL_ROOT_TTL` (48 hours).

5. **Publish the addresses.** Run `RecordDeployment.s.sol` once more if anything
   changed, then commit `deployments/<chainId>.json` and the
   `broadcast/{Deploy,Bootstrap,PublishCredentialRoot}.s.sol/<chainId>/`
   artifacts (dry runs stay ignored). `@xochi/sdk` and Xochi staging read the
   address file; its schema is in `deployments/README.md`.
   Provider 4 is recorded in this document, not in the address file.

Repeat 2-5 for the other chain. The two deployments are independent: each
Oracle binds its own `block.chainid` and address into signed proofs, so a
provider daemon is pinned to one of them.

## Ownership handoff (`useTimelock: true`)

Deploy grants `GUARDIAN_ROLE` on both contracts to `GUARDIAN_ADDRESS`
(required); under the timelock, owner `pause`/`pauseProofType`/`denyProvider`
wait 24 hours, so the guardian is the only instant path. Deploy then initiates
`Ownable2Step.transferOwnership(timelock)` for both the verifier and oracle. To
complete the handoff, the proposer multisig must drive each `acceptOwnership()`
call through the timelock itself (no shortcut exists -- the permissive
`acceptOwnership(address)` was removed in audit fix F-5):

```text
timelock.schedule(target, 0, abi.encodeWithSignature("acceptOwnership()"), salt)
# wait 24h (HIGH-tier delay)
timelock.execute(target, 0, abi.encodeWithSignature("acceptOwnership()"), salt)
```

Both schedules must be issued and executed within Ownable2Step's 48-hour
acceptance window -- effectively a 24-hour scheduling window once the HIGH-tier
delay is subtracted. Miss it and the deploy must be re-run.

`script/Bootstrap.s.sol` needs only `REGISTRAR_ROLE`, so it runs from the
registrar key before or after the timelock accepts ownership; owner-only
operations (`grantRole`, `revokeRole`) go through `Timelock.schedule(...)` and
`execute(...)` once the timelock owns the contracts.

## Credential roots: refresh and the test issuer

A root is valid for `CREDENTIAL_ROOT_TTL` (48 h) from the block that published
it, and the Oracle refuses to publish the same root twice
(`CredentialRootAlreadyPublished`). Roots therefore rotate, so they are not in
`deployments/<chainId>.json`; the `CredentialRootPublished` events are the record.
List them, newest last, with:

```bash
cast logs --from-block <deploy block> --address <oracle> \
  "CredentialRootPublished(uint256 indexed,bytes32 indexed,string,uint256)" <providerId as topic> --rpc-url <rpc>
```

v1 published one placeholder root for provider 1 on both chains,
`0x101d944861a66c4f75075001e586dddd4eb1e91a5f2eb0683c47c430618b186d`
(cid `erc8262-testnet-v1:provider-1:placeholder`). It has no credentials tree
behind it, so it shows publication works but supports no ATTESTATION proof. It
expires at 2026-12-07 16:35 UTC (unix 1796661341 on Base Sepolia, 1796661324
on Sepolia).

### Test issuer (provider 1)

Provider 1 is the test issuer on both testnets. Since 2026-12-06 it is hosted:
its credential signer is a SoftHSM key behind one `@xochi/provider` daemon per
chain, and its publisher is a Foundry keystore on the same host (addresses in
the table above). The hosted issuer service at `https://issuer-stg.xochi.fi` issues
credentials to holders on request. A credential is a leaf in a depth-20
Pedersen tree that the attestation circuit checks (`circuits/attestation`).
`scripts/credential-tree.ts` builds that tree. `test/sdk/credential-tree.test.ts`
pins it to the circuit: it reproduces the attestation fixture root and executes
its witnesses in the compiled circuit.

1. **Issuance file.** Copy `deployments/credential-issuers/test-issuer.example.json`
   next to the custody keys (outside the repo) and list one entry per holder:
   `submitter` (the address that will submit the proof, e.g. the staging
   widget's test wallet), `credentialType` (1 KYC basic, 4 institutional),
   `credentialAttribute` and `expiryTimestamp`.
2. **Build the tree for a new epoch.** The epoch is any integer not used before
   for this provider (use the current unix time). It fills a reserved leaf at
   index 2^20 - 1, so the same credentials give a new root each refresh:

   ```bash
   node scripts/credential-tree.ts <issuance.json> "$(date +%s)" <tree.json>
   ```

   `tree.json` (mode 0600) holds `root`, `cid`
   (`erc8262-test-issuer:v1:provider-1:epoch-<n>`) and, per credential, the
   private witness (`credentialAttribute`, `expiryTimestamp`, `index`,
   `merklePath`).
3. **Sign and publish on each chain**, with one daemon per chain, pinned to that
   chain's Oracle (`SIGNER_CHAIN_ID`, `SIGNER_ORACLE_ADDRESS`, its own
   `SIGNER_CREDENTIAL_ROOT_LEDGER_DIR`; the PKCS#11 settings are those of
   "Provider keys" above, and the daemon README in xochi-sdk covers the rest):

   ```bash
   export PROVIDER_ID=1 CREDENTIAL_ROOT=$(jq -r .root tree.json) CREDENTIAL_CID=$(jq -r .cid tree.json)
   export PUBLISHER_KEYSTORE=<provider1-publisher keystore> PUBLISHER_PASSWORD_FILE=<its password file>
   export SIGNER_DAEMON_URL=http://127.0.0.1:<port> SIGNER_ROOT_API_KEY_FILE=<root API key file>
   scripts/publish-credential-root.sh base_sepolia            # then sepolia, against its own daemon
   ```

   The script checks the publisher keystore and on-chain publisher, refuses a
   root that is already published, has the daemon sign, and requires the
   returned digest and signer to match the on-chain credential signer. It then
   broadcasts (adding the Sepolia gas multiplier) and prints the tx hash and
   expiry. `--check` stops before the broadcast. One tree can be published on
   both chains: each Oracle keeps its own registry. The run files this writes
   under `broadcast/PublishCredentialRoot.s.sol/` need not be committed; the
   events are the record.
4. **Hand out witnesses.** Each holder gets its own `tree.json` entry plus
   `root` and feeds them to `@xochi/sdk`'s `ERC8262Prover.proveAttestation`
   (inputs as in `buildAttestationInputs`). Xochi staging gets the entry for the widget's test
   wallet after every refresh. The path changes every epoch, and a path only
   proves against the root of its own epoch.

**Who refreshes, and when.** The hosted issuer does. A systemd timer
(`erc8262-issuer-refresh.timer`, 03:00 and 15:00 UTC) builds a
new epoch tree from the operator holders plus every holder the issuer service
has issued, has each chain's daemon sign, and publishes with this script; an
hourly check alerts (SigNoz, `ERC8262Issuer*` rules) when a root has under 12 h
left, a daemon is unhealthy or the publisher runs low. A root lives 48 h, so a
twice-daily refresh keeps the newest root at least 36 h from expiry. Operations,
a manual refresh, adding a holder and key rotation are in axol-io/ansible-riddler `docs/runbook-erc8262-issuer.md`. The steps above
remain the procedure for a provider run elsewhere, and the record of how the
hosted job works. To withdraw a root early, the owner or the publisher calls
`revokeCredentialRoot(root)`.

## Dev-only fallback: raw credential-signer key

Until the HSM-backed `DigestSigner` (xochi-fi/xochi-sdk#38) is running, a
credential root can be signed with a raw key:

```bash
CREDENTIAL_SIGNER_DEV_KEY=0x... forge script script/PublishCredentialRoot.s.sol \
  --rpc-url <rpc> --account provider1-publisher --sender "$PROVIDER_1_PUBLISHER" --broadcast
```

The script uses it only when `CREDENTIAL_SIGNATURE` is unset, logs a warning,
and runs only on an allowlist of test chains (`84532`, `11155111`, `31337`);
every other chain, any mainnet included, is refused. The key must be the one registered as
`PROVIDER_<id>_CREDENTIAL_SIGNER`, so using it means that provider's
registered signer is a raw key: treat such a provider as development-only, do
not let `@xochi/sdk` or staging rely on its roots, and rotate it with
`setCredentialSigner` (REGISTRAR) once the HSM signer exists, then update
`PROVIDER_<id>_CREDENTIAL_SIGNER` in `.env` (Bootstrap refuses to undo the
rotation, so a stale `.env` fails its reconcile instead of restoring the dev key). The same applies
to the xochi-sdk raw-key loaders (`PrivateKeyLoader`, `loadLocalSigner`), which
xochi-sdk documents as development-only. `make deploy-dry-run` always uses
throwaway dev keys and cannot broadcast.

## Rotating the provider config

A new config (`updateProviderConfig`, CONFIG) starts with no provider sets bound.
Every proof that carries `provider_set_hash` (0x01, 0x02, 0x07, 0x08, 0x09)
under it reverts `InvalidProviderSetHash` until the REGISTRAR binds its sets,
and `registerProviderSetHash` refuses a config that is not yet valid. So the
REGISTRAR step always follows CONFIG's.

1. **CONFIG** rotates. The expansion must list every provider whose keys sign
   0x07 / 0x08 / 0x09 under the new config: a signer outside it reverts
   `SignerProviderNotInConfig`.

   ```bash
   cast send "$ORACLE" "updateProviderConfig(bytes32,string,uint256[])" \
     "$NEW_CONFIG_HASH" "$METADATA_URI" "[1,2,3]" --account config
   ```

2. **Compute the sets.** `H_provider_set(provider_ids, weights)` over the
   new config's weights. Always include the config's canonical set
   (`provider_ids` = the expansion in order, padded to 8), which every 0x09
   proof carries, plus each single-provider witness that 0x01, 0x02, 0x07
   and 0x08 provers use. `circuits/shared/src/providers.nr` has the vectors
   for the testnet config; add a test vector for the new one the same way.

3. **REGISTRAR** binds them (checks everything before broadcasting, skips sets
   already bound, refuses a revoked one):

   ```bash
   CONFIG_HASH="$NEW_CONFIG_HASH" \
   PROVIDER_SETS="provider-1-single=0x...,providers-1-2-3-canonical=0x..." \
   forge script script/RegisterProviderSets.s.sol --rpc-url <rpc> --account registrar \
     --sender "$REGISTRAR_ADDRESS" --broadcast
   ```

   Behind the Timelock this is a 24 h (HIGH) operation, while the rotation
   itself is 6 h (LOW). Schedule `registerProviderSetHash` as soon as the
   rotation executes, or expect up to 24 h in which the new config accepts no
   provider-set-carrying proof. Proofs under the previous config keep working
   meanwhile, since it stays valid until revoked.

4. Update `providerSetHashes` in `deployments/config/<chainId>.json` and
   re-run `RecordDeployment.s.sol` so consumers see the new sets.
   Provider 4 is recorded in this document, not in the address file.

Revoking a set (`revokeProviderSetHash`) is permanent: the pair can never be
registered again, and a mistaken revocation rolls forward with a new config.
It blocks new submissions only. Attestations already issued under the set stay
live until they expire unless the GUARDIAN calls `invalidateAttestation` on
each (each attestation records its `providerSetHash`). If a config is evicted
from the 256-entry history and later re-registered, its old bindings do not
come back (they are scoped to a per-config generation), but its revocations
still hold.

## Redeploying

A public-input layout change or an Oracle code change needs a fresh deployment.
Bump `deploySalt` in both configs, re-run 1-5, and bump consumers to the new
`deployments/<chainId>.json`. The salt bump is not optional: the verifier
router's bytecode is unchanged, so under the old salt its CREATE2 address is
already taken.

The Oracle links the external library `OracleValidation` (its per-proof-type input
validators), as each generated verifier links `RelationsLib` and `ZKTranscriptLib`.
Deploy needs no extra step: forge deploys every linked library through the
deterministic CREATE2 deployer under `create2_library_salt` (pinned to zero in
`foundry.toml`, independent of `deploySalt`) unless code is already at that
address, and links the Oracle's initcode to it. The library address therefore
depends only on its bytecode (its sources are the library, `IERC8262OracleErrors`,
`ProofTypes` and `JurisdictionConfig`, not the Oracle), and the Oracle's CREATE2
address covers it. `Deploy` logs the library address. Inside any script's
simulation forge deploys a missing library first, so a local code check there is
always true; `RecordDeployment` therefore reads the library's code from the RPC
(`eth_getCode`) and requires it to equal this build's, as well as code at the
Oracle's predicted address (whose initcode embeds the library address). The
address file does not list libraries. Verify the library's source like the
verifier libraries.

### A public-input layout change requires a full redeploy

`ProofTypes.expectedPublicInputCount` is an `internal` library function inlined
into both the Oracle and the Verifier router, so the per-type arity is fixed at
deploy time. Nothing on-chain checks a verifier's public-input count:
`setVerifierInitial` and `proposeVerifier` check code presence, codehash and
revocation only, so a verifier for a circuit with a different count is accepted
and, once executed, makes every submission of that type revert
`PublicInputsLengthWrong()` until another timelocked swap. Operators must not
propose such a verifier; run
`VERIFIER_CANDIDATE=<address> PROOF_TYPE=<id> VERIFIER_ROUTER=<router> forge script script/CheckVerifierArity.s.sol --rpc-url $RPC_URL`
from the deployed commit first. It refuses a candidate whose count differs from
the checkout's `ProofTypes`, a router whose live verifier for the type disagrees
with that count (a checkout that is not the deployed commit), a `PROOF_TYPE`
outside 0x01-0x09, and any verifier that accepts an all-zero proof or does not
answer the probes exactly as a bb-generated verifier does.

A regenerated verifier with a different count (for example RISK_SCORE 8 -> 9
and PATTERN 7 -> 8 in ERC-8262#33) needs a new Oracle, Verifier router and
SettlementRegistry (if deployed). A SettlementRegistry also needs an Oracle and router
from the same commit: its constructor reads both `resumeCount`s, the Oracle's
`invalidationCount` and the router's `revocationCount`, and reverts against an older pair
(such as v4's). The old Oracle's attestations, ratchets and registries do
not carry over: re-run `Bootstrap.s.sol`, point consumers at the new addresses,
and have subjects re-attest. The SDK version that proves the new layout ships in
lockstep (`@xochi/sdk` `PUBLIC_INPUT_COUNTS`).

### v2: provider-set binding and the single-provider floor (2026-12-06)

ERC-8262#47 bound `provider_set_hash` to a REGISTRAR-managed registry and made
the Oracle refuse single-provider COMPLIANCE / COMPLIANCE_SIGNED where the
jurisdiction's multi-provider floor is above 1 (US, SG, UAE). Both changed
Oracle bytecode, so `erc8262-testnet-v1` was redeployed as `erc8262-testnet-v2`
(schema-2 address files) at commit `23f7b98`, the #47 head with only the salt
bumped. Every 0x07-0x09 proof binds `oracle_address`, so attestations,
credential roots, signer and provider registrations did not carry over: v2
Bootstrap registered the hosted keys and both provider sets; the test
issuer publishes its credential roots on v2 from then on.

| Chain | Deploy blocks | Bootstrap blocks |
| ----- | ------------- | ---------------- |
| Base Sepolia (84532) | 68373465-68373559 (26 tx) | 68374877-68374916 (12 tx) |
| Sepolia (11155111) | 12285013-12285040 (26 tx) | 12285057-12285069 (12 tx) |

All 12 contracts are verified on Basescan and Etherscan. The consumers that
pinned v1 (xochi-sdk deployments, ABIs and typed errors, the issuer and every
provider daemon's `SIGNER_ORACLE_ADDRESS` in axol-io/ansible-riddler, Xochi
staging `ORACLE_ADDRESS`) move to the v2 address in their own repos.

### v4: audit-candidate-1 (9e62ca8) (2026-12-07)

`erc8262-testnet-v4` is the deploy of the `audit-candidate-1` tag (`9e62ca8`,
main after #64; `.xochi-sdk-ref` `527ca690`, moved to `152b2dd` (`@xochi/sdk`
0.9.0) in #67), salt `erc8262-testnet-v4` set
through `DEPLOY_SALT` (the configs still name v2's salt; `deployments/config/`
was frozen at the tag, so v4 used `DEPLOY_SALT`). `gitCommit` in both address
files is `9e62ca8`. v3
(`0x1407215092f588e64fE67Fa9a3a067419fa3DD8D`, from `09eed14`, before #54) was
superseded before it was recorded on main and stays deployed, unused.

Main may differ from v4. Run v4 scripts (`RecordDeployment`, `Bootstrap`,
`RegisterProviderSets`, `PublishCredentialRoot`, `CheckVerifierArity`) from a
checkout of `9e62ca8` (tag `audit-candidate-1`), and build v4 images and run v4
qualification with xochi-sdk `e9602cab` (`QUAL_XOCHI_SDK_COMMIT`; `152b2dd`
before 2026-12-14), not a later main `.xochi-sdk-ref`
([freeze-plan](audit/freeze-plan.md#testnet-v4-after-the-lift)).

Known deviation: v4 routers predate #98. `isVersionRevoked` and
`verifyProofAtVersion` ignore address-level revocation; check
`isVerifierRevoked(pt, getVerifierAtVersion(pt, v))`. They also accept revoking a
version whose address is already revoked (a second event and `revocationCount` bump).

| Chain | Deploy blocks | Bootstrap blocks |
| ----- | ------------- | ---------------- |
| Base Sepolia (84532) | 68796619-68796719 (26 tx) | 68796938-68796978 (13 tx) |
| Sepolia (11155111) | 12291406-12291435 (26 tx) | 12291438-12291452 (13 tx) |

All transactions have status 1. Bootstrap (REGISTRAR) set providers 1-3's
publishers, credential signers and hosted signer pubkey hashes (table above),
bound `provider-1-single` (`0x14b6...94b2`) and the canonical 0x09 set
`0x1e31...6f5b` to config `0x1857...8405`, registered reporting threshold
10000, and registered the demo sanctions root `0x0d1b...4192`
(`config/sanctions-demo-testnet.json`) for NON_MEMBERSHIP through
`NON_MEMBERSHIP_ROOTS` on both chains (84532
`0x3d87382f581557a8a454bbbd4097dc84186d899c4f6e400542dadf4cb137abf6`, 11155111
`0x88b02d37f7cc00d6b0b79daa88736ef19d86ead018bab297fc9e9c75f1c52797`).
Jurisdiction policy is compiled in (`JurisdictionConfig`) and needs no
transaction.

Addresses, the same on both chains (CREATE2):

| Contract | Address |
| -------- | ------- |
| ERC8262Oracle | `0x8d4C0fE05503Fb2e693bC315fe617BB675A10557` |
| ERC8262Verifier (router) | `0xeD7Af3a201343feC15DBca96D974C8c5DC41ACD0` |
| SettlementRegistry | `0x215A7AF6423689fF08975c9Be1A6a87BE07c34e8` |
| Timelock | none (`useTimelock: false`) |
| COMPLIANCE verifier | `0x1D253484c6F012bF5998cA2c4E164E0a5c4B5F17` |
| RISK_SCORE verifier | `0x04275178Cf3139Be34339c05Ee91c399FAC9c263` |
| PATTERN verifier | `0x96E1D90539879f1d2A6dBAcEb96079D13555FADe` |
| ATTESTATION verifier | `0x55a02eeF081d8C05e902f305a99f65EDeB387Ae7` |
| MEMBERSHIP verifier | `0x8c66305BDcBa58dcCDcF419D9183288261dFAc4E` |
| NON_MEMBERSHIP verifier | `0xC90ecDa7bdFE7EC0E73091F2b31AfC1B5680B652` |
| COMPLIANCE_SIGNED verifier | `0x75242EfccE996b892A12c4b65E2bB56F06FfA3a1` |
| RISK_SCORE_SIGNED verifier | `0x2bB1a93489d25b7a5Ca97F5B1b87a8285a25E9fD` |
| COMPLIANCE_MULTI_SIGNED verifier | `0xFDE56D43B26f87EBA76989d00d7002AACA770789` |

Each generated verifier links a `RelationsLib` and a `ZKTranscriptLib`:

| Verifier source | RelationsLib | ZKTranscriptLib |
| --------------- | ------------ | --------------- |
| `compliance_verifier.sol` | `0xd2348a41a61f1ad1b0e5af96fbc24ced239a6e30` | `0x93abc015c3fcef0ee6902d1fff0dfabbb6ea8de5` |
| `risk_score_verifier.sol` | `0xa976428a47f7635b878da8632455a0c6f243171b` | `0xa105df26979e50d6d953620ddff21de3057475c4` |
| `pattern_verifier.sol` | `0x7d699d6db743837edae7011d5f5971404c2b7035` | `0xdf5d970b1e1a52e82be2b8895a0545e3d402a36c` |
| `attestation_verifier.sol` | `0x36654d99d78f76e88cb9ddd52cec389deef9b822` | `0x5f68b5be6d9918e177fcccb36610b7af8d5b7010` |
| `membership_verifier.sol` | `0x11214d7d81df88d4d377f4db8d07f3faba0ffce4` | `0x3e370439ff1ea90664d74550166c7cddc65ea3aa` |
| `non_membership_verifier.sol` | `0x6e57792e5fbcea48d90ec5288892be8cee858a74` | `0x19167ad3717aa32559b0d107228b68fa5379e72d` |
| `compliance_signed_verifier.sol` | `0x5897595ea1494069986158d292219cf2d638d891` | `0x66b71a20e402fedb54cbb24bc4ee75da3fdd7549` |
| `risk_score_signed_verifier.sol` | `0xd8fec184e80e325df94c9c3c6bd635ac8d700000` | `0xaa7dd556578350c022e24a14de135751a52555db` |
| `compliance_multi_signed_verifier.sol` | `0xea86ae8f4730c0d4c299882a3039df0e45dc5f47` | `0xad863cd9eca23d9968a3e87231e55677e904cfed` |

Forge deploys linked libraries through the deterministic CREATE2 deployer with
a salt independent of `deploySalt`, so these are the libraries v3's Deploy
created (same bytecode). v4's Deploy found them in place and sent 26
transactions per chain, not v3's 44.

Verification: the deployed runtime code of all 30 (12 contracts and 18
libraries) on each chain matches a local `forge build` of `9e62ca8`
(immutables and library self-addresses masked). On Basescan and Etherscan
(Etherscan API v2 `getsourcecode`, `chainid` 84532 and 11155111; solc `0.8.28`,
optimizer runs 50), 29 of the 30 on each chain are exact matches and the router
`0xeD7Af3a2...ACD0` is a "Similar Match" to the v3 router `0xaE468e2a...42ed7`
(its runtime code and constructor argument are identical, so the explorers
matched it on sight). `forge script --verify` therefore reported "All (12)
contracts were verified!" while skipping the router, and a direct
`verifysourcecode` submission of the router's standard JSON input on both chains
(GUIDs `qumfmd69...g2ga` on 84532, `agwyx5vz...7wiq` on 11155111) was answered
"Already Verified". The libraries are exact matches from v3. For example
[Basescan](https://sepolia.basescan.org/address/0x8d4C0fE05503Fb2e693bC315fe617BB675A10557#code)
and [Etherscan](https://sepolia.etherscan.io/address/0x8d4C0fE05503Fb2e693bC315fe617BB675A10557#code)
for the Oracle.

Sourcify and Blockscout (2026-12-13, `scripts/verify-deployment.py` from a
checkout of `9e62ca8` with main's address files): all 30 on each chain are exact
matches on Sourcify and fully verified on Blockscout, where before most had only
partial or foreign matches. `make check-verified` re-checks them.

Qualification on v4, both chains: 0x04 18/18 each
([`qualification/28-v4.md`](qualification/28-v4.md)), 0x07 and 2-of-3 0x09
66/66 each ([`qualification/29-v4.md`](qualification/29-v4.md)).

Consumers stay on v2 until the staging cutover: xochi-sdk publishes v2 until
its v4 release merges (xochi-fi/xochi-sdk#365), and the staging issuers, signer
daemons (`SIGNER_ORACLE_ADDRESS`), API and widget move after that.

#### v4: provider 4 (2026-12-08)

Provider 4: the testnet operator's proof-of-personhood issuer. It issues a 0x04
credential (credential_type 1, which on-chain reads as KYC basic; private
attribute XOCHI_WORLD_ORB) to a wallet that presented a World ID Orb proof
(staging environment: simulator identities). It attests uniqueness of a person
per action, not identity, KYC or sanctions status. Its credential signer and
publisher run under the same operator as providers 1-3, so its 0x04 credentials
are the same single attestor. Integrators who need KYC rather than personhood
must filter 0x04 on `provider_id`. The address files list config providers only:
provider 4 is outside the provider config (`providerIds` stays [1, 2, 3], config
`0x1857...8405`), so it is recorded here and not in `deployments/<chainId>.json`
(consumers parsing the address file refuse a provider outside `providerIds`). It
joins no provider set.

Like providers 1-3, provider 4's credential signer is a SoftHSM-held key behind
a hosted `@xochi/provider` signer daemon; its publisher is a Foundry encrypted
keystore. Its issuer is built from a recorded xochi-sdk main commit: issuer
build: xochi-sdk <commit> (recorded at go-live), outside the audit pin
(`.xochi-sdk-ref`). It has no signals key: the one registered with it was
revoked (below), and under the current config a provider-4 key could not satisfy
0x07-0x09 anyway (`SignerProviderNotInConfig`).

| Call (REGISTRAR `0xEbF3...9Cd3`) | Base Sepolia (84532) | Sepolia (11155111) |
| ---- | -------------------- | ------------------ |
| `setCredentialSigner(4, 0xeD4d...57A3)` | `0x8696db7d050c18b60567e40ce05ffa585f3b29efd4ee66dbdd66e9c83479ccd4` (block 68849995) | `0x1bba152f8e37ed034e63acc3a7412cac2c6584e681e119b14464e109c7471bc6` (block 12292203) |
| `setProviderPublisher(4, 0x84c0...AFF3)` | `0x4a81ecc0801aac5ebec51d0dcfaeea8db48b0bb0f13532fd9d7a276cfc106a8a` (block 68850002) | `0xc1a08de66a744045bb170ab9ec6c6cfc046ef9abffc57b09fad636cc93aab8c0` (block 12292204) |
| `registerSignerPubkeyHash(0x2ddc...151d, 4)` | `0xccf2a69bfeaebd59934fe02e3c3a0f582f74d0bff2f939cdefdd669f332cca15` (block 68850008) | `0x78c74286d30f9833f7a4eeeeafc0e41251649d4b29552e0f15ec98571c0c7112` (block 12292205) |
| `revokeSignerPubkeyHash(0x2ddc...151d)` | `0x9d5175b29eadc2c78f3bee2a280e1d32e410dadeeec5e7c5e6886ca2e75de3ef` (block 68854121) | `0xaccea765cb1f335111ceb0bd524c930813c658946f24139ce4ffde4f2256edbb` (block 12292270) |

All eight have status 1 and emit `CredentialSignerSet`, `ProviderPublisherSet`,
`SignerPubkeyHashRegistered` and `SignerPubkeyHashRevoked` for provider 4 and
`0x2ddcfcdfaa3da3d2bafd0e0e0e953e9c8600ad2d03a48c3ade18c1908ddd151d`. Read
back on both chains: `getCredentialSigner(4)` =
`0xeD4d3b6F54A35a257306FEF0d0114d8c275A57A3`, `getProviderPublisher(4)` =
`0x84c0aFCccABdeB060FB8528518305554B890AFF3`, and `signerProvider(0x2ddc...151d)`
= 4 after registration and 0 after the revocation.

Providers 1-3's keys and the two recorded provider sets read back unchanged.
Other changes since Bootstrap are the 28/29-v4 qualification runs' credential
roots, attestations and revoked drill entries. Provider-4 signer events before
Sepolia block 12292205 / Base Sepolia block 68850008 are qualification drill
keys (`qualify-quorum.ts` section H registered its throwaway key to provider 4
until it moved to provider 5, which no provider holds).

Off-switch: the GUARDIAN's `denyProvider(4)` has no effect on provider 4, since
denial is checked against a proof's provider config and 0x04 carries none. To
stop it, the REGISTRAR calls `setCredentialSigner(4, 0)` and
`setProviderPublisher(4, 0)`, and the owner calls `revokeCredentialRoot` on its
live roots; an unrevoked root otherwise stays provable for its 48 h TTL.

#### v4: OFAC sanctions root

Registered 2026-12-08 on both chains, refreshed from OFAC's 2026-12-10
publication on 2026-12-14, and refreshed again from the 2026-12-15 publication
on 2026-12-16. The address set and root did not change, so every refresh
rotation sent no transaction. It remains the only live 0x06 root; the demo
root `0x0d1b...4192` is revoked. Transactions, explicit no-sends, frozen heads
and checks are in
[`sanctions-registrations.json`](../deployments/config/sanctions-registrations.json).

[`deployments/config/sanctions-ofac-sdn-2026-12-15-ad1b13b6.json`](../deployments/config/sanctions-ofac-sdn-2026-12-15-ad1b13b6.json)
holds 127 addresses: the 137 SDN entries whose idNumber is an EVM `0x` address,
under any "Digital Currency Address" tag (ETH 124, USDT 8, USDC 2, ETC, ARB and
BSC 1 each), checksummed, deduplicated and sorted. Source: `sdn.xml` published
2026-12-15, sha256 `ad1b13b6...42b5` (ETag and S3 object in the file). The
other 945 digital currency entries (Bitcoin, TRON, Monero, ...) are out, TRON
addresses included even where their 20-byte body is the same key's EVM address:
OFAC lists those for TRON, and lists the `0x` form itself where it means it (one
address here is listed both ways). Root
`0x121fcd229bbc97c8e16f7024c2bafd136d69f8e1758895611b38288e836ec72c` (set_id
`0x4f4641435f53444e`, ASCII "OFAC_SDN"; salt 0; the demo list's tree format).

A proof against it shows only that the submitter is not one of these addresses
as of that `sdn.xml`. It does not screen counterparties, funds received from
listed addresses, unlisted addresses of a sanctioned party, or other lists (UN,
EU, UK OFSI). The root is trusted on publish: the testnet operator's REGISTRAR
registers it (no Timelock on v4) and the Oracle cannot check it against OFAC.
Anyone holding that `sdn.xml` can check it with `node scripts/sanctions-tree.ts
verify <list> <sdn.xml>`, and CI rebuilds every committed list's root from its
addresses. The demo's "sanctioned" wallet `0x30B4...804F` is not on the OFAC
list, so it proves absence after the swap.

`scripts/sanctions-root.sh rotate <rpc> <list>` (REGISTRAR) stops before the
next transaction at any failed check, and a rerun resumes:

1. The list's root rebuilds from its addresses, and `main` serves the file byte
   for byte (`PUBLISHED_BASE`): provers build witnesses only from the published
   list, so a root nobody can fetch must never be the only live one.
2. It reads every live 0x06 root: the roots live at this chain's last recorded
   rotation plus every `MerkleRootRegistered` root since, each read back with
   `isValidMerkleRoot`.
3. Unless it is already live, it registers the root (`MerkleRootRegistered(6,
   root)`, topic0 `0x50675dc0...98679`) and checks that it reads live.
4. Only then does it revoke every other live root (`MerkleRootRevoked(6, old)`,
   topic0 `0xf3e2e228...50e20`), checking that each reads revoked, and then that
   the new root is the only live one.
5. It appends the date, chain, root, list, publish date, sha256, transactions
   and block to
   [`sanctions-registrations.json`](../deployments/config/sanctions-registrations.json),
   which maps each root to its OFAC publication.

`scripts/sanctions-root.sh invalidate <rpc> <list>` (GUARDIAN; `--check` sends
nothing) refuses unless the list's root is the only live root. It then calls
`invalidateAttestation` on every live 0x06 attestation, in jurisdictions 0-4, of
each address the list adds to the one rotated out before it (from the
registrations log; the demo list the first time). It is idempotent.

The 2026-12-14 refresh rebuilt the root from a fresh canonical Treasury
download and matched its sidecar and archived source at sha256
`741826d2ddc3ec608c71eaa76b39031020dfd82808036b88aaff607ade464682`.
The lowercase address-set difference from the 2026-12-08 OFAC list was empty,
so jurisdictions 0 through 4 had no affected subject to scan and GUARDIAN sent
no invalidation transaction on either chain. REGISTRAR and GUARDIAN roles and
fresh root reads passed at frozen heads Base Sepolia 71802122 and Sepolia
12338373; the OFAC root read live and the demo root read revoked on both.

Fail-closed note: for an unchanged root, `invalidate`'s previous-list lookup
excludes the prior same-root registration and falls back to the demo list. On
Base Sepolia the operator stopped PID 14198 before any broadcast when that
fallback began scanning the wrong set; no `AttestationInvalidated` event was
present in blocks 71799650 through 71801650, or in the final 2,000-block read
through frozen head 71802122. The Sepolia invalidation script was not run after
the fallback was identified, and its final 2,000-block event read was also
empty. Until the helper is fixed separately, unchanged-root refreshes must
derive the lowercase difference explicitly and must not scan the demo fallback.

The 2026-12-16 refresh followed that fail-closed rule. Config PR
[#91](https://github.com/xochi-fi/ERC-8262/pull/91) merged as
`be0e1fd042b95b16259c1cd5e27c2dbbbedf072b` after 11 successful checks, two
expected skips and an independent 100/100 PASS review. The published file
matched byte for byte, rebuilt to the existing root, and had zero lowercase
address additions or removals versus the 2026-12-10 list. Fresh reads at Base
Sepolia block 72549192 and Sepolia block 12350075 found the OFAC root live, the
demo root revoked, and both REGISTRAR and GUARDIAN roles present. Scans from the
prior frozen heads found no root registration, root revocation or attestation
invalidation event. The rotation was therefore a no-op on both chains, and the
empty affected set meant GUARDIAN had no subject to scan; neither role sent a
transaction and the invalidation helper was not invoked.

Both need Node 23.6+, `jq` and `cast`, the keystores in `REGISTRAR_KEYSTORE` /
`REGISTRAR_PASSWORD_FILE` and `GUARDIAN_KEYSTORE` / `GUARDIAN_PASSWORD_FILE`, and
an RPC per chain (`RPC_84532`, `RPC_11155111`) whose `eth_getLogs` takes
`LOG_CHUNK` blocks (default 2000; the public Base Sepolia RPC takes 200).

First rotation, on each chain, once this PR is on `main`:

```bash
LIST=deployments/config/sanctions-ofac-sdn-2026-12-08-cd4d46bc.json
scripts/sanctions-root.sh rotate "$RPC" "$LIST"       # registers 0x121f...c72c, revokes the demo root
scripts/sanctions-root.sh invalidate "$RPC" "$LIST"
```

Refresh: the temp-prompt bot runs this daily. A new list stops at `rotate`
until it is merged to `main`; the next run then rotates it, and any half-finished
rotation is resumed.

```bash
set -euo pipefail
LIST=$(scripts/sanctions-root.sh latest)
node scripts/sanctions-tree.ts download /tmp/sdn.xml
if [ "$(jq -r .sha256 /tmp/sdn.xml.json)" != "$(jq -r .source.sha256 "$LIST")" ]; then
  NEW=$(node scripts/sanctions-tree.ts build deployments/config /tmp/sdn.xml)
  node scripts/sanctions-tree.ts verify "$NEW" /tmp/sdn.xml
  diff <(jq -r '.addresses[]' "$LIST") <(jq -r '.addresses[]' "$NEW") || true
  # Publish: open a PR adding $NEW and merge it (keep /tmp/sdn.xml with it so verify stays possible).
  LIST=$NEW
fi
for RPC in "$RPC_84532" "$RPC_11155111"; do
  scripts/sanctions-root.sh rotate "$RPC" "$LIST"
  scripts/sanctions-root.sh invalidate "$RPC" "$LIST"
done
# Commit deployments/config/sanctions-registrations.json if rotate changed it.
```

`build` refuses an empty parse, an unrecognised address form and an existing
file. From the revoke, every 0x06 submission against the old root reverts
`InvalidMerkleRoot`, proofs already generated included. Provers rebuild their
witness from the new list with `node scripts/sanctions-tree.ts witness <list>
<address>`.

Exposure window: an address OFAC lists at time T proves absence against the old
root until the revoke, and an attestation it records before then stays valid for
`attestationTTL` (24 h on v4). The daily refresh bounds the first window to a day
plus the merge. `invalidate` closes the second, but only for consumers that
re-read `isAttestationValid`: a consumer that caches the attestation keeps it
(reported for `XochiLedger.recordEligibility`, which caches `expiresAt`).
