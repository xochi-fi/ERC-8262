# Testnet deployment runbook

The same deployment runs on Base Sepolia (`84532`) and Ethereum Sepolia
(`11155111`). The scripts carry no chain constants: every chain-specific value
comes from `deployments/config/<chainId>.json`, chosen by the RPC's
`block.chainid`, and every key holder comes from env (`.env.example`). Mainnet
is out of scope (ERC-8262#31); the dev-only signing path runs only on the
allowlisted test chains `84532`, `11155111` and `31337`.

| Script                                | Broadcasts as          | Does                                                                                   |
| ------------------------------------- | ---------------------- | -------------------------------------------------------------------------------------- |
| `script/Deploy.s.sol`                 | `DEPLOYER_ADDRESS`     | Router, Oracle, SettlementRegistry, 9 verifiers; grants roles; optional timelock. Refuses a dirty working tree |
| `script/RecordDeployment.s.sol`       | nothing (reads chain)  | Writes `deployments/<chainId>.json` from verified on-chain state: code at every CREATE2 address, wiring re-checked, providers only when all are registered |
| `script/Bootstrap.s.sol`              | `REGISTRAR_ADDRESS`    | Per provider: publisher, credential signer, signer pubkey hash; reporting thresholds; optional merkle roots. Writes only to a fresh Oracle |
| `script/PublishCredentialRoot.s.sol`  | provider publisher     | Publishes one credential root with a signature from the provider's credential signer  |
| `script/DryRun.s.sol`                 | nothing (simulation)   | Deploy, Bootstrap and a dev-signed root in one run against a fork; writes a preview to `deployments/dry-run/`; refuses `--broadcast` |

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

### Current testnet holders (`erc8262-testnet-v2`)

The same holders on Base Sepolia and Ethereum Sepolia; contract addresses are
in `deployments/84532.json` and `deployments/11155111.json` (v2 Oracle
`0x88CC9cd6C5df1E83f1629052d4E6610E9A4D4a18` on both chains). Testnet-only keys:
the role and publisher keys are Foundry encrypted keystores, the provider
signer keys live on SoftHSM tokens behind the `@xochi/provider` daemons that
axol-io/ansible-riddler runs on ovh-solver.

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

Bootstrap registered these hosted keys directly (axol-io/ansible-riddler
`docs/runbook-erc8262-issuer.md`, "Hosted signer keys, all providers"); none of
the workstation or revoked v1 keys is registered on v2. Providers 2 and 3's
publishers are the workstation keystores and are unused.

The `erc8262-testnet-v1` Oracle `0xC07a6Cb873135474674c3eFb4769573583558386`
stays deployed on both chains with the provider 1 rotation and the provider 2
and 3 rotations recorded in that runbook; nothing points at it any more.

### Trust tier disclosure (`erc8262-testnet-v2`)

Addresses: `deployments/84532.json`, `deployments/11155111.json`. Tiers as in
the [README](../README.md#policy-tiers-non-normative); enforced by
`JurisdictionConfig` and the Oracle at submission.

| Jurisdiction (ID)       | Accepted proof types              | Refused                                                                                     |
| ----------------------- | --------------------------------- | ------------------------------------------------------------------------------------------- |
| EU (0), UK (2)          | 0x01-0x09                         | none                                                                                        |
| US (1), SG (3), UAE (4) | 0x03-0x06, 0x08, 0x09 with M >= 2 | 0x01, 0x02 (`SignedSignalsRequired`), 0x07 (`MultiProviderRequired`), 0x09 with M < 2 (`BelowJurisdictionMinProviders`) |

UAE stays compiled in; Xochi's launch scope is EU, UK, US and Singapore.

| Provider | Signer pubkey hash (0x07-0x09)                                       | Custody                                                        | Host       | Operator                         |
| -------- | -------------------------------------------------------------------- | -------------------------------------------------------------- | ---------- | -------------------------------- |
| 1        | `0x304c6649b766797ff9be48b538458543ff2063ac0cce009bf4cda198cac6ad33` | SoftHSM, one `@xochi/provider` daemon per chain                | ovh-solver | Xochi, on axol-io infrastructure |
| 2        | `0x04956ec810208952312b4fab57db1636d44b29ecaf9e2f29b32e50c85b13c6e7` | SoftHSM, quorum daemons in provider 1's network namespace      | ovh-solver | same                             |
| 3        | `0x02773061ff97d0ffbad6611e63685ec8487a927acb6799f36254c984e0f4d996` | same as provider 2                                             | ovh-solver | same                             |

All three are deployed by axol-io/ansible-riddler, role `erc8262_issuer`
(providers 2 and 3: `roles/erc8262_issuer/tasks/quorum-providers.yml`). Root on
ovh-solver can read every token and PIN file (that repo's
`docs/runbook-erc8262-issuer.md`). Several vendors behind one operator count as
one attestor, so the testnet has one attestor: a 0x09 proof with M >= 2 shows
two registry entries signed, not two independent parties. Independent
production attestors (ERC-8262#24) are not qualified.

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
     Router, Oracle, SettlementRegistry and verifier addresses equal to the real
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

Provider 1 is the test issuer on both testnets. Since 2026-12-06 it runs on
ovh-solver, deployed by axol-io/ansible-riddler (`erc8262-issuer.yml`, role
`erc8262_issuer`): its credential signer is the SoftHSM key
`provider1-signer-ovh` behind one `@xochi/provider` daemon per chain, and its
publisher is a Foundry keystore on the same host (addresses in the table
above). The hosted issuer service at `https://issuer-stg.xochi.fi` issues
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

**Who refreshes, and when.** The riddler-hosted issuer does. A systemd timer
on ovh-solver (`erc8262-issuer-refresh.timer`, 03:00 and 15:00 UTC) builds a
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
SettlementRegistry. The old Oracle's attestations, ratchets and registries do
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
