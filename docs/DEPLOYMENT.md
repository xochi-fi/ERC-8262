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
for both contracts within 48 hours (README, "Post-deployment ownership
handoff"). Bootstrap needs only `REGISTRAR_ROLE`, so it works either way.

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

3. **Bootstrap** (registrar):

   ```bash
   forge script script/Bootstrap.s.sol --rpc-url <rpc> --account registrar \
     --sender "$REGISTRAR_ADDRESS" --broadcast
   ```

   Reads the Oracle address from `deployments/<chainId>.json` (override with
   `ORACLE_ADDRESS`). Then run `RecordDeployment.s.sol` again to fill
   `providers` in the address file.

   **Bootstrap writes only to a fresh Oracle.** The Oracle keeps no record of
   revocations: a revoked signer hash or threshold, or a cleared publisher,
   reads exactly like one never registered. So once any configured provider has
   a publisher, credential signer or signer hash, Bootstrap only reconciles: it
   checks every value against env and refuses anything missing (possibly
   revoked) or different (possibly rotated), without writing. A re-run can never
   restore a revoked key or undo a rotation. Update `.env` after a rotation so
   the reconcile passes. To finish a first run that stopped partway, set
   `BOOTSTRAP_RESUME=true`: it registers what is missing but still refuses any
   difference, and is refused once the address file records the providers. Add
   a root or threshold later with the REGISTRAR's `registerMerkleRoot` /
   `registerReportingThreshold` directly. Bootstrap never touches provider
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

## Redeploying

A public-input layout change or an Oracle code change needs a fresh deployment
(README, "A public-input layout change requires a full redeploy"). Bump
`deploySalt` in both configs, re-run 1-5, and bump consumers to the new
`deployments/<chainId>.json`.
