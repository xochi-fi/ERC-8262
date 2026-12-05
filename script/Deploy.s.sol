// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {DeployLogic} from "./lib/DeployLogic.sol";

/// @title Deploy -- deploy ERC-8262 on the chain behind --rpc-url
/// @notice Chain-specific inputs come from `deployments/config/<block.chainid>.json`;
///         role holders come from env. Refuses to broadcast from a dirty working tree.
///         It writes no address file: its logic runs during the local simulation, before
///         anything lands. Run RecordDeployment.s.sol afterwards. Run order: docs/DEPLOYMENT.md.
///
/// Usage (the sender must be DEPLOYER_ADDRESS; pass its wallet with --account / --ledger):
///   forge script script/Deploy.s.sol --rpc-url base_sepolia --account deployer \
///     --sender $DEPLOYER_ADDRESS --broadcast --verify
///
/// Required env:
///   DEPLOYER_ADDRESS   -- deploys and owns both contracts (implicitly holds every role
///                         until the timelock handoff; keep it cold after deploy)
///   REGISTRAR_ADDRESS  -- REGISTRAR_ROLE on the Oracle
///   CONFIG_ADDRESS     -- CONFIG_ROLE on the Oracle and the Verifier router
///   GUARDIAN_ADDRESS   -- GUARDIAN_ROLE on the Oracle and the Verifier router
///   (all four non-zero and pairwise distinct)
///
/// Optional env:
///   DEPLOY_SALT        -- bytes32 CREATE2 salt; overrides the config's deploySalt
///   USE_TIMELOCK       -- overrides the config's useTimelock
///   TIMELOCK_PROPOSER  -- multisig that schedules timelock ops (required with the timelock)
///   TIMELOCK_GUARDIAN  -- cancel-only timelock role
contract Deploy is DeployLogic {
    function run() public returns (Deployment memory) {
        return _deploy(_loadChainConfig(), _loadRoles());
    }
}
