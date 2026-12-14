// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {RecordLogic} from "./lib/RecordLogic.sol";

/// @title RecordDeployment -- write deployments/<chainId>.json from the live chain
/// @notice Run after Deploy, and again after Bootstrap. It sends no transaction. It
///         recomputes the CREATE2 addresses from `deployments/config/<chainId>.json` and the
///         role env, refuses unless every contract has code and the post-deploy wiring holds
///         on-chain, and records providers only once all of them are fully registered. So a
///         partial broadcast (out of funds, dropped RPC) can never produce an address file.
///
/// Usage:
///   forge script script/RecordDeployment.s.sol --rpc-url base_sepolia
///
/// Required env: DEPLOYER_ADDRESS, REGISTRAR_ADDRESS, CONFIG_ADDRESS, GUARDIAN_ADDRESS, the
/// PROVIDER_<id>_* values Bootstrap uses, and TIMELOCK_* when useTimelock is set.
contract RecordDeployment is RecordLogic {
    function run() public {
        ChainConfig memory cfg = _loadChainConfig();
        Roles memory roles = _loadRoles();
        Deployment memory d = _locate(cfg, roles, true);
        _assertPostConditions(d, cfg, roles, false);
        _writeAddressFile(
            _deploymentPath(cfg.chainId),
            d,
            cfg,
            roles,
            _registeredProviders(d.oracle, _loadProviders(cfg)),
            _gitCommitLabel()
        );
    }
}
