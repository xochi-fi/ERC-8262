// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {BootstrapLogic} from "./lib/BootstrapLogic.sol";
import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";

/// @title Bootstrap -- seed the Oracle registries from the REGISTRAR key
/// @notice Registers every provider in `deployments/config/<block.chainid>.json`
///         (publisher, credential signer, signer pubkey hash) and the chain's reporting
///         thresholds. Needs only REGISTRAR_ROLE, so it works before and after the
///         timelock handoff.
///
/// Usage (the sender must be REGISTRAR_ADDRESS):
///   forge script script/Bootstrap.s.sol --rpc-url base_sepolia --account registrar \
///     --sender $REGISTRAR_ADDRESS --broadcast
///
/// Required env: DEPLOYER_ADDRESS, REGISTRAR_ADDRESS, CONFIG_ADDRESS, GUARDIAN_ADDRESS (as
/// for Deploy, to check key separation), and for each provider id N in the config:
///   PROVIDER_N_PUBLISHER          -- EOA that broadcasts publishCredentialRoot
///   PROVIDER_N_CREDENTIAL_SIGNER  -- address of the HSM-held credential-root signing key
///   PROVIDER_N_SIGNER_PUBKEY_HASH -- signer_pubkey_hash for 0x07/0x08/0x09 signals
///
/// Optional env:
///   ORACLE_ADDRESS        -- overrides contracts.ERC8262Oracle from deployments/<chainId>.json
///   MEMBERSHIP_ROOTS      -- comma-separated bytes32 roots for MEMBERSHIP
///   NON_MEMBERSHIP_ROOTS  -- comma-separated bytes32 roots for NON_MEMBERSHIP
///   BOOTSTRAP_RESUME      -- "true" to finish a first run that stopped partway (refused once
///                            the address file records the providers)
///
/// Writes only to a fresh Oracle; on a bootstrapped one it only checks, and refuses any
/// value that is missing (possibly revoked) or differs (possibly rotated). See BootstrapLogic.
contract Bootstrap is BootstrapLogic {
    function run() public {
        ChainConfig memory cfg = _loadChainConfig();
        _bootstrap(_oracle(cfg.chainId), cfg, _loadRoles(), _loadProviders(cfg), vm.envOr("BOOTSTRAP_RESUME", false));
    }

    function _oracle(uint256 chainId) internal view returns (ERC8262Oracle) {
        address fromEnv = vm.envOr("ORACLE_ADDRESS", address(0));
        if (fromEnv != address(0)) return ERC8262Oracle(fromEnv);
        string memory path = _deploymentPath(chainId);
        require(vm.isFile(path), "no deployments/<chainId>.json; set ORACLE_ADDRESS");
        return ERC8262Oracle(vm.parseJsonAddress(vm.readFile(path), ".contracts.ERC8262Oracle"));
    }
}
