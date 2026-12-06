// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {ProviderSetLogic} from "./lib/ProviderSetLogic.sol";
import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";

/// @title RegisterProviderSets -- the REGISTRAR step of a provider-config rotation
/// @notice Run after CONFIG's `updateProviderConfig` lands (directly, or after the Timelock's
///         6h LOW delay). Binds each provider set to the config; until then every proof that
///         carries `provider_set_hash` under the new config reverts `InvalidProviderSetHash`.
///         For a REGISTRAR that calls the Oracle directly. Where the Timelock owns the Oracle
///         and the REGISTRAR role, `registerProviderSetHash` is 24h HIGH: schedule it there
///         (docs/DEPLOYMENT.md, "Rotating the provider config").
///
/// Usage (the sender must be REGISTRAR_ADDRESS):
///   CONFIG_HASH=0x... PROVIDER_SETS="provider-1-single=0x...,providers-1-2-3-canonical=0x..." \
///   forge script script/RegisterProviderSets.s.sol --rpc-url base_sepolia --account registrar \
///     --sender $REGISTRAR_ADDRESS --broadcast
///
/// Env: REGISTRAR_ADDRESS, PROVIDER_SETS (label=0xhash pairs: the config's canonical set
/// H_provider_set(expansion, configWeights), which 0x09 carries, plus any single-provider
/// witnesses); CONFIG_HASH (default: the Oracle's current config); ORACLE_ADDRESS (default:
/// contracts.ERC8262Oracle in deployments/<chainId>.json).
contract RegisterProviderSets is ProviderSetLogic {
    function run() public {
        ERC8262Oracle oracle = ERC8262Oracle(_oracleAddress());
        bytes32 configHash = vm.envOr("CONFIG_HASH", oracle.providerConfigHash());
        _bindProviderSets(
            oracle, configHash, _parseProviderSets(vm.envString("PROVIDER_SETS")), vm.envAddress("REGISTRAR_ADDRESS")
        );
    }

    function _oracleAddress() internal view returns (address) {
        address fromEnv = vm.envOr("ORACLE_ADDRESS", address(0));
        if (fromEnv != address(0)) return fromEnv;
        string memory path = _deploymentPath(block.chainid);
        require(vm.isFile(path), "no deployments/<chainId>.json; set ORACLE_ADDRESS");
        return vm.parseJsonAddress(vm.readFile(path), ".contracts.ERC8262Oracle");
    }
}
