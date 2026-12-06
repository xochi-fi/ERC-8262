// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {console} from "forge-std/Script.sol";
import {DeploymentConfig} from "./DeploymentConfig.sol";
import {ERC8262Oracle} from "../../src/ERC8262Oracle.sol";

/// @title ProviderSetLogic -- bind provider sets to a config after `updateProviderConfig`
/// @notice A new config accepts no proof carrying `provider_set_hash` (0x01, 0x02, 0x07, 0x08,
///         0x09) until the REGISTRAR binds its sets (`InvalidProviderSetHash` until then), and
///         `registerProviderSetHash` requires the config to be valid already, so this step
///         always follows the rotation. Every check runs before anything is broadcast: the
///         config must be valid, the sender must hold REGISTRAR_ROLE, each hash must be a
///         non-zero field element, and none may be revoked (a tombstone is never re-registered).
///         Sets already bound are skipped, so a re-run is a no-op.
abstract contract ProviderSetLogic is DeploymentConfig {
    function _bindProviderSets(ERC8262Oracle oracle, bytes32 configHash, ProviderSet[] memory sets, address registrar)
        internal
    {
        require(oracle.isValidConfig(configHash), "config hash is not a valid config on this Oracle");
        require(oracle.hasRole(oracle.REGISTRAR_ROLE(), registrar), "REGISTRAR_ADDRESS lacks REGISTRAR_ROLE");
        require(sets.length > 0, "no provider sets given");
        bool[] memory pending = new bool[](sets.length);
        for (uint256 i; i < sets.length; i++) {
            bytes32 h = sets[i].hash;
            require(h != bytes32(0), "provider set hash must be non-zero");
            _requireField(h, "provider set hash");
            require(bytes(sets[i].label).length > 0, "provider set needs a label");
            for (uint256 j; j < i; j++) {
                require(h != sets[j].hash, "provider set hashes must be distinct");
            }
            require(
                !oracle.isRevokedProviderSetHash(configHash, h),
                string.concat("provider set ", sets[i].label, " is revoked under this config; not re-registering")
            );
            pending[i] = !oracle.isValidProviderSetHash(configHash, h);
        }

        vm.startBroadcast(registrar);
        for (uint256 i; i < sets.length; i++) {
            if (pending[i]) oracle.registerProviderSetHash(configHash, sets[i].hash);
        }
        vm.stopBroadcast();

        for (uint256 i; i < sets.length; i++) {
            require(oracle.isValidProviderSetHash(configHash, sets[i].hash), "post-check: provider set not bound");
            console.log(pending[i] ? "Bound" : "Already bound", sets[i].label, vm.toString(sets[i].hash));
        }
    }

    /// @dev PROVIDER_SETS: comma-separated `label=0xhash` pairs.
    function _parseProviderSets(string memory raw) internal pure returns (ProviderSet[] memory sets) {
        string[] memory parts = vm.split(raw, ",");
        sets = new ProviderSet[](parts.length);
        for (uint256 i; i < parts.length; i++) {
            string[] memory kv = vm.split(vm.trim(parts[i]), "=");
            require(kv.length == 2, "PROVIDER_SETS entries must be label=0xhash");
            sets[i] = ProviderSet({hash: vm.parseBytes32(vm.trim(kv[1])), label: vm.trim(kv[0])});
        }
    }
}
