// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {console} from "forge-std/Script.sol";
import {DeploymentConfig} from "./DeploymentConfig.sol";
import {ERC8262Oracle} from "../../src/ERC8262Oracle.sol";
import {ProofTypes} from "../../src/libraries/ProofTypes.sol";

/// @title BootstrapLogic -- REGISTRAR-side registry seeding for one chain
/// @notice Registers each test provider's publisher EOA, credential-root signer and
///         signed-signal pubkey hash, the chain's reporting thresholds and any merkle
///         roots, all from the REGISTRAR key (never the owner). Steps already in place
///         are skipped, so a partially-applied bootstrap can be re-run.
abstract contract BootstrapLogic is DeploymentConfig {
    function _bootstrap(ERC8262Oracle oracle, ChainConfig memory cfg, Roles memory roles, ProviderKeys[] memory p)
        internal
    {
        _requireDistinctRoles(roles);
        _requireSeparateProviderKeys(p, roles);
        require(oracle.hasRole(oracle.REGISTRAR_ROLE(), roles.registrar), "REGISTRAR_ADDRESS lacks REGISTRAR_ROLE");
        _requireProvidersInActiveConfig(oracle, p);

        console.log("Bootstrap target:", address(oracle));
        console.log("REGISTRAR:", roles.registrar);

        vm.startBroadcast(roles.registrar);
        for (uint256 i; i < p.length; i++) {
            _registerProvider(oracle, p[i]);
        }
        _registerReportingThresholds(oracle, cfg.reportingThresholds);
        _registerMerkleRoots(oracle, ProofTypes.MEMBERSHIP, "MEMBERSHIP_ROOTS");
        _registerMerkleRoots(oracle, ProofTypes.NON_MEMBERSHIP, "NON_MEMBERSHIP_ROOTS");
        vm.stopBroadcast();

        _assertBootstrapped(oracle, cfg, p);
        _writeProviders(cfg.chainId, p);
    }

    function _requireProvidersInActiveConfig(ERC8262Oracle oracle, ProviderKeys[] memory p) internal view {
        uint256[] memory active = oracle.getProviderConfigExpansion(oracle.providerConfigHash());
        for (uint256 i; i < p.length; i++) {
            bool found;
            for (uint256 j; j < active.length; j++) {
                if (active[j] == p[i].id) found = true;
            }
            require(found, "provider is not in the active config expansion");
        }
    }

    function _registerProvider(ERC8262Oracle oracle, ProviderKeys memory p) internal {
        if (oracle.getProviderPublisher(p.id) != p.publisher) {
            oracle.setProviderPublisher(p.id, p.publisher);
        }
        if (oracle.getCredentialSigner(p.id) != p.credentialSigner) {
            oracle.setCredentialSigner(p.id, p.credentialSigner);
        }
        uint256 holder = oracle.signerProvider(p.signerPubkeyHash);
        if (holder == 0) {
            oracle.registerSignerPubkeyHash(p.signerPubkeyHash, p.id);
        } else {
            require(holder == p.id, "signer pubkey hash already registered to another provider");
        }
        console.log("Provider", p.id);
        console.log("  publisher:", p.publisher);
        console.log("  credential signer:", p.credentialSigner);
        console.log("  signer pubkey hash:", vm.toString(p.signerPubkeyHash));
    }

    function _registerReportingThresholds(ERC8262Oracle oracle, uint256[] memory thresholds) internal {
        for (uint256 i; i < thresholds.length; i++) {
            if (!oracle.isValidReportingThreshold(bytes32(thresholds[i]))) {
                oracle.registerReportingThreshold(bytes32(thresholds[i]));
            }
            console.log("Reporting threshold:", thresholds[i]);
        }
    }

    /// @dev Optional comma-separated bytes32 roots; a root is accepted only by the type it was registered for.
    function _registerMerkleRoots(ERC8262Oracle oracle, uint8 proofType, string memory envVar) internal {
        string memory raw = vm.envOr(envVar, string(""));
        if (bytes(raw).length == 0) return;
        string[] memory parts = vm.split(raw, ",");
        for (uint256 i; i < parts.length; i++) {
            bytes32 root = vm.parseBytes32(parts[i]);
            if (!oracle.isValidMerkleRoot(proofType, root)) {
                oracle.registerMerkleRoot(proofType, root);
            }
            console.log(envVar, vm.toString(root));
        }
    }

    function _assertBootstrapped(ERC8262Oracle oracle, ChainConfig memory cfg, ProviderKeys[] memory p) internal view {
        for (uint256 i; i < p.length; i++) {
            require(oracle.getProviderPublisher(p[i].id) == p[i].publisher, "post-bootstrap: publisher");
            require(oracle.getCredentialSigner(p[i].id) == p[i].credentialSigner, "post-bootstrap: credential signer");
            require(oracle.signerProvider(p[i].signerPubkeyHash) == p[i].id, "post-bootstrap: signer pubkey hash");
        }
        for (uint256 i; i < cfg.reportingThresholds.length; i++) {
            require(
                oracle.isValidReportingThreshold(bytes32(cfg.reportingThresholds[i])),
                "post-bootstrap: reporting threshold"
            );
        }
        console.log("Post-bootstrap assertions: PASS");
    }

    /// @dev Fills `.providers` in the address file Deploy wrote (skipped when there is none).
    function _writeProviders(uint256 chainId, ProviderKeys[] memory p) internal {
        string memory path = _outputPath(chainId);
        if (bytes(path).length == 0 || !vm.isFile(path)) return;
        string memory arr = "[";
        for (uint256 i; i < p.length; i++) {
            string memory key = string.concat("provider-", vm.toString(p[i].id));
            vm.serializeUint(key, "id", p[i].id);
            vm.serializeAddress(key, "publisher", p[i].publisher);
            vm.serializeAddress(key, "credentialSigner", p[i].credentialSigner);
            string memory obj = vm.serializeBytes32(key, "signerPubkeyHash", p[i].signerPubkeyHash);
            arr = string.concat(arr, i == 0 ? "" : ",", obj);
        }
        vm.writeJson(string.concat(arr, "]"), path, ".providers");
        console.log("Updated providers in", path);
    }
}
