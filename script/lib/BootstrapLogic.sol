// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {console} from "forge-std/Script.sol";
import {DeploymentConfig} from "./DeploymentConfig.sol";
import {ERC8262Oracle} from "../../src/ERC8262Oracle.sol";
import {ProofTypes} from "../../src/libraries/ProofTypes.sol";

/// @title BootstrapLogic -- REGISTRAR-side registry seeding for one chain
/// @notice Registers each test provider's publisher EOA, credential-root signer and
///         signed-signal pubkey hash, the provider sets accepted under the initial config,
///         the chain's reporting thresholds and any merkle roots, all from the REGISTRAR
///         key (never the owner). Bootstrap never touches provider configs (the Oracle
///         constructor registers the initial one).
///
///         Apply-once rule. The Oracle keeps no record of what was revoked: a revoked
///         signer hash, provider set or threshold, or a cleared publisher, reads exactly
///         like one never registered. So Bootstrap writes only to a fresh Oracle, where none of the
///         configured providers has a publisher, credential signer or signer hash yet.
///         On any other Oracle it reconciles: every value must already equal the env, and
///         anything missing or different is refused, never restored or overwritten. That
///         keeps a re-run from undoing a revocation or a key rotation (for example the
///         dev credential signer replaced by the HSM key).
///
///         `resume` (BOOTSTRAP_RESUME=true) finishes a first run that stopped partway: it
///         registers what is missing but still refuses anything that differs. It is
///         refused once deployments/<chainId>.json records the providers, because from
///         then on a missing entry may be a revocation.
abstract contract BootstrapLogic is DeploymentConfig {
    function _bootstrap(
        ERC8262Oracle oracle,
        ChainConfig memory cfg,
        Roles memory roles,
        ProviderKeys[] memory p,
        bool resume
    ) internal {
        _requireDistinctRoles(roles);
        _requireSeparateProviderKeys(p, roles);
        require(oracle.hasRole(oracle.REGISTRAR_ROLE(), roles.registrar), "REGISTRAR_ADDRESS lacks REGISTRAR_ROLE");
        _requireProvidersInActiveConfig(oracle, p);

        bool fresh = _isFresh(oracle, p);
        if (resume) {
            require(
                !_bootstrapRecorded(cfg.chainId),
                "BOOTSTRAP_RESUME refused: the address file records a completed Bootstrap"
            );
        }
        // Writes allowed only on a fresh Oracle, or to finish an unrecorded first run.
        bool mayWrite = fresh || resume;
        console.log("Bootstrap target:", address(oracle));
        console.log("REGISTRAR:", roles.registrar);
        console.log(fresh ? "Mode: fresh Oracle, applying" : resume ? "Mode: resume" : "Mode: reconcile only");

        // Check pass first: every refusal happens before anything is broadcast.
        _registerAll(oracle, cfg, p, mayWrite, false);
        vm.startBroadcast(roles.registrar);
        _registerAll(oracle, cfg, p, mayWrite, true);
        vm.stopBroadcast();

        _assertBootstrapped(oracle, cfg, p);
    }

    /// @dev `write = false` only runs the checks; `write = true` also registers what is unset.
    function _registerAll(
        ERC8262Oracle oracle,
        ChainConfig memory cfg,
        ProviderKeys[] memory p,
        bool mayWrite,
        bool write
    ) internal {
        for (uint256 i; i < p.length; i++) {
            _registerProvider(oracle, p[i], mayWrite, write);
        }
        _registerProviderSets(oracle, cfg, mayWrite, write);
        _registerReportingThresholds(oracle, cfg.reportingThresholds, mayWrite, write);
        _registerMerkleRoots(oracle, ProofTypes.MEMBERSHIP, "MEMBERSHIP_ROOTS", mayWrite, write);
        _registerMerkleRoots(oracle, ProofTypes.NON_MEMBERSHIP, "NON_MEMBERSHIP_ROOTS", mayWrite, write);
    }

    /// @dev No configured provider has any Bootstrap-written state yet.
    function _isFresh(ERC8262Oracle oracle, ProviderKeys[] memory p) internal view returns (bool) {
        for (uint256 i; i < p.length; i++) {
            if (
                oracle.getProviderPublisher(p[i].id) != address(0) || oracle.getCredentialSigner(p[i].id) != address(0)
                    || oracle.signerProvider(p[i].signerPubkeyHash) != 0
            ) return false;
        }
        return true;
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

    function _registerProvider(ERC8262Oracle oracle, ProviderKeys memory p, bool mayWrite, bool write) internal {
        string memory id = vm.toString(p.id);

        address publisher = oracle.getProviderPublisher(p.id);
        if (publisher == address(0)) {
            require(
                mayWrite, string.concat("provider ", id, " publisher is unset on a bootstrapped Oracle; not restoring")
            );
            if (write) oracle.setProviderPublisher(p.id, p.publisher);
        } else {
            require(
                publisher == p.publisher, string.concat("provider ", id, " publisher differs on-chain; not overwriting")
            );
        }

        address signer = oracle.getCredentialSigner(p.id);
        if (signer == address(0)) {
            require(
                mayWrite,
                string.concat("provider ", id, " credential signer is unset on a bootstrapped Oracle; not restoring")
            );
            if (write) oracle.setCredentialSigner(p.id, p.credentialSigner);
        } else {
            require(
                signer == p.credentialSigner,
                string.concat("provider ", id, " credential signer differs on-chain (rotated?); not overwriting")
            );
        }

        uint256 holder = oracle.signerProvider(p.signerPubkeyHash);
        if (holder == 0) {
            require(
                mayWrite,
                string.concat("provider ", id, " signer pubkey hash is not registered (revoked?); not restoring")
            );
            if (write) oracle.registerSignerPubkeyHash(p.signerPubkeyHash, p.id);
        } else {
            require(holder == p.id, "signer pubkey hash already registered to another provider");
        }
        if (!write) return;
        console.log("Provider", p.id);
        console.log("  publisher:", p.publisher);
        console.log("  credential signer:", p.credentialSigner);
        console.log("  signer pubkey hash:", vm.toString(p.signerPubkeyHash));
    }

    /// @dev Bind each configured provider_set_hash to the initial config. Proofs carrying a
    ///      provider_set_hash (0x01, 0x02, 0x07, 0x08, 0x09) are refused until their set is bound.
    function _registerProviderSets(ERC8262Oracle oracle, ChainConfig memory cfg, bool mayWrite, bool write) internal {
        for (uint256 i; i < cfg.providerSetHashes.length; i++) {
            bytes32 setHash = cfg.providerSetHashes[i].hash;
            if (!oracle.isValidProviderSetHash(cfg.initialConfigHash, setHash)) {
                require(mayWrite, "provider set hash is not registered (revoked?); not restoring");
                if (write) oracle.registerProviderSetHash(cfg.initialConfigHash, setHash);
            }
            if (write) console.log("Provider set", cfg.providerSetHashes[i].label, vm.toString(setHash));
        }
    }

    /// @dev `thresholds[j]` is jurisdiction `j`'s split-trade reporting threshold (XIP-1), 0 to
    ///      leave `j` unset; `registerReportingThreshold` also adds it to the PATTERN set.
    ///      Needs an Oracle with `jurisdictionReportingThreshold` (ERC-8262 #73 or later).
    function _registerReportingThresholds(ERC8262Oracle oracle, uint256[] memory thresholds, bool mayWrite, bool write)
        internal
    {
        for (uint256 j; j < thresholds.length; j++) {
            if (thresholds[j] == 0) continue;
            bytes32 threshold = bytes32(thresholds[j]);
            // DeploymentConfig caps the array at 5 entries (jurisdictions 0-4).
            // forge-lint: disable-next-line(unsafe-typecast)
            uint8 jurisdictionId = uint8(j);
            if (
                oracle.jurisdictionReportingThreshold(jurisdictionId) != threshold
                    || !oracle.isValidReportingThreshold(threshold)
            ) {
                require(
                    mayWrite,
                    string.concat(
                        "jurisdiction ",
                        vm.toString(j),
                        " threshold differs from config (revoked or rotated); not restoring"
                    )
                );
                if (write) oracle.registerReportingThreshold(jurisdictionId, threshold);
            }
            if (write) console.log("Reporting threshold, jurisdiction", j, thresholds[j]);
        }
    }

    /// @dev Optional comma-separated bytes32 roots; a root is accepted only by the type it was
    ///      registered for. A root added later goes through `registerMerkleRoot` directly.
    function _registerMerkleRoots(
        ERC8262Oracle oracle,
        uint8 proofType,
        string memory envVar,
        bool mayWrite,
        bool write
    ) internal {
        string memory raw = vm.envOr(envVar, string(""));
        if (bytes(raw).length == 0) return;
        string[] memory parts = vm.split(raw, ",");
        for (uint256 i; i < parts.length; i++) {
            bytes32 root = vm.parseBytes32(parts[i]);
            _requireField(root, envVar);
            if (!oracle.isValidMerkleRoot(proofType, root)) {
                require(mayWrite, string.concat(envVar, " root is not registered (revoked?); not restoring"));
                if (write) oracle.registerMerkleRoot(proofType, root);
            }
            if (write) console.log(envVar, vm.toString(root));
        }
    }

    function _assertBootstrapped(ERC8262Oracle oracle, ChainConfig memory cfg, ProviderKeys[] memory p) internal view {
        for (uint256 i; i < p.length; i++) {
            require(oracle.getProviderPublisher(p[i].id) == p[i].publisher, "post-bootstrap: publisher");
            require(oracle.getCredentialSigner(p[i].id) == p[i].credentialSigner, "post-bootstrap: credential signer");
            require(oracle.signerProvider(p[i].signerPubkeyHash) == p[i].id, "post-bootstrap: signer pubkey hash");
        }
        for (uint256 i; i < cfg.providerSetHashes.length; i++) {
            require(
                oracle.isValidProviderSetHash(cfg.initialConfigHash, cfg.providerSetHashes[i].hash),
                "post-bootstrap: provider set hash"
            );
        }
        for (uint256 j; j < cfg.reportingThresholds.length; j++) {
            if (cfg.reportingThresholds[j] == 0) continue;
            bytes32 threshold = bytes32(cfg.reportingThresholds[j]);
            require(
                oracle.isValidReportingThreshold(threshold)
                    && oracle.jurisdictionReportingThreshold(uint8(j)) == threshold,
                "post-bootstrap: reporting threshold"
            );
        }
        console.log("Post-bootstrap assertions: PASS");
    }
}
