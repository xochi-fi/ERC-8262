// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {console} from "forge-std/Script.sol";
import {DeployLogic} from "./DeployLogic.sol";
import {ERC8262Verifier} from "../../src/ERC8262Verifier.sol";
import {ERC8262Oracle} from "../../src/ERC8262Oracle.sol";
import {SettlementRegistry} from "../../src/SettlementRegistry.sol";
import {OracleValidation} from "../../src/libraries/OracleValidation.sol";

/// @title RecordLogic -- write the address file from verified on-chain state
/// @notice Deploy and Bootstrap run their logic during forge's local simulation, before
///         any transaction is sent, so they cannot know whether the broadcast landed.
///         This logic runs afterwards against the live chain: it recomputes the CREATE2
///         addresses from the chain config and role env, requires code at every one,
///         re-checks the post-deploy wiring, and records only providers whose publisher,
///         credential signer and signer pubkey hash are all registered on-chain, and only
///         provider sets bound on-chain to the initial config.
abstract contract RecordLogic is DeployLogic {
    /// @dev Forge routes `new X{salt: s}` through the deterministic CREATE2 deployer.
    function _create2(bytes32 salt, bytes memory initCode) internal pure returns (address) {
        return vm.computeCreate2Address(salt, keccak256(initCode), CREATE2_FACTORY);
    }

    /// @dev Expected addresses for `cfg` + `roles`; reverts unless each has code. `onChain`
    ///      (RecordDeployment) reads the linked library's code from the RPC, not the simulation.
    function _locate(ChainConfig memory cfg, Roles memory roles, bool onChain) internal returns (Deployment memory d) {
        bytes32 salt = cfg.deploySalt;
        d.verifier = ERC8262Verifier(
            _create2(salt, abi.encodePacked(type(ERC8262Verifier).creationCode, abi.encode(roles.deployer)))
        );
        _requireCode(address(d.verifier), "ERC8262Verifier");
        // `type(ERC8262Oracle).creationCode` is linked to the `OracleValidation` address this
        // run resolves (forge's CREATE2 library deployment, `create2_library_salt` in
        // foundry.toml), so code at the predicted Oracle address also pins the library the
        // deployed Oracle calls.
        d.oracle = ERC8262Oracle(
            _create2(
                keccak256(abi.encodePacked(salt, "oracle")),
                abi.encodePacked(
                    type(ERC8262Oracle).creationCode,
                    abi.encode(address(d.verifier), roles.deployer, cfg.initialConfigHash, cfg.providerIds)
                )
            )
        );
        _requireCode(address(d.oracle), "ERC8262Oracle");
        _requireLibraryCode(address(OracleValidation), "OracleValidation", onChain);
        address registry = _create2(
            keccak256(abi.encodePacked(salt, "settlement-registry")),
            abi.encodePacked(type(SettlementRegistry).creationCode, abi.encode(address(d.oracle)))
        );
        if (cfg.deploySettlementRegistry) {
            d.settlementRegistry = SettlementRegistry(registry);
            _requireCode(registry, "SettlementRegistry");
        } else if (registry.code.length > 0) {
            console.log(
                "SettlementRegistry code at predicted address; recording zero (deploySettlementRegistry is false)"
            );
        }
        for (uint8 t = 1; t <= 9; t++) {
            d.typeVerifiers[t - 1] = d.verifier.getVerifier(t);
            _requireCode(d.typeVerifiers[t - 1], "proof-type verifier");
        }
        if (cfg.useTimelock) {
            address pending = d.oracle.pendingOwner();
            d.timelock = pending != address(0) ? pending : d.oracle.owner();
            require(d.timelock != roles.deployer, "useTimelock set but no timelock handoff on-chain");
            _requireCode(d.timelock, "Timelock");
        }
    }

    /// @dev Forge CREATE2-deploys any missing linked library into a script's simulated state
    ///      before `run()`, so `a.code` there is never empty. With `onChain`, require the chain's
    ///      own code at `a` (over the fork's RPC) to equal what this build links.
    function _requireLibraryCode(address a, string memory what, bool onChain) internal {
        _requireCode(a, what);
        if (!onChain) return;
        bytes memory live = _chainCode(a);
        require(live.length > 0, string.concat(what, " has no code on chain (only in the simulation): not deployed"));
        require(keccak256(live) == keccak256(a.code), string.concat(what, " code on chain differs from this build"));
    }

    /// @dev `eth_getCode(a, "latest")` from the RPC the script forks. Virtual for the test harness.
    function _chainCode(address a) internal virtual returns (bytes memory) {
        return vm.rpc("eth_getCode", string.concat("[\"", vm.toString(a), "\",\"latest\"]"));
    }

    function _requireCode(address a, string memory what) internal view {
        require(a.code.length > 0, string.concat(what, " has no code at its expected address: not deployed"));
    }

    /// @dev Providers fully registered on-chain, or none. A partial set means Bootstrap has
    ///      not finished (or a key was rotated/revoked since); refuse rather than record it.
    function _registeredProviders(ERC8262Oracle oracle, ProviderKeys[] memory p)
        internal
        view
        returns (ProviderKeys[] memory)
    {
        uint256 registered;
        for (uint256 i; i < p.length; i++) {
            if (
                oracle.getProviderPublisher(p[i].id) == p[i].publisher
                    && oracle.getCredentialSigner(p[i].id) == p[i].credentialSigner
                    && oracle.signerProvider(p[i].signerPubkeyHash) == p[i].id
            ) registered++;
        }
        if (registered == 0) return new ProviderKeys[](0);
        require(registered == p.length, "providers partially registered on-chain; finish Bootstrap first");
        return p;
    }

    /// @dev Configured provider sets bound on-chain to the initial config, all or none (like
    ///      `_registeredProviders`): a partial set means Bootstrap has not finished.
    function _registeredProviderSets(ERC8262Oracle oracle, ChainConfig memory cfg)
        internal
        view
        returns (ProviderSet[] memory)
    {
        uint256 registered;
        for (uint256 i; i < cfg.providerSetHashes.length; i++) {
            if (oracle.isValidProviderSetHash(cfg.initialConfigHash, cfg.providerSetHashes[i].hash)) registered++;
        }
        if (registered == 0) return new ProviderSet[](0);
        require(
            registered == cfg.providerSetHashes.length,
            "provider sets partially registered on-chain; finish Bootstrap first"
        );
        return cfg.providerSetHashes;
    }

    function _writeAddressFile(
        string memory path,
        Deployment memory d,
        ChainConfig memory cfg,
        Roles memory roles,
        ProviderKeys[] memory providers,
        string memory gitCommit
    ) internal {
        vm.createDir(_dirname(path), true);
        string[9] memory names = [
            "COMPLIANCE",
            "RISK_SCORE",
            "PATTERN",
            "ATTESTATION",
            "MEMBERSHIP",
            "NON_MEMBERSHIP",
            "COMPLIANCE_SIGNED",
            "RISK_SCORE_SIGNED",
            "COMPLIANCE_MULTI_SIGNED"
        ];
        string memory verifiersJson;
        for (uint256 i; i < names.length; i++) {
            verifiersJson = vm.serializeAddress("verifiers", names[i], d.typeVerifiers[i]);
        }

        vm.serializeAddress("contracts", "ERC8262Verifier", address(d.verifier));
        vm.serializeAddress("contracts", "ERC8262Oracle", address(d.oracle));
        vm.serializeAddress("contracts", "SettlementRegistry", address(d.settlementRegistry));
        vm.serializeAddress("contracts", "Timelock", d.timelock);
        string memory contractsJson = vm.serializeString("contracts", "proofTypeVerifiers", verifiersJson);

        vm.serializeAddress("roles", "owner", d.oracle.owner());
        vm.serializeAddress("roles", "pendingOwner", d.oracle.pendingOwner());
        vm.serializeAddress("roles", "registrar", roles.registrar);
        vm.serializeAddress("roles", "config", roles.config);
        string memory rolesJson = vm.serializeAddress("roles", "guardian", roles.guardian);

        vm.serializeJson(
            "providerConfig",
            string.concat("{\"providerSetHashes\":", _providerSetsJson(_registeredProviderSets(d.oracle, cfg)), "}")
        );
        vm.serializeBytes32("providerConfig", "configHash", cfg.initialConfigHash);
        string memory pcJson = vm.serializeUint("providerConfig", "providerIds", cfg.providerIds);

        string memory root = "deployment";
        vm.serializeJson(root, string.concat("{\"providers\":", _providersJson(providers), "}"));
        vm.serializeUint(root, "schemaVersion", 2);
        vm.serializeUint(root, "chainId", cfg.chainId);
        vm.serializeString(root, "network", cfg.network);
        vm.serializeString(root, "explorer", cfg.explorer);
        vm.serializeString(root, "gitCommit", gitCommit);
        vm.serializeUint(root, "recordedAtBlock", block.number);
        vm.serializeBytes32(root, "deploySalt", cfg.deploySalt);
        vm.serializeString(root, "contracts", contractsJson);
        vm.serializeString(root, "roles", rolesJson);
        vm.serializeUint(root, "reportingThresholds", cfg.reportingThresholds);
        vm.writeJson(vm.serializeString(root, "providerConfig", pcJson), path);
        vm.writeLine(path, ""); // trailing newline
        console.log("Wrote", path);
    }

    function _providerSetsJson(ProviderSet[] memory sets) internal returns (string memory arr) {
        arr = "[";
        for (uint256 i; i < sets.length; i++) {
            string memory key = string.concat("provider-set-", vm.toString(i));
            vm.serializeBytes32(key, "hash", sets[i].hash);
            string memory obj = vm.serializeString(key, "label", sets[i].label);
            arr = string.concat(arr, i == 0 ? "" : ",", obj);
        }
        arr = string.concat(arr, "]");
    }

    function _providersJson(ProviderKeys[] memory p) internal returns (string memory arr) {
        arr = "[";
        for (uint256 i; i < p.length; i++) {
            string memory key = string.concat("provider-", vm.toString(p[i].id));
            vm.serializeUint(key, "id", p[i].id);
            vm.serializeAddress(key, "publisher", p[i].publisher);
            vm.serializeAddress(key, "credentialSigner", p[i].credentialSigner);
            string memory obj = vm.serializeBytes32(key, "signerPubkeyHash", p[i].signerPubkeyHash);
            arr = string.concat(arr, i == 0 ? "" : ",", obj);
        }
        arr = string.concat(arr, "]");
    }

    /// @dev HEAD, suffixed `-dirty` when the working tree differs from it.
    function _gitCommitLabel() internal returns (string memory) {
        (string memory commit, bool dirty) = _gitState();
        return dirty ? string.concat(commit, "-dirty") : commit;
    }
}
