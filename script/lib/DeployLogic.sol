// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {console} from "forge-std/Script.sol";
import {DeploymentConfig} from "./DeploymentConfig.sol";
import {ERC8262Verifier} from "../../src/ERC8262Verifier.sol";
import {ERC8262Oracle} from "../../src/ERC8262Oracle.sol";
import {SettlementRegistry} from "../../src/SettlementRegistry.sol";
import {Timelock} from "../../src/Timelock.sol";
import {ProofTypes} from "../../src/libraries/ProofTypes.sol";
import {ComplianceVerifier} from "../../src/generated/compliance_verifier.sol";
import {ComplianceSignedVerifier} from "../../src/generated/compliance_signed_verifier.sol";
import {ComplianceMultiSignedVerifier} from "../../src/generated/compliance_multi_signed_verifier.sol";
import {RiskScoreVerifier} from "../../src/generated/risk_score_verifier.sol";
import {RiskScoreSignedVerifier} from "../../src/generated/risk_score_signed_verifier.sol";
import {PatternVerifier} from "../../src/generated/pattern_verifier.sol";
import {AttestationVerifier} from "../../src/generated/attestation_verifier.sol";
import {MembershipVerifier} from "../../src/generated/membership_verifier.sol";
import {NonMembershipVerifier} from "../../src/generated/non_membership_verifier.sol";

/// @title DeployLogic -- deploys and wires the ERC-8262 contracts for one chain
/// @notice Deploys the verifier router, the Oracle, the SettlementRegistry and the nine
///         generated UltraHonk verifiers via CREATE2, registers each verifier, grants
///         REGISTRAR / CONFIG / GUARDIAN to distinct holders, optionally starts the
///         timelock handoff, asserts post-conditions and writes the address file.
abstract contract DeployLogic is DeploymentConfig {
    struct Deployment {
        ERC8262Verifier verifier;
        ERC8262Oracle oracle;
        SettlementRegistry settlementRegistry;
        address timelock;
        address[9] typeVerifiers; // indexed by proofType - 1
    }

    function _deploy(ChainConfig memory cfg, Roles memory roles) internal returns (Deployment memory d) {
        _requireDistinctRoles(roles);
        bytes32 salt = cfg.deploySalt;

        console.log("Network:", cfg.network, cfg.chainId);
        console.log("Deployer (owner):", roles.deployer);
        console.log("REGISTRAR:", roles.registrar);
        console.log("CONFIG:", roles.config);
        console.log("GUARDIAN:", roles.guardian);
        console.log("Use timelock:", cfg.useTimelock);

        vm.startBroadcast(roles.deployer);

        d.verifier = new ERC8262Verifier{salt: salt}(roles.deployer);
        // The provider expansion for the initial config is written atomically in the
        // constructor so denylist enforcement holds from block one (audit F-2).
        d.oracle = new ERC8262Oracle{salt: keccak256(abi.encodePacked(salt, "oracle"))}(
            address(d.verifier), roles.deployer, cfg.initialConfigHash, cfg.providerIds
        );
        d.settlementRegistry =
            new SettlementRegistry{salt: keccak256(abi.encodePacked(salt, "settlement-registry"))}(address(d.oracle));
        d.typeVerifiers = _deployAndRegisterVerifiers(d.verifier, salt);
        _grantRoles(d, roles);
        if (cfg.useTimelock) {
            d.timelock = _setupTimelock(d, salt);
        }

        vm.stopBroadcast();

        console.log("ERC8262Verifier:", address(d.verifier));
        console.log("ERC8262Oracle:", address(d.oracle));
        console.log("SettlementRegistry:", address(d.settlementRegistry));

        // Forge scripts halt on revert, so a failed assertion aborts before the deployer
        // hands off or the address file is written (audit F-1).
        _assertPostConditions(d, cfg, roles);
        _writeDeployment(d, cfg, roles);
    }

    function _deployAndRegisterVerifiers(ERC8262Verifier verifier, bytes32 salt)
        internal
        returns (address[9] memory v)
    {
        v[0] = address(new ComplianceVerifier{salt: keccak256(abi.encodePacked(salt, "ComplianceVerifier"))}());
        v[1] = address(new RiskScoreVerifier{salt: keccak256(abi.encodePacked(salt, "RiskScoreVerifier"))}());
        v[2] = address(new PatternVerifier{salt: keccak256(abi.encodePacked(salt, "PatternVerifier"))}());
        v[3] = address(new AttestationVerifier{salt: keccak256(abi.encodePacked(salt, "AttestationVerifier"))}());
        v[4] = address(new MembershipVerifier{salt: keccak256(abi.encodePacked(salt, "MembershipVerifier"))}());
        v[5] = address(new NonMembershipVerifier{salt: keccak256(abi.encodePacked(salt, "NonMembershipVerifier"))}());
        v[6] = address(
            new ComplianceSignedVerifier{salt: keccak256(abi.encodePacked(salt, "ComplianceSignedVerifier"))}()
        );
        v[7] =
            address(new RiskScoreSignedVerifier{salt: keccak256(abi.encodePacked(salt, "RiskScoreSignedVerifier"))}());
        v[8] = address(
            new ComplianceMultiSignedVerifier{
                salt: keccak256(abi.encodePacked(salt, "ComplianceMultiSignedVerifier"))
            }()
        );
        // ProofTypes are 0x01..0x09 in the same order as `v`.
        for (uint256 i; i < v.length; i++) {
            verifier.setVerifierInitial(uint8(i + 1), v[i]);
        }
    }

    /// @dev The router has no REGISTRAR-gated function, so it gets CONFIG and GUARDIAN only.
    function _grantRoles(Deployment memory d, Roles memory roles) internal {
        d.oracle.grantRole(d.oracle.REGISTRAR_ROLE(), roles.registrar);
        d.oracle.grantRole(d.oracle.CONFIG_ROLE(), roles.config);
        d.oracle.grantRole(d.oracle.GUARDIAN_ROLE(), roles.guardian);
        d.verifier.grantRole(d.verifier.CONFIG_ROLE(), roles.config);
        d.verifier.grantRole(d.verifier.GUARDIAN_ROLE(), roles.guardian);
    }

    /// @dev Deploy Timelock and start the two-step ownership transfer. The proposer
    ///      accepts through schedule + execute (audit F-5). GUARDIAN is already granted,
    ///      so pausing never waits on the 24h HIGH delay.
    function _setupTimelock(Deployment memory d, bytes32 salt) internal returns (address) {
        address proposer = vm.envAddress("TIMELOCK_PROPOSER");
        address cancelGuardian = vm.envOr("TIMELOCK_GUARDIAN", address(0));
        require(proposer != address(0), "TIMELOCK_PROPOSER must be set when useTimelock is true");

        Timelock timelock = new Timelock{salt: keccak256(abi.encodePacked(salt, "timelock"))}(proposer, cancelGuardian);
        d.verifier.transferOwnership(address(timelock));
        d.oracle.transferOwnership(address(timelock));

        console.log("Timelock:", address(timelock));
        console.log("Ownership transfer started. Within 48h the proposer schedules, then executes after 24h,");
        console.log("  timelock.schedule(target, 0, abi.encodeWithSignature(\"acceptOwnership()\"), salt)");
        console.log("for both the verifier router and the oracle.");
        return address(timelock);
    }

    function _assertPostConditions(Deployment memory d, ChainConfig memory cfg, Roles memory roles) internal view {
        require(address(d.oracle.verifier()) == address(d.verifier), "post-deploy: oracle.verifier mismatch");
        require(address(d.settlementRegistry.oracle()) == address(d.oracle), "post-deploy: settlement registry oracle");
        for (uint8 t = 1; t <= 9; t++) {
            address v = d.verifier.getVerifier(t);
            require(v == d.typeVerifiers[t - 1], "post-deploy: verifier not registered for proof type");
            require(v.code.length > 0, "post-deploy: verifier address has no code");
        }
        require(d.oracle.providerConfigHash() == cfg.initialConfigHash, "post-deploy: config hash mismatch");
        require(
            d.oracle.getProviderConfigExpansion(cfg.initialConfigHash).length == cfg.providerIds.length,
            "post-deploy: provider expansion length mismatch"
        );

        require(d.oracle.hasRole(d.oracle.REGISTRAR_ROLE(), roles.registrar), "post-deploy: oracle REGISTRAR");
        require(d.oracle.hasRole(d.oracle.CONFIG_ROLE(), roles.config), "post-deploy: oracle CONFIG");
        require(d.oracle.hasRole(d.oracle.GUARDIAN_ROLE(), roles.guardian), "post-deploy: oracle GUARDIAN");
        require(d.verifier.hasRole(d.verifier.CONFIG_ROLE(), roles.config), "post-deploy: verifier CONFIG");
        require(d.verifier.hasRole(d.verifier.GUARDIAN_ROLE(), roles.guardian), "post-deploy: verifier GUARDIAN");
        // Each operational key holds only its own role.
        require(!d.oracle.hasRole(d.oracle.CONFIG_ROLE(), roles.registrar), "post-deploy: registrar has CONFIG");
        require(!d.oracle.hasRole(d.oracle.GUARDIAN_ROLE(), roles.registrar), "post-deploy: registrar has GUARDIAN");
        require(!d.oracle.hasRole(d.oracle.REGISTRAR_ROLE(), roles.config), "post-deploy: config has REGISTRAR");
        require(!d.oracle.hasRole(d.oracle.GUARDIAN_ROLE(), roles.config), "post-deploy: config has GUARDIAN");
        require(!d.oracle.hasRole(d.oracle.REGISTRAR_ROLE(), roles.guardian), "post-deploy: guardian has REGISTRAR");
        require(!d.oracle.hasRole(d.oracle.CONFIG_ROLE(), roles.guardian), "post-deploy: guardian has CONFIG");

        require(d.verifier.owner() == roles.deployer, "post-deploy: verifier owner");
        require(d.oracle.owner() == roles.deployer, "post-deploy: oracle owner");
        require(d.verifier.pendingOwner() == d.timelock, "post-deploy: verifier pendingOwner");
        require(d.oracle.pendingOwner() == d.timelock, "post-deploy: oracle pendingOwner");

        console.log("Post-deploy assertions: PASS");
    }

    /// @dev Writes the machine-readable address file (schema: deployments/README.md).
    ///      `providers` starts empty; Bootstrap fills it once the registries hold them.
    function _writeDeployment(Deployment memory d, ChainConfig memory cfg, Roles memory roles) internal {
        string memory path = _outputPath(cfg.chainId);
        if (bytes(path).length == 0) return;
        vm.createDir(_dirname(path), true);

        string memory verifiers = "verifiers";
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
            verifiersJson = vm.serializeAddress(verifiers, names[i], d.typeVerifiers[i]);
        }

        string memory contracts = "contracts";
        vm.serializeAddress(contracts, "ERC8262Verifier", address(d.verifier));
        vm.serializeAddress(contracts, "ERC8262Oracle", address(d.oracle));
        vm.serializeAddress(contracts, "SettlementRegistry", address(d.settlementRegistry));
        vm.serializeAddress(contracts, "Timelock", d.timelock);
        string memory contractsJson = vm.serializeString(contracts, "proofTypeVerifiers", verifiersJson);

        string memory rolesKey = "roles";
        vm.serializeAddress(rolesKey, "owner", roles.deployer);
        vm.serializeAddress(rolesKey, "pendingOwner", d.timelock);
        vm.serializeAddress(rolesKey, "registrar", roles.registrar);
        vm.serializeAddress(rolesKey, "config", roles.config);
        string memory rolesJson = vm.serializeAddress(rolesKey, "guardian", roles.guardian);

        string memory pc = "providerConfig";
        vm.serializeBytes32(pc, "configHash", cfg.initialConfigHash);
        string memory pcJson = vm.serializeUint(pc, "providerIds", cfg.providerIds);

        string memory root = "deployment";
        vm.serializeJson(root, "{\"providers\":[]}");
        vm.serializeUint(root, "schemaVersion", 1);
        vm.serializeUint(root, "chainId", cfg.chainId);
        vm.serializeString(root, "network", cfg.network);
        vm.serializeString(root, "explorer", cfg.explorer);
        vm.serializeString(root, "gitCommit", _gitCommit());
        vm.serializeUint(root, "deployBlock", block.number);
        vm.serializeBytes32(root, "deploySalt", cfg.deploySalt);
        vm.serializeString(root, "contracts", contractsJson);
        vm.serializeString(root, "roles", rolesJson);
        vm.serializeUint(root, "reportingThresholds", cfg.reportingThresholds);
        string memory json = vm.serializeString(root, "providerConfig", pcJson);
        vm.writeJson(json, path);
        console.log("Wrote", path);
    }

    function _dirname(string memory path) internal pure returns (string memory) {
        bytes memory b = bytes(path);
        uint256 end = b.length;
        while (end > 0 && b[end - 1] != "/") end--;
        bytes memory out = new bytes(end == 0 ? 0 : end - 1);
        for (uint256 i; i < out.length; i++) {
            out[i] = b[i];
        }
        return string(out);
    }

    function _gitCommit() internal returns (string memory) {
        string[] memory cmd = new string[](3);
        cmd[0] = "git";
        cmd[1] = "rev-parse";
        cmd[2] = "HEAD";
        try vm.ffi(cmd) returns (bytes memory out) {
            // ffi hex-decodes the 40-char SHA; drop the 0x vm.toString adds back.
            return vm.replace(vm.toString(out), "0x", "");
        } catch {
            console.log("git rev-parse failed; gitCommit left empty");
            return "";
        }
    }
}
