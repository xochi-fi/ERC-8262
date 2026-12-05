// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {VmSafe} from "forge-std/Script.sol";
import {DeployLogic} from "./lib/DeployLogic.sol";
import {BootstrapLogic} from "./lib/BootstrapLogic.sol";
import {PublishLogic} from "./lib/PublishLogic.sol";
import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";

/// @title DryRun -- simulate Deploy -> Bootstrap -> PublishCredentialRoot in one run
/// @notice Runs the same logic as the three production scripts against a fork, without
///         broadcasting, so a chain's config, gas and post-conditions are checked before
///         any key signs. Provider keys are throwaway dev keys derived from labels; role
///         holders come from env when set (so the CREATE2 addresses match the real
///         deployment) and from dev keys otherwise. Refuses to run with --broadcast.
///
/// Usage: make deploy-dry-run   (both chains), or
///   forge script script/DryRun.s.sol --fork-url $BASE_SEPOLIA_RPC_URL
contract DryRun is DeployLogic, BootstrapLogic, PublishLogic {
    function run() public {
        require(
            !vm.isContext(VmSafe.ForgeContext.ScriptBroadcast) && !vm.isContext(VmSafe.ForgeContext.ScriptResume),
            "DryRun uses dev keys and must never broadcast"
        );
        ChainConfig memory cfg = _loadChainConfig();
        Roles memory roles = Roles({
            deployer: vm.envOr("DEPLOYER_ADDRESS", _devAddr("deployer")),
            registrar: vm.envOr("REGISTRAR_ADDRESS", _devAddr("registrar")),
            config: vm.envOr("CONFIG_ADDRESS", _devAddr("config")),
            guardian: vm.envOr("GUARDIAN_ADDRESS", _devAddr("guardian"))
        });
        ProviderKeys[] memory providers = _devProviders(cfg);

        Deployment memory d = _deploy(cfg, roles);
        _bootstrap(d.oracle, cfg, roles, providers);
        _publishDevRoot(d.oracle, providers[0].id);
    }

    function _publishDevRoot(ERC8262Oracle oracle, uint256 providerId) internal {
        Publication memory pub = Publication({
            providerId: providerId,
            root: keccak256(abi.encodePacked("erc8262-dry-run-root", block.chainid)),
            cid: "dry-run",
            notBefore: uint64(block.timestamp),
            notAfter: uint64(block.timestamp + 1 hours)
        });
        bytes memory sig =
            _devSign(_devKey(_label("credential-signer", providerId)), _credentialRootDigest(address(oracle), pub));
        _publishCredentialRoot(oracle, pub, sig);
    }

    function _devProviders(ChainConfig memory cfg) internal pure returns (ProviderKeys[] memory p) {
        p = new ProviderKeys[](cfg.providerIds.length);
        for (uint256 i; i < p.length; i++) {
            uint256 id = cfg.providerIds[i];
            p[i] = ProviderKeys({
                id: id,
                publisher: _devAddr(_label("publisher", id)),
                credentialSigner: _devAddr(_label("credential-signer", id)),
                signerPubkeyHash: keccak256(abi.encodePacked("erc8262-dry-run-signer", id))
            });
        }
    }

    function _label(string memory role, uint256 id) internal pure returns (string memory) {
        return string.concat(role, "-", vm.toString(id));
    }

    function _devKey(string memory label) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked("erc8262-dry-run", label)));
    }

    function _devAddr(string memory label) internal pure returns (address) {
        return vm.addr(_devKey(label));
    }
}
