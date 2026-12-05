// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Script, VmSafe} from "forge-std/Script.sol";

/// @title DeploymentConfig -- shared inputs and output paths for the deploy scripts
/// @notice Every chain-specific value comes from `deployments/config/<chainId>.json`
///         (selected by `block.chainid`, so no script hardcodes a chain) or from env.
///         Addresses of role holders and provider keys are env-only: the repo never
///         stores who holds a key, only the per-chain shape of the deployment.
///
///         Output: `deployments/<chainId>.json` when broadcasting,
///         `deployments/dry-run/<chainId>.json` (gitignored) when simulating, and
///         nothing under `forge test`. See deployments/README.md for the schema.
abstract contract DeploymentConfig is Script {
    /// @dev Per-chain deployment inputs read from deployments/config/<chainId>.json.
    struct ChainConfig {
        uint256 chainId;
        string network;
        string explorer;
        bytes32 deploySalt;
        bool useTimelock;
        bytes32 initialConfigHash;
        uint256[] providerIds;
        uint256[] reportingThresholds;
    }

    /// @dev Distinct holders of the deployer/owner key and the three operational roles.
    struct Roles {
        address deployer;
        address registrar;
        address config;
        address guardian;
    }

    /// @dev One test provider. `publisher` broadcasts credential roots; `credentialSigner`
    ///      (HSM-held in production) signs them; `signerPubkeyHash` commits to the
    ///      secp256k1 key that signs 0x07/0x08/0x09 signals.
    struct ProviderKeys {
        uint256 id;
        address publisher;
        address credentialSigner;
        bytes32 signerPubkeyHash;
    }

    /// @dev Chains on which the dev-only signing fallbacks refuse to run.
    function _isProductionChain(uint256 chainId) internal pure returns (bool) {
        return chainId == 1 || chainId == 8453;
    }

    function _configPath(uint256 chainId) internal pure returns (string memory) {
        return string.concat("deployments/config/", vm.toString(chainId), ".json");
    }

    /// @dev Where deployment output goes for the current forge context ("" = do not write).
    function _outputPath(uint256 chainId) internal view returns (string memory) {
        if (vm.isContext(VmSafe.ForgeContext.ScriptBroadcast) || vm.isContext(VmSafe.ForgeContext.ScriptResume)) {
            return string.concat("deployments/", vm.toString(chainId), ".json");
        }
        if (vm.isContext(VmSafe.ForgeContext.ScriptDryRun)) {
            return string.concat("deployments/dry-run/", vm.toString(chainId), ".json");
        }
        return "";
    }

    function _loadChainConfig() internal view returns (ChainConfig memory cfg) {
        string memory path = _configPath(block.chainid);
        require(vm.isFile(path), string.concat("no deployment config for this chain: ", path));
        string memory json = vm.readFile(path);

        cfg.chainId = vm.parseJsonUint(json, ".chainId");
        require(cfg.chainId == block.chainid, "config chainId does not match block.chainid");
        cfg.network = vm.parseJsonString(json, ".network");
        cfg.explorer = vm.parseJsonString(json, ".explorer");
        cfg.deploySalt = vm.envOr("DEPLOY_SALT", bytes32(bytes(vm.parseJsonString(json, ".deploySalt"))));
        cfg.useTimelock = vm.envOr("USE_TIMELOCK", vm.parseJsonBool(json, ".useTimelock"));
        cfg.initialConfigHash = vm.parseJsonBytes32(json, ".initialConfigHash");
        cfg.providerIds = vm.parseJsonUintArray(json, ".providerIds");
        cfg.reportingThresholds = vm.parseJsonUintArray(json, ".reportingThresholds");

        require(cfg.initialConfigHash != bytes32(0), "initialConfigHash must be non-zero");
        require(cfg.providerIds.length > 0, "providerIds must be non-empty");
        for (uint256 i; i < cfg.providerIds.length; i++) {
            require(cfg.providerIds[i] != 0, "providerIds must be non-zero");
            for (uint256 j; j < i; j++) {
                require(cfg.providerIds[i] != cfg.providerIds[j], "providerIds must be distinct");
            }
        }
    }

    /// @dev DEPLOYER_ADDRESS, REGISTRAR_ADDRESS, CONFIG_ADDRESS, GUARDIAN_ADDRESS; all
    ///      non-zero and pairwise distinct. The deployer stays the owner (and so implicitly
    ///      holds every role) unless the timelock handoff runs; see docs/DEPLOYMENT.md.
    function _loadRoles() internal view returns (Roles memory r) {
        r.deployer = vm.envAddress("DEPLOYER_ADDRESS");
        r.registrar = vm.envAddress("REGISTRAR_ADDRESS");
        r.config = vm.envAddress("CONFIG_ADDRESS");
        r.guardian = vm.envAddress("GUARDIAN_ADDRESS");
        _requireDistinctRoles(r);
    }

    function _requireDistinctRoles(Roles memory r) internal pure {
        address[4] memory a = [r.deployer, r.registrar, r.config, r.guardian];
        for (uint256 i; i < a.length; i++) {
            require(a[i] != address(0), "role holder must be non-zero");
            for (uint256 j; j < i; j++) {
                require(a[i] != a[j], "role holders must be distinct");
            }
        }
    }

    /// @dev PROVIDER_<id>_PUBLISHER, PROVIDER_<id>_CREDENTIAL_SIGNER and
    ///      PROVIDER_<id>_SIGNER_PUBKEY_HASH for each id in the chain config.
    function _loadProviders(ChainConfig memory cfg) internal view returns (ProviderKeys[] memory p) {
        p = new ProviderKeys[](cfg.providerIds.length);
        for (uint256 i; i < p.length; i++) {
            string memory prefix = string.concat("PROVIDER_", vm.toString(cfg.providerIds[i]), "_");
            p[i] = ProviderKeys({
                id: cfg.providerIds[i],
                publisher: vm.envAddress(string.concat(prefix, "PUBLISHER")),
                credentialSigner: vm.envAddress(string.concat(prefix, "CREDENTIAL_SIGNER")),
                signerPubkeyHash: vm.envBytes32(string.concat(prefix, "SIGNER_PUBKEY_HASH"))
            });
        }
    }

    /// @dev Publisher and credential signer are separate keys per provider, no key is
    ///      shared across providers, and no provider key doubles as a role holder.
    function _requireSeparateProviderKeys(ProviderKeys[] memory p, Roles memory r) internal pure {
        for (uint256 i; i < p.length; i++) {
            require(p[i].publisher != address(0), "provider publisher must be non-zero");
            require(p[i].credentialSigner != address(0), "provider credential signer must be non-zero");
            require(p[i].signerPubkeyHash != bytes32(0), "provider signer pubkey hash must be non-zero");
            require(p[i].publisher != p[i].credentialSigner, "publisher and credential signer must differ");
            _requireNotRoleHolder(p[i].publisher, r);
            _requireNotRoleHolder(p[i].credentialSigner, r);
            for (uint256 j; j < i; j++) {
                require(
                    p[i].publisher != p[j].publisher && p[i].publisher != p[j].credentialSigner
                        && p[i].credentialSigner != p[j].publisher && p[i].credentialSigner != p[j].credentialSigner,
                    "provider keys must not be shared across providers"
                );
                require(p[i].signerPubkeyHash != p[j].signerPubkeyHash, "signer pubkey hashes must be distinct");
            }
        }
    }

    function _requireNotRoleHolder(address a, Roles memory r) private pure {
        require(
            a != r.deployer && a != r.registrar && a != r.config && a != r.guardian,
            "provider key must not be a role holder"
        );
    }
}
