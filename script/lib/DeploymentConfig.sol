// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";

/// @title DeploymentConfig -- shared inputs and output paths for the deploy scripts
/// @notice Every chain-specific value comes from `deployments/config/<chainId>.json`
///         (selected by `block.chainid`, so no script hardcodes a chain) or from env.
///         Addresses of role holders and provider keys are env-only: the repo never
///         stores who holds a key, only the per-chain shape of the deployment.
///
///         Output: only `RecordDeployment.s.sol` writes `deployments/<chainId>.json`,
///         from verified on-chain state after the broadcast; `DryRun.s.sol` writes a
///         preview to `deployments/dry-run/<chainId>.json` (gitignored). Schema:
///         deployments/README.md.
abstract contract DeploymentConfig is Script {
    /// @dev Per-chain deployment inputs read from deployments/config/<chainId>.json.
    struct ChainConfig {
        uint256 chainId;
        string network;
        string explorer;
        bytes32 deploySalt;
        bool useTimelock;
        /// @dev Absent reads as false; no env override, so only the committed config enables it
        bool deploySettlementRegistry;
        bytes32 initialConfigHash;
        uint256[] providerIds;
        /// @dev provider_set_hash values Bootstrap binds to `initialConfigHash`
        ProviderSet[] providerSetHashes;
        uint256[] reportingThresholds;
    }

    /// @dev One registered provider set. Fields in alphabetical order: forge decodes JSON
    ///      objects by sorted key. `label` names the set (e.g. "provider-1-single",
    ///      "providers-1-2-3-canonical"); `hash` is H_provider_set(provider_ids, weights).
    struct ProviderSet {
        bytes32 hash;
        string label;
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

    /// @dev BN254 scalar field modulus. Every value a circuit exposes as a public input
    ///      (config hash, provider set hash, signer pubkey hash, merkle / credential root,
    ///      threshold) is a
    ///      field element; a registry entry >= r could never be matched by a proof.
    /// @dev circuits/pattern/src/main.nr MAX_REPORTING_THRESHOLD (XIP-1 O3); scripts/parity-check.py
    ///      pins it to the circuit and to SettlementRegistry.
    uint256 internal constant PATTERN_MAX_REPORTING_THRESHOLD = 204962515653461695;

    uint256 internal constant FR_MODULUS =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @dev The only chains on which the raw dev signing key may be used: Base Sepolia,
    ///      Ethereum Sepolia and local anvil. An allowlist, so a new chain is refused by default.
    function _isDevSigningChain(uint256 chainId) internal pure returns (bool) {
        return chainId == 84532 || chainId == 11155111 || chainId == 31337;
    }

    function _requireField(bytes32 value, string memory what) internal pure {
        require(uint256(value) < FR_MODULUS, string.concat(what, " must be a BN254 field element (< r)"));
    }

    /// @dev Virtual so the test harness can point it away from the committed address files.
    function _deploymentPath(uint256 chainId) internal view virtual returns (string memory) {
        return string.concat("deployments/", vm.toString(chainId), ".json");
    }

    /// @dev True when deployments/<chainId>.json records a completed Bootstrap.
    function _bootstrapRecorded(uint256 chainId) internal view returns (bool) {
        string memory path = _deploymentPath(chainId);
        if (!vm.isFile(path)) return false;
        string memory json = vm.readFile(path);
        return vm.keyExistsJson(json, ".providers[0]");
    }

    /// @dev (HEAD commit, whether tracked or untracked-but-not-ignored files differ from it).
    ///      broadcast/ and deployments/ are excluded: the deploy itself writes there.
    function _gitState() internal returns (string memory commit, bool dirty) {
        string[] memory head = new string[](3);
        head[0] = "git";
        head[1] = "rev-parse";
        head[2] = "HEAD";
        // ffi hex-decodes the 40-char SHA; drop the 0x vm.toString adds back.
        commit = vm.replace(vm.toString(vm.ffi(head)), "0x", "");
        string[] memory status = new string[](6);
        status[0] = "git";
        status[1] = "status";
        status[2] = "--porcelain";
        status[3] = "--";
        status[4] = ":!broadcast";
        status[5] = ":!deployments";
        dirty = vm.ffi(status).length != 0;
    }

    function _configPath(uint256 chainId) internal pure returns (string memory) {
        return string.concat("deployments/config/", vm.toString(chainId), ".json");
    }

    /// @dev Absent key reads as false, so a config that omits a switch fails closed.
    function _boolOrFalse(string memory json, string memory key) internal view returns (bool) {
        return vm.keyExistsJson(json, key) && vm.parseJsonBool(json, key);
    }

    function _loadChainConfig() internal view returns (ChainConfig memory) {
        string memory path = _configPath(block.chainid);
        require(vm.isFile(path), string.concat("no deployment config for this chain: ", path));
        return _parseChainConfig(vm.readFile(path));
    }

    /// @dev Unknown keys revert, so a typo'd switch cannot read as absent.
    function _requireKnownKeys(string memory json) internal pure {
        string[10] memory known = [
            "chainId",
            "network",
            "explorer",
            "deploySalt",
            "useTimelock",
            "deploySettlementRegistry",
            "initialConfigHash",
            "providerIds",
            "providerSetHashes",
            "reportingThresholds"
        ];
        string[] memory keys = vm.parseJsonKeys(json, "$");
        for (uint256 i; i < keys.length; i++) {
            bool ok;
            for (uint256 j; j < known.length && !ok; j++) {
                ok = keccak256(bytes(keys[i])) == keccak256(bytes(known[j]));
            }
            require(ok, string.concat("unknown config key: ", keys[i]));
        }
    }

    function _parseChainConfig(string memory json) internal view returns (ChainConfig memory cfg) {
        _requireKnownKeys(json);
        cfg.chainId = vm.parseJsonUint(json, ".chainId");
        require(cfg.chainId == block.chainid, "config chainId does not match block.chainid");
        cfg.network = vm.parseJsonString(json, ".network");
        cfg.explorer = vm.parseJsonString(json, ".explorer");
        cfg.deploySalt = vm.envOr("DEPLOY_SALT", bytes32(bytes(vm.parseJsonString(json, ".deploySalt"))));
        cfg.useTimelock = vm.envOr("USE_TIMELOCK", vm.parseJsonBool(json, ".useTimelock"));
        cfg.deploySettlementRegistry = _boolOrFalse(json, ".deploySettlementRegistry");
        // Out of audit scope (docs/audit/scope.md): test chains only.
        require(
            !cfg.deploySettlementRegistry || _isDevSigningChain(cfg.chainId),
            "deploySettlementRegistry: test chains only until the registry is audited"
        );
        cfg.initialConfigHash = vm.parseJsonBytes32(json, ".initialConfigHash");
        cfg.providerIds = vm.parseJsonUintArray(json, ".providerIds");
        ProviderSet[] memory sets = abi.decode(vm.parseJson(json, ".providerSetHashes"), (ProviderSet[]));
        cfg.providerSetHashes = sets;
        cfg.reportingThresholds = vm.parseJsonUintArray(json, ".reportingThresholds");

        require(cfg.initialConfigHash != bytes32(0), "initialConfigHash must be non-zero");
        _requireField(cfg.initialConfigHash, "initialConfigHash");
        // reportingThresholds[j] is jurisdiction j's (0 = EU .. 4 = UAE); 0 leaves j unset.
        require(cfg.reportingThresholds.length <= 5, "reportingThresholds: at most 5 jurisdictions (0-4)");
        for (uint256 i; i < cfg.reportingThresholds.length; i++) {
            require(
                cfg.reportingThresholds[i] <= PATTERN_MAX_REPORTING_THRESHOLD,
                "reportingThresholds: above the pattern circuit's MAX_REPORTING_THRESHOLD"
            );
        }
        require(cfg.providerSetHashes.length > 0, "providerSetHashes must be non-empty");
        for (uint256 i; i < cfg.providerSetHashes.length; i++) {
            bytes32 h = cfg.providerSetHashes[i].hash;
            require(h != bytes32(0), "providerSetHashes must be non-zero");
            require(bytes(cfg.providerSetHashes[i].label).length > 0, "providerSetHashes need a label");
            _requireField(h, "providerSetHashes");
            for (uint256 j; j < i; j++) {
                require(h != cfg.providerSetHashes[j].hash, "providerSetHashes must be distinct");
            }
        }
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
            _requireField(p[i].signerPubkeyHash, "provider signer pubkey hash");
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
