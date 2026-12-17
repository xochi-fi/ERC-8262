// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {DeploymentConfig} from "../script/lib/DeploymentConfig.sol";
import {DeployLogic} from "../script/lib/DeployLogic.sol";
import {RecordLogic} from "../script/lib/RecordLogic.sol";
import {BootstrapLogic} from "../script/lib/BootstrapLogic.sol";
import {PublishLogic} from "../script/lib/PublishLogic.sol";
import {ProviderSetLogic} from "../script/lib/ProviderSetLogic.sol";
import {ERC8262Verifier} from "../src/ERC8262Verifier.sol";
import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";
import {OracleValidation} from "../src/libraries/OracleValidation.sol";
import {Timelock} from "../src/Timelock.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";

/// @dev Exposes the script logic with explicit parameters. forge runs tests in parallel in
///      one process, so tests must not set env vars to differing values; every test sets
///      the same operator env (`_setEnv`) and varies inputs through this harness instead.
contract ScriptHarness is RecordLogic, BootstrapLogic, PublishLogic, ProviderSetLogic {
    /// @dev Never the committed deployments/<chainId>.json: those record the live testnet
    ///      Bootstrap, which would make every BOOTSTRAP_RESUME test hit the recorded refusal.
    string internal addressFile = "deployments/test-harness-none.json";

    function setAddressFile(string memory path) external {
        addressFile = path;
    }

    /// @dev Use the scripts' own path, deployments/<chainId>.json (the committed files).
    bool internal useScriptPath;

    function useScriptAddressFile() external {
        useScriptPath = true;
    }

    function _deploymentPath(uint256 chainId) internal view override returns (string memory) {
        return useScriptPath ? super._deploymentPath(chainId) : addressFile;
    }

    function deploy(bool useTimelock, bytes32 salt) external returns (Deployment memory) {
        ChainConfig memory cfg = _loadChainConfig();
        cfg.useTimelock = useTimelock;
        cfg.deploySalt = salt;
        return _deploy(cfg, _loadRoles());
    }

    function deployWithRoles(Roles memory roles) external returns (Deployment memory) {
        return _deploy(_loadChainConfig(), roles);
    }

    function deployWithRegistryFlag(bool registry, bytes32 salt) external returns (Deployment memory) {
        ChainConfig memory cfg = _loadChainConfig();
        cfg.deploySettlementRegistry = registry;
        cfg.deploySalt = salt;
        return _deploy(cfg, _loadRoles());
    }

    function locateWithRegistryFlag(bool registry, bytes32 salt) external returns (Deployment memory) {
        ChainConfig memory cfg = _loadChainConfig();
        cfg.deploySettlementRegistry = registry;
        cfg.deploySalt = salt;
        return _locate(cfg, _loadRoles(), false);
    }

    function parseChainConfig(string memory json) external view returns (ChainConfig memory) {
        return _parseChainConfig(json);
    }

    function bootstrap(ERC8262Oracle oracle) external {
        ChainConfig memory cfg = _loadChainConfig();
        _bootstrap(oracle, cfg, _loadRoles(), _loadProviders(cfg), false);
    }

    function bootstrapResume(ERC8262Oracle oracle) external {
        ChainConfig memory cfg = _loadChainConfig();
        _bootstrap(oracle, cfg, _loadRoles(), _loadProviders(cfg), true);
    }

    function bootstrapWithThresholds(ERC8262Oracle oracle, uint256[] memory thresholds) external {
        ChainConfig memory cfg = _loadChainConfig();
        cfg.reportingThresholds = thresholds;
        _bootstrap(oracle, cfg, _loadRoles(), _loadProviders(cfg), false);
    }

    function bootstrapWith(ERC8262Oracle oracle, ProviderKeys[] memory p) external {
        _bootstrap(oracle, _loadChainConfig(), _loadRoles(), p, false);
    }

    function locate(bytes32 salt) external returns (Deployment memory) {
        ChainConfig memory cfg = _loadChainConfig();
        cfg.deploySalt = salt;
        return _locate(cfg, _loadRoles(), false);
    }

    /// @dev Stand-in for the RPC's `eth_getCode` in `_locate(.., onChain = true)`.
    bytes internal chainCode;

    function locateOnChain(bytes32 salt, bytes memory code) external returns (Deployment memory) {
        chainCode = code;
        ChainConfig memory cfg = _loadChainConfig();
        cfg.deploySalt = salt;
        return _locate(cfg, _loadRoles(), true);
    }

    function _chainCode(address) internal view override returns (bytes memory) {
        return chainCode;
    }

    function registeredProviders(ERC8262Oracle oracle) external view returns (ProviderKeys[] memory) {
        return _registeredProviders(oracle, _loadProviders(_loadChainConfig()));
    }

    function bindProviderSets(ERC8262Oracle oracle, bytes32 configHash, string memory raw) external {
        _bindProviderSets(oracle, configHash, _parseProviderSets(raw), _loadRoles().registrar);
    }

    function registeredProviderSets(ERC8262Oracle oracle) external view returns (ProviderSet[] memory) {
        return _registeredProviderSets(oracle, _loadChainConfig());
    }

    function providers() external view returns (ProviderKeys[] memory) {
        return _loadProviders(_loadChainConfig());
    }

    function publish(ERC8262Oracle oracle, Publication memory pub, bytes memory sig) external {
        _publishCredentialRoot(oracle, pub, sig);
    }

    function devSign(uint256 key, bytes32 digest) external view returns (bytes memory) {
        return _devSign(key, digest);
    }

    function digest(address oracle, Publication memory pub) external view returns (bytes32) {
        return _credentialRootDigest(oracle, pub);
    }
}

/// @dev Env plumbing shared by the deploy-script tests.
abstract contract DeployScriptsBase is Test {
    uint256 internal constant BASE_SEPOLIA = 84532;
    uint256 internal constant SEPOLIA = 11155111;
    bytes32 internal constant CONFIG_HASH = 0x18574f427f33c6c77af53be06544bd749c9a1db855599d950af61ea613df8405;
    /// @dev deployments/config/<chainId>.json providerSetHashes[0]: the SDK single-provider set.
    bytes32 internal constant PROVIDER_SET_HASH = 0x14b6becf762f80a24078e62fc9a7eca246b8e406d19962dda817b173f30a94b2;
    /// @dev providerSetHashes[1]: the config's canonical set, expansion {1, 2, 3} under its weights
    ///      (circuits/shared providers.nr vector); what COMPLIANCE_MULTI_SIGNED proofs carry.
    bytes32 internal constant CANONICAL_PROVIDER_SET_HASH =
        0x1e31e80def51dadadb4125509d0359354b07c3b09f6ff28f555e0db6ff236f5b;

    address internal deployer = makeAddr("deployer");
    address internal registrar = makeAddr("registrar");
    address internal configHolder = makeAddr("config");
    address internal guardian = makeAddr("guardian");
    address internal proposer = makeAddr("proposer");
    ScriptHarness internal h;

    function _publisher(uint256 id) internal returns (address) {
        return makeAddr(string.concat("publisher-", vm.toString(id)));
    }

    function _credentialSignerKey(uint256 id) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked("credential-signer", id)));
    }

    uint256 internal constant FR_MODULUS =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @dev Real signer hashes and roots are Pedersen outputs, i.e. field elements.
    function _field(bytes32 v) internal pure returns (bytes32) {
        return bytes32(uint256(v) % FR_MODULUS);
    }

    function _signerPubkeyHash(uint256 id) internal pure returns (bytes32) {
        return _field(keccak256(abi.encodePacked("signer-pubkey", id)));
    }

    /// @dev Identical in every test (see ScriptHarness).
    function _setEnv() internal {
        vm.setEnv("DEPLOYER_ADDRESS", vm.toString(deployer));
        vm.setEnv("REGISTRAR_ADDRESS", vm.toString(registrar));
        vm.setEnv("CONFIG_ADDRESS", vm.toString(configHolder));
        vm.setEnv("GUARDIAN_ADDRESS", vm.toString(guardian));
        vm.setEnv("TIMELOCK_PROPOSER", vm.toString(proposer));
        for (uint256 id = 1; id <= 3; id++) {
            string memory p = string.concat("PROVIDER_", vm.toString(id), "_");
            vm.setEnv(string.concat(p, "PUBLISHER"), vm.toString(_publisher(id)));
            vm.setEnv(string.concat(p, "CREDENTIAL_SIGNER"), vm.toString(vm.addr(_credentialSignerKey(id))));
            vm.setEnv(string.concat(p, "SIGNER_PUBKEY_HASH"), vm.toString(_signerPubkeyHash(id)));
        }
        h = new ScriptHarness();
    }

    function _deploy(uint256 chainId, bool useTimelock) internal returns (DeployLogic.Deployment memory) {
        vm.chainId(chainId);
        return h.deploy(useTimelock, bytes32("test-salt"));
    }

    function _pub(uint256 providerId, bytes32 root) internal view returns (PublishLogic.Publication memory) {
        return PublishLogic.Publication({
            providerId: providerId,
            root: root,
            cid: "bafy-test",
            notBefore: uint64(block.timestamp),
            notAfter: uint64(block.timestamp + 1 hours)
        });
    }

    function _sign(uint256 key, address oracle, PublishLogic.Publication memory pub)
        internal
        view
        returns (bytes memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, h.digest(oracle, pub));
        return abi.encodePacked(r, s, v);
    }
}

/// @notice Deploy -> Bootstrap -> publish a credential root on both testnet chain configs.
contract DeployScriptsTest is DeployScriptsBase {
    function setUp() public {
        _setEnv();
    }

    function _fullRun(uint256 chainId) internal {
        DeployLogic.Deployment memory d = _deploy(chainId, false);
        ERC8262Oracle oracle = d.oracle;

        assertEq(oracle.providerConfigHash(), CONFIG_HASH);
        assertEq(oracle.getProviderConfigExpansion(CONFIG_HASH).length, 3);
        assertTrue(oracle.hasRole(oracle.REGISTRAR_ROLE(), registrar));
        assertTrue(oracle.hasRole(oracle.CONFIG_ROLE(), configHolder));
        assertTrue(oracle.hasRole(oracle.GUARDIAN_ROLE(), guardian));
        assertFalse(oracle.hasRole(oracle.REGISTRAR_ROLE(), guardian));
        assertTrue(d.verifier.hasRole(d.verifier.CONFIG_ROLE(), configHolder));
        assertEq(address(d.settlementRegistry.oracle()), address(oracle));
        assertEq(d.verifier.owner(), deployer);

        h.bootstrap(oracle);
        for (uint256 id = 1; id <= 3; id++) {
            assertEq(oracle.getProviderPublisher(id), _publisher(id));
            assertEq(oracle.getCredentialSigner(id), vm.addr(_credentialSignerKey(id)));
            assertEq(oracle.signerProvider(_signerPubkeyHash(id)), id);
        }
        assertTrue(oracle.isValidReportingThreshold(bytes32(uint256(10000))));
        assertTrue(oracle.isValidProviderSetHash(CONFIG_HASH, PROVIDER_SET_HASH));
        assertTrue(oracle.isValidProviderSetHash(CONFIG_HASH, CANONICAL_PROVIDER_SET_HASH));

        PublishLogic.Publication memory pub = _pub(2, _field(keccak256("root")));
        h.publish(oracle, pub, _sign(_credentialSignerKey(2), address(oracle), pub));
        assertTrue(oracle.isValidCredentialRoot(pub.root));
        assertEq(oracle.getCredentialRoot(pub.root).providerId, 2);
    }

    function test_baseSepolia_deployBootstrapPublish() public {
        _fullRun(BASE_SEPOLIA);
    }

    function test_sepolia_deployBootstrapPublish() public {
        _fullRun(SEPOLIA);
    }

    /// @dev The entry points read the same env; Deploy.run() must match the harness path.
    function test_deployScriptEntryPoint() public {
        vm.chainId(BASE_SEPOLIA);
        DeployLogic.Deployment memory d = new Deploy().run();
        assertEq(d.oracle.providerConfigHash(), CONFIG_HASH);
        assertTrue(d.oracle.hasRole(d.oracle.REGISTRAR_ROLE(), registrar));
    }

    function test_bootstrap_isRerunnable() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        h.bootstrap(d.oracle);
    }

    function test_deploy_revertsOnChainWithoutConfig() public {
        vm.chainId(8453);
        vm.expectRevert(bytes("no deployment config for this chain: deployments/config/8453.json"));
        h.deploy(false, bytes32("x"));
    }

    function test_deploy_revertsWhenRolesShareAnAddress() public {
        vm.chainId(BASE_SEPOLIA);
        DeployLogic.Roles memory roles =
            DeploymentConfig.Roles({deployer: deployer, registrar: registrar, config: registrar, guardian: guardian});
        vm.expectRevert(bytes("role holders must be distinct"));
        h.deployWithRoles(roles);
    }

    function test_bootstrap_revertsWhenPublisherIsCredentialSigner() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        DeploymentConfig.ProviderKeys[] memory p = h.providers();
        p[0].publisher = p[0].credentialSigner;
        vm.expectRevert(bytes("publisher and credential signer must differ"));
        h.bootstrapWith(d.oracle, p);
    }

    function test_bootstrap_revertsWhenProviderKeyIsRoleHolder() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        DeploymentConfig.ProviderKeys[] memory p = h.providers();
        p[2].publisher = registrar;
        vm.expectRevert(bytes("provider key must not be a role holder"));
        h.bootstrapWith(d.oracle, p);
    }

    function test_bootstrap_revertsWhenKeyIsSharedAcrossProviders() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        DeploymentConfig.ProviderKeys[] memory p = h.providers();
        p[1].credentialSigner = p[0].credentialSigner;
        vm.expectRevert(bytes("provider keys must not be shared across providers"));
        h.bootstrapWith(d.oracle, p);
    }

    function test_publish_rejectsSignatureFromWrongKey() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        PublishLogic.Publication memory pub = _pub(1, _field(keccak256("root")));
        // Provider 2's signer cannot publish for provider 1.
        bytes memory sig = _sign(_credentialSignerKey(2), address(d.oracle), pub);
        vm.expectRevert(bytes("signature does not recover to the registered credential signer"));
        h.publish(d.oracle, pub, sig);
    }

    function test_publish_devKeyFallback() public {
        DeployLogic.Deployment memory d = _deploy(SEPOLIA, false);
        h.bootstrap(d.oracle);
        PublishLogic.Publication memory pub = _pub(3, _field(keccak256("root")));
        h.publish(d.oracle, pub, h.devSign(_credentialSignerKey(3), h.digest(address(d.oracle), pub)));
        assertTrue(d.oracle.isValidCredentialRoot(pub.root));
    }

    function test_publish_devKeyRefusedOffAllowlist() public {
        uint256[5] memory chains = [uint256(1), 8453, 10, 42161, 11155420];
        for (uint256 i; i < chains.length; i++) {
            vm.chainId(chains[i]);
            vm.expectRevert(bytes("dev credential signer refused: chain is not an allowlisted test chain"));
            h.devSign(1, bytes32(uint256(1)));
        }
    }

    function test_publish_devKeyAllowedOnTestChains() public {
        uint256[3] memory chains = [uint256(84532), 11155111, 31337];
        for (uint256 i; i < chains.length; i++) {
            vm.chainId(chains[i]);
            assertEq(h.devSign(1, bytes32(uint256(1))).length, 65);
        }
    }

    function test_publish_rejectsNonFieldRoot() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        PublishLogic.Publication memory pub = _pub(1, bytes32(FR_MODULUS));
        bytes memory sig = _sign(_credentialSignerKey(1), address(d.oracle), pub);
        vm.expectRevert(bytes("credential root must be a BN254 field element (< r)"));
        h.publish(d.oracle, pub, sig);
    }

    function test_bootstrap_rejectsNonFieldSignerHash() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        DeploymentConfig.ProviderKeys[] memory p = h.providers();
        p[1].signerPubkeyHash = bytes32(uint256(_signerPubkeyHash(2)) + FR_MODULUS);
        vm.expectRevert(bytes("provider signer pubkey hash must be a BN254 field element (< r)"));
        h.bootstrapWith(d.oracle, p);
    }

    // ---- Re-running Bootstrap never undoes a revocation or rotation (review finding) ----

    /// @dev The reviewer's case: revoke provider 2's signer hash and the threshold, then
    ///      re-run Bootstrap with the same env. It must refuse, and nothing comes back.
    function test_bootstrap_rerunDoesNotRestoreRevokedEntries() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        vm.startPrank(registrar);
        d.oracle.revokeSignerPubkeyHash(_signerPubkeyHash(2));
        d.oracle.revokeReportingThreshold(bytes32(uint256(10000)));
        vm.stopPrank();

        vm.expectRevert(bytes("provider 2 signer pubkey hash is not registered (revoked?); not restoring"));
        h.bootstrap(d.oracle);
        assertEq(d.oracle.signerProvider(_signerPubkeyHash(2)), 0);
        assertFalse(d.oracle.isValidReportingThreshold(bytes32(uint256(10000))));
    }

    function test_bootstrap_rerunDoesNotRestoreRevokedProviderSet() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        vm.prank(registrar);
        d.oracle.revokeProviderSetHash(CONFIG_HASH, PROVIDER_SET_HASH);

        vm.expectRevert(bytes("provider set hash is not registered (revoked?); not restoring"));
        h.bootstrap(d.oracle);
        assertFalse(d.oracle.isValidProviderSetHash(CONFIG_HASH, PROVIDER_SET_HASH));
    }

    function test_bootstrap_rerunDoesNotRestoreRevokedThreshold() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        vm.prank(registrar);
        d.oracle.revokeReportingThreshold(bytes32(uint256(10000)));

        vm.expectRevert(bytes("jurisdiction 0 threshold differs from config (revoked or rotated); not restoring"));
        h.bootstrap(d.oracle);
        assertFalse(d.oracle.isValidReportingThreshold(bytes32(uint256(10000))));
    }

    /// @dev Governance moved jurisdiction 0 to another value: Bootstrap must not move it back.
    function test_bootstrap_rerunDoesNotUndoThresholdRotation() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        vm.prank(registrar);
        d.oracle.registerReportingThreshold(0, bytes32(uint256(20000)));

        vm.expectRevert(bytes("jurisdiction 0 threshold differs from config (revoked or rotated); not restoring"));
        h.bootstrap(d.oracle);
        assertEq(d.oracle.jurisdictionReportingThreshold(0), bytes32(uint256(20000)));
    }

    /// @dev A 0 entry leaves that jurisdiction unset, so UK (2) can be configured alone.
    function test_bootstrap_zeroThresholdSkipsJurisdiction() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        uint256[] memory thresholds = new uint256[](3);
        thresholds[2] = 15000;
        h.bootstrapWithThresholds(d.oracle, thresholds);
        assertEq(d.oracle.jurisdictionReportingThreshold(0), bytes32(0));
        assertEq(d.oracle.jurisdictionReportingThreshold(1), bytes32(0));
        assertEq(d.oracle.jurisdictionReportingThreshold(2), bytes32(uint256(15000)));
        assertFalse(d.oracle.isValidReportingThreshold(bytes32(0)));
    }

    /// @dev The dev credential signer rotated to the HSM key must stay rotated.
    function test_bootstrap_rerunDoesNotUndoCredentialSignerRotation() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        address hsmSigner = makeAddr("hsm-signer-1");
        vm.prank(registrar);
        d.oracle.setCredentialSigner(1, hsmSigner);

        vm.expectRevert(bytes("provider 1 credential signer differs on-chain (rotated?); not overwriting"));
        h.bootstrap(d.oracle);
        assertEq(d.oracle.getCredentialSigner(1), hsmSigner);
    }

    function test_bootstrap_rerunDoesNotRestoreClearedPublisher() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        vm.prank(registrar);
        d.oracle.setProviderPublisher(3, address(0));

        vm.expectRevert(bytes("provider 3 publisher is unset on a bootstrapped Oracle; not restoring"));
        h.bootstrap(d.oracle);
        assertEq(d.oracle.getProviderPublisher(3), address(0));
    }

    /// @dev A first run that stopped partway is refused without resume, finished with it.
    function test_bootstrap_resumeFinishesPartialFirstRun() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        vm.prank(registrar);
        d.oracle.setProviderPublisher(1, _publisher(1));

        vm.expectRevert(bytes("provider 1 credential signer is unset on a bootstrapped Oracle; not restoring"));
        h.bootstrap(d.oracle);

        h.bootstrapResume(d.oracle);
        assertEq(d.oracle.signerProvider(_signerPubkeyHash(3)), 3);
    }

    /// @dev Resume still refuses a value that differs from env.
    function test_bootstrap_resumeDoesNotOverwrite() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        address other = makeAddr("other-publisher");
        vm.prank(registrar);
        d.oracle.setProviderPublisher(2, other);

        vm.expectRevert(bytes("provider 2 publisher differs on-chain; not overwriting"));
        h.bootstrapResume(d.oracle);
    }

    /// @dev Resume is refused once the address file records a completed Bootstrap.
    ///      Read-only fixture: nothing to clean up when the test fails.
    function test_bootstrap_resumeRefusedWhenRecorded() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.setAddressFile("test/fixtures/deployments/bootstrap-recorded.json");

        vm.expectRevert(bytes("BOOTSTRAP_RESUME refused: the address file records a completed Bootstrap"));
        h.bootstrapResume(d.oracle);
    }

    /// @dev The committed deployments/84532.json and 11155111.json record the live
    ///      Bootstrap, so BOOTSTRAP_RESUME can never write to the live Oracles.
    function test_bootstrap_committedAddressFilesBlockResume() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        uint256[2] memory chains = [BASE_SEPOLIA, SEPOLIA];
        h.useScriptAddressFile();
        for (uint256 i; i < chains.length; i++) {
            vm.chainId(chains[i]);
            vm.expectRevert(bytes("BOOTSTRAP_RESUME refused: the address file records a completed Bootstrap"));
            h.bootstrapResume(d.oracle);
        }
    }

    // ---- The address file is built from live state only (review finding) ----

    function test_record_locatesDeployedContracts() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        DeployLogic.Deployment memory located = h.locate(bytes32("test-salt"));
        assertEq(address(located.verifier), address(d.verifier));
        assertEq(address(located.oracle), address(d.oracle));
        assertEq(address(located.settlementRegistry), address(d.settlementRegistry));
        for (uint256 i; i < 9; i++) {
            assertEq(located.typeVerifiers[i], d.typeVerifiers[i]);
        }
    }

    /// @dev #76 review MEDIUM: forge deploys a missing linked library into the simulation, so
    ///      RecordDeployment must read the library's code from the chain. Empty or different
    ///      code there is refused; the code this build links is accepted.
    function test_record_requiresOracleValidationOnChain() public {
        _deploy(BASE_SEPOLIA, false);
        address lib = address(OracleValidation);

        vm.expectRevert(bytes("OracleValidation has no code on chain (only in the simulation): not deployed"));
        h.locateOnChain(bytes32("test-salt"), "");
        vm.expectRevert(bytes("OracleValidation code on chain differs from this build"));
        h.locateOnChain(bytes32("test-salt"), hex"00");

        DeployLogic.Deployment memory located = h.locateOnChain(bytes32("test-salt"), lib.code);
        assertGt(address(located.oracle).code.length, 0);
    }

    // ---- deploySettlementRegistry ----

    function test_deploy_skipsSettlementRegistryWhenOff() public {
        vm.chainId(BASE_SEPOLIA);
        DeployLogic.Deployment memory d = h.deployWithRegistryFlag(false, bytes32("no-registry"));
        assertEq(address(d.settlementRegistry), address(0));
        // Nothing at the registry's CREATE2 address.
        vm.expectRevert(bytes("SettlementRegistry has no code at its expected address: not deployed"));
        h.locateWithRegistryFlag(true, bytes32("no-registry"));
        DeployLogic.Deployment memory located = h.locateWithRegistryFlag(false, bytes32("no-registry"));
        assertEq(address(located.oracle), address(d.oracle));
        assertEq(address(located.settlementRegistry), address(0));
    }

    string internal constant REGISTRY_ON = "\"deploySettlementRegistry\": true,";

    function _baseSepoliaJson() internal view returns (string memory) {
        return vm.readFile("deployments/config/84532.json");
    }

    function test_config_registryFlagReadFromFileAbsentIsFalse() public {
        vm.chainId(BASE_SEPOLIA);
        string memory json = _baseSepoliaJson();
        assertTrue(h.parseChainConfig(json).deploySettlementRegistry);
        assertFalse(h.parseChainConfig(vm.replace(json, REGISTRY_ON, "")).deploySettlementRegistry);
    }

    function test_config_registryRefusedOffTestChains() public {
        vm.chainId(8453);
        string memory json = vm.replace(_baseSepoliaJson(), "\"chainId\": 84532", "\"chainId\": 8453");
        vm.expectRevert(bytes("deploySettlementRegistry: test chains only until the registry is audited"));
        h.parseChainConfig(json);
        assertFalse(h.parseChainConfig(vm.replace(json, REGISTRY_ON, "")).deploySettlementRegistry);
    }

    function test_config_rejectsThresholdAboveCircuitMax() public {
        vm.chainId(BASE_SEPOLIA);
        string memory json = vm.replace(
            _baseSepoliaJson(), "\"reportingThresholds\": [10000]", "\"reportingThresholds\": [204962515653461696]"
        );
        vm.expectRevert(bytes("reportingThresholds: above the pattern circuit's MAX_REPORTING_THRESHOLD"));
        h.parseChainConfig(json);
    }

    function test_config_rejectsMoreThanFiveThresholds() public {
        vm.chainId(BASE_SEPOLIA);
        string memory json = vm.replace(
            _baseSepoliaJson(), "\"reportingThresholds\": [10000]", "\"reportingThresholds\": [1, 1, 1, 1, 1, 1]"
        );
        vm.expectRevert(bytes("reportingThresholds: at most 5 jurisdictions (0-4)"));
        h.parseChainConfig(json);
    }

    function test_config_rejectsUnknownKey() public {
        vm.chainId(BASE_SEPOLIA);
        string memory json = vm.replace(_baseSepoliaJson(), "deploySettlementRegistry", "deploySettlementRegistery");
        vm.expectRevert(bytes("unknown config key: deploySettlementRegistery"));
        h.parseChainConfig(json);
    }

    /// @dev Nothing deployed under this salt: no address file can be produced.
    function test_record_refusesWithoutCode() public {
        vm.chainId(BASE_SEPOLIA);
        vm.expectRevert(bytes("ERC8262Verifier has no code at its expected address: not deployed"));
        h.locate(bytes32("never-deployed"));
    }

    function test_record_providersEmptyBeforeBootstrapAndFullAfter() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        assertEq(h.registeredProviders(d.oracle).length, 0);
        h.bootstrap(d.oracle);
        assertEq(h.registeredProviders(d.oracle).length, 3);
    }

    function test_record_providerSetsEmptyBeforeBootstrapAndFullAfter() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        assertEq(h.registeredProviderSets(d.oracle).length, 0);
        h.bootstrap(d.oracle);
        DeploymentConfig.ProviderSet[] memory sets = h.registeredProviderSets(d.oracle);
        assertEq(sets.length, 2);
        assertEq(sets[0].hash, PROVIDER_SET_HASH);
        assertEq(sets[0].label, "provider-1-single");
        assertEq(sets[1].hash, CANONICAL_PROVIDER_SET_HASH);
        assertEq(sets[1].label, "providers-1-2-3-canonical");
    }

    function test_record_refusesPartialProviders() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        vm.prank(registrar);
        d.oracle.revokeSignerPubkeyHash(_signerPubkeyHash(2));
        vm.expectRevert(bytes("providers partially registered on-chain; finish Bootstrap first"));
        h.registeredProviders(d.oracle);
    }

    // ---- Config rotation: the REGISTRAR binds the new config's provider sets (review F3) ----

    function _rotate(ERC8262Oracle oracle) internal returns (bytes32 next) {
        next = _field(keccak256("rotated-config"));
        vm.prank(configHolder);
        oracle.updateProviderConfig(next, "ipfs://rotated", _ids());
    }

    function _ids() internal pure returns (uint256[] memory ids) {
        ids = new uint256[](3);
        ids[0] = 1;
        ids[1] = 2;
        ids[2] = 3;
    }

    string internal constant ROTATED_SETS = "provider-1-single=0x0000000000000000000000000000000000000000000000000000000000000a11,"
        "providers-1-2-3-canonical=0x0000000000000000000000000000000000000000000000000000000000000b22";

    function test_registerProviderSets_bindsRotatedConfig() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        bytes32 next = _rotate(d.oracle);
        bytes32 single = bytes32(uint256(0xa11));
        bytes32 canonical = bytes32(uint256(0xb22));
        assertFalse(d.oracle.isValidProviderSetHash(next, canonical));

        h.bindProviderSets(d.oracle, next, ROTATED_SETS);
        assertTrue(d.oracle.isValidProviderSetHash(next, single));
        assertTrue(d.oracle.isValidProviderSetHash(next, canonical));
        // The old config's bindings are untouched; a re-run is a no-op.
        assertTrue(d.oracle.isValidProviderSetHash(CONFIG_HASH, CANONICAL_PROVIDER_SET_HASH));
        h.bindProviderSets(d.oracle, next, ROTATED_SETS);
    }

    function test_registerProviderSets_refusesBeforeRotation() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        vm.expectRevert(bytes("config hash is not a valid config on this Oracle"));
        h.bindProviderSets(d.oracle, _field(keccak256("rotated-config")), ROTATED_SETS);
    }

    function test_registerProviderSets_refusesRevokedSet() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        h.bootstrap(d.oracle);
        bytes32 next = _rotate(d.oracle);
        h.bindProviderSets(d.oracle, next, ROTATED_SETS);
        vm.prank(registrar);
        d.oracle.revokeProviderSetHash(next, bytes32(uint256(0xb22)));

        vm.expectRevert(
            bytes("provider set providers-1-2-3-canonical is revoked under this config; not re-registering")
        );
        h.bindProviderSets(d.oracle, next, ROTATED_SETS);
    }

    function test_registerProviderSets_refusesMalformedEntry() public {
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, false);
        vm.expectRevert(bytes("PROVIDER_SETS entries must be label=0xhash"));
        h.bindProviderSets(d.oracle, CONFIG_HASH, "0x0000000000000000000000000000000000000000000000000000000000000a11");
    }
}

/// @notice useTimelock deploy: guardian pauses both contracts instantly, before and after handoff.
contract DeployTimelockTest is DeployScriptsBase {
    ERC8262Verifier internal verifier;
    ERC8262Oracle internal oracle;
    Timelock internal timelock;

    function setUp() public {
        _setEnv();
        DeployLogic.Deployment memory d = _deploy(BASE_SEPOLIA, true);
        verifier = d.verifier;
        oracle = d.oracle;
        timelock = Timelock(payable(d.timelock));
        assertEq(verifier.pendingOwner(), address(timelock));
        assertEq(oracle.pendingOwner(), address(timelock));
    }

    function _acceptOwnership(address target) internal {
        bytes memory data = abi.encodeWithSignature("acceptOwnership()");
        vm.prank(proposer);
        timelock.schedule(target, 0, data, bytes32(0));
        vm.warp(block.timestamp + timelock.HIGH_DELAY());
        timelock.execute(target, 0, data, bytes32(0));
    }

    function _assertGuardianPausesImmediately() internal {
        vm.startPrank(guardian);
        oracle.pause();
        oracle.pauseProofType(ProofTypes.COMPLIANCE);
        verifier.pause();
        verifier.pauseProofType(ProofTypes.COMPLIANCE);
        vm.stopPrank();
        assertTrue(oracle.paused());
        assertTrue(verifier.paused());
    }

    function test_guardianCanPauseRightAfterDeploy() public {
        _assertGuardianPausesImmediately();
    }

    function test_guardianCanPauseAfterTimelockAcceptsOwnership() public {
        _acceptOwnership(address(verifier));
        _acceptOwnership(address(oracle));
        assertEq(verifier.owner(), address(timelock));
        assertEq(oracle.owner(), address(timelock));
        _assertGuardianPausesImmediately();
    }

    /// @dev REGISTRAR needs no owner, so Bootstrap works after the timelock owns the Oracle.
    function test_bootstrapWorksAfterTimelockHandoff() public {
        _acceptOwnership(address(oracle));
        h.bootstrap(oracle);
        assertEq(oracle.getProviderPublisher(1), _publisher(1));
    }
}
