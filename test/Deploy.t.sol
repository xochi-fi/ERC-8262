// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {DeploymentConfig} from "../script/lib/DeploymentConfig.sol";
import {DeployLogic} from "../script/lib/DeployLogic.sol";
import {BootstrapLogic} from "../script/lib/BootstrapLogic.sol";
import {PublishLogic} from "../script/lib/PublishLogic.sol";
import {ERC8262Verifier} from "../src/ERC8262Verifier.sol";
import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";
import {Timelock} from "../src/Timelock.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";

/// @dev Exposes the script logic with explicit parameters. forge runs tests in parallel in
///      one process, so tests must not set env vars to differing values; every test sets
///      the same operator env (`_setEnv`) and varies inputs through this harness instead.
contract ScriptHarness is DeployLogic, BootstrapLogic, PublishLogic {
    function deploy(bool useTimelock, bytes32 salt) external returns (Deployment memory) {
        ChainConfig memory cfg = _loadChainConfig();
        cfg.useTimelock = useTimelock;
        cfg.deploySalt = salt;
        return _deploy(cfg, _loadRoles());
    }

    function deployWithRoles(Roles memory roles) external returns (Deployment memory) {
        return _deploy(_loadChainConfig(), roles);
    }

    function bootstrap(ERC8262Oracle oracle) external {
        ChainConfig memory cfg = _loadChainConfig();
        _bootstrap(oracle, cfg, _loadRoles(), _loadProviders(cfg));
    }

    function bootstrapWith(ERC8262Oracle oracle, ProviderKeys[] memory p) external {
        _bootstrap(oracle, _loadChainConfig(), _loadRoles(), p);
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

    function _signerPubkeyHash(uint256 id) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("signer-pubkey", id));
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

        PublishLogic.Publication memory pub = _pub(2, keccak256("root"));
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
        PublishLogic.Publication memory pub = _pub(1, keccak256("root"));
        // Provider 2's signer cannot publish for provider 1.
        bytes memory sig = _sign(_credentialSignerKey(2), address(d.oracle), pub);
        vm.expectRevert(bytes("signature does not recover to the registered credential signer"));
        h.publish(d.oracle, pub, sig);
    }

    function test_publish_devKeyFallback() public {
        DeployLogic.Deployment memory d = _deploy(SEPOLIA, false);
        h.bootstrap(d.oracle);
        PublishLogic.Publication memory pub = _pub(3, keccak256("root"));
        h.publish(d.oracle, pub, h.devSign(_credentialSignerKey(3), h.digest(address(d.oracle), pub)));
        assertTrue(d.oracle.isValidCredentialRoot(pub.root));
    }

    function test_publish_devKeyRefusedOnProductionChains() public {
        vm.chainId(8453);
        vm.expectRevert(bytes("dev credential signer refused on a production chain"));
        h.devSign(1, bytes32(uint256(1)));
        vm.chainId(1);
        vm.expectRevert(bytes("dev credential signer refused on a production chain"));
        h.devSign(1, bytes32(uint256(1)));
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
