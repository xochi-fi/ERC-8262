// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";
import {ERC8262Verifier} from "../src/ERC8262Verifier.sol";
import {IERC8262Oracle} from "../src/interfaces/IERC8262Oracle.sol";
import {IUltraVerifier} from "../src/interfaces/IUltraVerifier.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";

contract AlwaysPassVerifierInv is IUltraVerifier {
    function verify(bytes calldata, bytes32[] calldata) external pure returns (bool) {
        return true;
    }
}

contract Handler is Test {
    ERC8262Oracle public oracle;
    ERC8262Verifier public verifier;

    uint256 internal _proofNonce;
    uint256 public proofCount;
    uint256 public configUpdateCount;

    bytes32[] public submittedProofHashes;
    address[] public submitters;
    uint256[] public submissionTimestamps;
    uint256[] public submissionTTLs;

    bytes32[] public oldConfigs;
    bytes32[] public revokedConfigs;

    bytes32[] public registeredMerkleRoots;
    bytes32[] public revokedMerkleRoots;
    mapping(bytes32 => bool) public merkleRootEverRegistered;
    mapping(bytes32 => bool) public merkleRootEverRevoked;

    /// @notice Highest successful proofTimestamp seen per (handler-as-subject, jurisdiction).
    /// @dev The handler is the submitter for every successful call, so it is also the subject.
    mapping(uint8 => uint256) public maxProofTimestamp;

    /// @notice Unsigned-compliance jurisdictions only. US (1), SG (3), and UAE (4) require signed signals.
    uint8[2] internal _unsignedJurisdictions = [0, 2]; // EU, UK

    /// @dev BN254 scalar field modulus: config hashes are public inputs, so they must be < r
    ///      or every submission reverts NonCanonicalPublicInput and the invariants go vacuous.
    uint256 internal constant FR_MODULUS =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    bytes32 internal constant DEFAULT_PROVIDER_SET_HASH = bytes32(uint256(0xaabb));
    bytes32 internal constant UNREGISTERED_PROVIDER_SET_HASH = bytes32(uint256(0xbadbad));
    bytes32 internal constant SIGNER_PUBKEY_HASH = bytes32(uint256(0x51A));
    /// @dev Registered to provider 99, which no config's expansion contains.
    bytes32 internal constant OUTSIDER_SIGNER_PUBKEY_HASH = bytes32(uint256(0x51C));

    /// @notice Accepted signed proofs whose signer's provider is outside the config. Must stay 0.
    uint256 public outsiderSignerAccepted;

    /// @notice Accepted submissions whose (config, provider set) pair was not registered at
    ///         submission time. Must stay 0.
    uint256 public unregisteredSetAccepted;
    /// @notice Accepted single-provider submissions (0x01 / 0x07) in a jurisdiction whose
    ///         multi-provider floor is above 1. Must stay 0.
    uint256 public singleProviderAcceptedInStrict;
    /// @notice Accepted COMPLIANCE_SIGNED submissions (so the 0x07 path is not vacuous).
    uint256 public signedCount;

    constructor(ERC8262Oracle _oracle, ERC8262Verifier _verifier) {
        oracle = _oracle;
        verifier = _verifier;
    }

    function _defaultProviders() internal pure returns (uint256[] memory ps) {
        ps = new uint256[](1);
        ps[0] = 1;
    }

    /// @dev `setSeed` picks the default (registered unless revoked) or an unregistered set.
    function submitComplianceProof(uint8 jurisdictionSeed, bool useUnregisteredSet) external {
        uint8 jurisdictionId = _unsignedJurisdictions[jurisdictionSeed % _unsignedJurisdictions.length];
        uint256 proofTimestamp = block.timestamp;
        bytes32 setHash = useUnregisteredSet ? UNREGISTERED_PROVIDER_SET_HASH : DEFAULT_PROVIDER_SET_HASH;
        bytes32 config = oracle.providerConfigHash();
        bool setRegistered = oracle.isValidProviderSetHash(config, setHash);
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(jurisdictionId)),
            setHash,
            config,
            bytes32(proofTimestamp),
            bytes32(uint256(1)),
            bytes32(uint256(uint160(address(this))))
        );

        bytes32 proofHash = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);

        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(jurisdictionId, ProofTypes.COMPLIANCE, proof, publicInputs, setHash);
        if (!setRegistered) unregisteredSetAccepted++;

        submittedProofHashes.push(proofHash);
        submitters.push(att.subject);
        submissionTimestamps.push(att.timestamp);
        submissionTTLs.push(oracle.attestationTTL());
        if (proofTimestamp > maxProofTimestamp[jurisdictionId]) {
            maxProofTimestamp[jurisdictionId] = proofTimestamp;
        }
        proofCount++;
    }

    /// @dev Single-signer COMPLIANCE_SIGNED over every jurisdiction, strict ones included.
    function submitSignedComplianceProof(uint8 jurisdictionSeed) external {
        _submitSigned(jurisdictionSeed, false);
    }

    /// @dev The same, signed with a key whose provider no config names. Its own selector, so
    ///      the honest signed path keeps its share of calls (non-vacuity, `afterInvariant`).
    function submitOutsiderSignedComplianceProof(uint8 jurisdictionSeed) external {
        _submitSigned(jurisdictionSeed, true);
    }

    function _submitSigned(uint8 jurisdictionSeed, bool outsider) internal {
        uint8 jurisdictionId = uint8(jurisdictionSeed % 5);
        bytes32 config = oracle.providerConfigHash();
        bool setRegistered = oracle.isValidProviderSetHash(config, DEFAULT_PROVIDER_SET_HASH);
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(jurisdictionId)),
            DEFAULT_PROVIDER_SET_HASH,
            config,
            bytes32(block.timestamp),
            bytes32(uint256(1)),
            outsider ? OUTSIDER_SIGNER_PUBKEY_HASH : SIGNER_PUBKEY_HASH,
            bytes32(block.chainid),
            bytes32(uint256(uint160(address(oracle)))),
            bytes32(uint256(uint160(address(this))))
        );
        oracle.submitCompliance(
            jurisdictionId, ProofTypes.COMPLIANCE_SIGNED, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH
        );
        if (!setRegistered) unregisteredSetAccepted++;
        if (outsider) outsiderSignerAccepted++;
        if (jurisdictionId == 1 || jurisdictionId == 3 || jurisdictionId == 4) singleProviderAcceptedInStrict++;
        if (block.timestamp > maxProofTimestamp[jurisdictionId]) maxProofTimestamp[jurisdictionId] = block.timestamp;
        signedCount++;
    }

    function updateConfig(bytes32 salt) external {
        bytes32 newConfig =
            bytes32(uint256(keccak256(abi.encodePacked("config-", salt, configUpdateCount))) % FR_MODULUS);
        bytes32 current = oracle.providerConfigHash();
        if (newConfig == current) return;
        if (oracle.configHistoryLength() >= 256) return;

        oldConfigs.push(current);
        vm.startPrank(oracle.owner());
        oracle.updateProviderConfig(newConfig, "", _defaultProviders());
        oracle.registerProviderSetHash(newConfig, DEFAULT_PROVIDER_SET_HASH);
        vm.stopPrank();
        configUpdateCount++;
    }

    /// @dev Revoke the default set under the current config; later submissions must fail
    ///      until a config rotation binds it again. Waits until both honest paths have
    ///      succeeded once: a revocation early in a run with no later rotation would leave
    ///      `afterInvariant`'s non-vacuity check failing on a random seed.
    function revokeCurrentProviderSet() external {
        if (proofCount == 0 || signedCount == 0) return;
        bytes32 config = oracle.providerConfigHash();
        if (!oracle.isValidProviderSetHash(config, DEFAULT_PROVIDER_SET_HASH)) return;
        vm.prank(oracle.owner());
        oracle.revokeProviderSetHash(config, DEFAULT_PROVIDER_SET_HASH);
    }

    function revokeOldConfig(uint256 index) external {
        if (oldConfigs.length == 0) return;
        index = index % oldConfigs.length;
        bytes32 target = oldConfigs[index];

        if (target == oracle.providerConfigHash()) return;
        if (!oracle.isValidConfig(target)) return;

        vm.prank(oracle.owner());
        oracle.revokeConfig(target);
        revokedConfigs.push(target);
    }

    function registerMerkleRoot(bytes32 salt) external {
        bytes32 root = keccak256(abi.encodePacked("root-", salt, registeredMerkleRoots.length));
        if (oracle.isValidMerkleRoot(ProofTypes.MEMBERSHIP, root)) return;
        if (merkleRootEverRevoked[root]) return;

        vm.prank(oracle.owner());
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);
        if (!merkleRootEverRegistered[root]) {
            registeredMerkleRoots.push(root);
            merkleRootEverRegistered[root] = true;
        }
    }

    function revokeRegisteredMerkleRoot(uint256 index) external {
        if (registeredMerkleRoots.length == 0) return;
        index = index % registeredMerkleRoots.length;
        bytes32 root = registeredMerkleRoots[index];
        if (!oracle.isValidMerkleRoot(ProofTypes.MEMBERSHIP, root)) return;

        vm.prank(oracle.owner());
        oracle.revokeMerkleRoot(ProofTypes.MEMBERSHIP, root);
        if (!merkleRootEverRevoked[root]) {
            revokedMerkleRoots.push(root);
            merkleRootEverRevoked[root] = true;
        }
    }

    function setVerifierOnVerifier(uint8 proofTypeSeed) external {
        uint8 proofType = uint8(bound(proofTypeSeed, 1, 6));
        AlwaysPassVerifierInv newV = new AlwaysPassVerifierInv();
        address own = verifier.owner();
        vm.prank(own);
        verifier.proposeVerifier(proofType, address(newV), address(newV).codehash);
        vm.warp(block.timestamp + 24 hours);
        vm.prank(own);
        verifier.executeVerifierUpdate(proofType);
    }

    function unsignedJurisdictionCount() external view returns (uint256) {
        return _unsignedJurisdictions.length;
    }

    function unsignedJurisdiction(uint256 i) external view returns (uint8) {
        return _unsignedJurisdictions[i];
    }

    function registeredMerkleRootsLength() external view returns (uint256) {
        return registeredMerkleRoots.length;
    }

    function revokedConfigsLength() external view returns (uint256) {
        return revokedConfigs.length;
    }

    function _uniqueProof() internal returns (bytes memory) {
        _proofNonce++;
        bytes memory proof = new bytes(2144);
        bytes32 nonceBytes = bytes32(_proofNonce);
        for (uint256 i; i < 32; i++) {
            proof[i] = nonceBytes[i];
        }
        return proof;
    }
}

contract InvariantTest is Test {
    ERC8262Oracle internal oracle;
    ERC8262Verifier internal verifier;
    Handler internal handler;

    /// @dev Reduced mod r: an unreduced config hash would fail the canonical-input check.
    bytes32 internal constant INITIAL_CONFIG = bytes32(
        uint256(keccak256("initial-config"))
            % 21888242871839275222246405745257275088548364400416034343698204186575808495617
    );

    function _defaultProviders() internal pure returns (uint256[] memory ps) {
        ps = new uint256[](1);
        ps[0] = 1;
    }

    function setUp() public {
        // Advance time so proofTimestamp = block.timestamp is positive and within MAX_PROOF_AGE.
        vm.warp(1_700_000_000);

        address owner = address(this);
        verifier = new ERC8262Verifier(owner);
        oracle = new ERC8262Oracle(address(verifier), owner, INITIAL_CONFIG, _defaultProviders());

        AlwaysPassVerifierInv stub = new AlwaysPassVerifierInv();
        for (uint8 i = ProofTypes.COMPLIANCE; i <= ProofTypes.COMPLIANCE_SIGNED; i++) {
            verifier.setVerifierInitial(i, address(stub));
        }
        oracle.registerProviderSetHash(INITIAL_CONFIG, bytes32(uint256(0xaabb)));
        oracle.registerSignerPubkeyHash(bytes32(uint256(0x51A)), 1);
        oracle.registerSignerPubkeyHash(bytes32(uint256(0x51C)), 99);

        handler = new Handler(oracle, verifier);

        targetContract(address(handler));
    }

    /// @notice The submission paths actually ran; otherwise every invariant below over
    ///         submitted proofs holds vacuously.
    function afterInvariant() public view {
        assertGt(handler.proofCount(), 0, "no COMPLIANCE submission succeeded");
        assertGt(handler.signedCount(), 0, "no COMPLIANCE_SIGNED submission succeeded");
    }

    /// @notice No proof is accepted whose (config_hash, provider_set_hash) was not registered.
    function invariant_acceptedProofsUseRegisteredProviderSets() public view {
        assertEq(handler.unregisteredSetAccepted(), 0);
    }

    /// @notice No signed proof is accepted from a signer whose provider is outside its config.
    function invariant_signersBelongToTheirConfig() public view {
        assertEq(handler.outsiderSignerAccepted(), 0);
    }

    /// @notice A strict jurisdiction (multi-provider floor > 1) never records a single-provider
    ///         compliance proof, in either the compliance slot or the typed slots.
    function invariant_strictJurisdictionsHoldNoSingleProviderProof() public view {
        assertEq(handler.singleProviderAcceptedInStrict(), 0);
        uint8[3] memory strict = [1, 3, 4];
        for (uint256 i; i < strict.length; i++) {
            (bool signedValid,) =
                oracle.checkComplianceByType(address(handler), strict[i], ProofTypes.COMPLIANCE_SIGNED);
            (bool unsignedValid,) = oracle.checkComplianceByType(address(handler), strict[i], ProofTypes.COMPLIANCE);
            (bool slotValid,) = oracle.checkCompliance(address(handler), strict[i]);
            assertFalse(signedValid);
            assertFalse(unsignedValid);
            assertFalse(slotValid);
            assertEq(oracle.lastProofTimestampByType(address(handler), strict[i], ProofTypes.COMPLIANCE_SIGNED), 0);
        }
    }

    function invariant_proofImmutability() public view {
        for (uint256 i; i < handler.proofCount(); i++) {
            bytes32 proofHash = handler.submittedProofHashes(i);
            IERC8262Oracle.ComplianceAttestation memory att = oracle.getHistoricalProof(proofHash);
            assertTrue(att.timestamp > 0);
        }
    }

    function invariant_configHistoryAppendOnly() public view {
        uint256 expected = 1 + handler.configUpdateCount();
        assertEq(oracle.configHistoryLength(), expected);
    }

    function invariant_subjectBinding() public view {
        for (uint256 i; i < handler.proofCount(); i++) {
            bytes32 proofHash = handler.submittedProofHashes(i);
            IERC8262Oracle.ComplianceAttestation memory att = oracle.getHistoricalProof(proofHash);
            assertEq(att.subject, handler.submitters(i));
        }
    }

    function invariant_ttlConsistency() public view {
        for (uint256 i; i < handler.proofCount(); i++) {
            bytes32 proofHash = handler.submittedProofHashes(i);
            IERC8262Oracle.ComplianceAttestation memory att = oracle.getHistoricalProof(proofHash);
            uint256 expectedTTL = handler.submissionTTLs(i);
            assertEq(att.expiresAt, handler.submissionTimestamps(i) + expectedTTL);
        }
    }

    function invariant_verifierHistoryAppendOnly() public view {
        for (uint8 pt = ProofTypes.COMPLIANCE; pt <= ProofTypes.COMPLIANCE_SIGNED; pt++) {
            uint256 version = verifier.getVerifierVersion(pt);
            assertTrue(version >= 1);
        }
    }

    /// @notice For each (handler, jurisdiction) tracked, the oracle's ratchet equals the highest
    ///         successful proofTimestamp ever submitted. Catches any code path that allowed an
    ///         older proof to overwrite a newer attestation.
    function invariant_ratchetMatchesMaxSubmitted() public view {
        for (uint256 i; i < handler.unsignedJurisdictionCount(); i++) {
            uint8 jId = handler.unsignedJurisdiction(i);
            uint256 expected = handler.maxProofTimestamp(jId);
            uint256 actual = oracle.lastProofTimestamp(address(handler), jId);
            assertEq(actual, expected);
        }
    }

    /// @notice Once a provider config is revoked, isValidConfig must remain false forever.
    function invariant_revokedConfigsStayRevoked() public view {
        for (uint256 i; i < handler.revokedConfigsLength(); i++) {
            bytes32 c = handler.revokedConfigs(i);
            assertFalse(oracle.isValidConfig(c));
        }
    }

    /// @notice Merkle root state machine: handler-tracked roots are valid iff they were registered
    ///         and not subsequently revoked. The handler avoids re-registering revoked roots so the
    ///         tracker stays a one-way transition; this catches any oracle-side bug that flipped
    ///         the flag without our knowledge.
    function invariant_merkleRootStateMachine() public view {
        for (uint256 i; i < handler.registeredMerkleRootsLength(); i++) {
            bytes32 root = handler.registeredMerkleRoots(i);
            // A root registered for MEMBERSHIP must never satisfy NON_MEMBERSHIP.
            assertFalse(oracle.isValidMerkleRoot(ProofTypes.NON_MEMBERSHIP, root));
            if (handler.merkleRootEverRevoked(root)) {
                assertFalse(oracle.isValidMerkleRoot(ProofTypes.MEMBERSHIP, root));
            } else {
                assertTrue(oracle.isValidMerkleRoot(ProofTypes.MEMBERSHIP, root));
            }
        }
    }
}
