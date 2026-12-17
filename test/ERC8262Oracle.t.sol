// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Test.sol";
import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";
import {IERC8262OracleErrors} from "../src/interfaces/IERC8262OracleErrors.sol";
import {ERC8262Verifier} from "../src/ERC8262Verifier.sol";
import {IERC8262Oracle} from "../src/interfaces/IERC8262Oracle.sol";
import {IUltraVerifier} from "../src/interfaces/IUltraVerifier.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {JurisdictionConfig} from "../src/libraries/JurisdictionConfig.sol";
import {Ownable2Step} from "../src/libraries/Ownable2Step.sol";
import {AccessControl} from "../src/libraries/AccessControl.sol";
import {Pausable} from "../src/libraries/Pausable.sol";
import {EIP712CredentialRoot} from "../src/libraries/EIP712CredentialRoot.sol";
import {IERC165} from "../src/interfaces/IERC165.sol";
import {OracleTestBase} from "./utils/OracleTestBase.sol";
import {PassingVerifier, FailingVerifier} from "./utils/TestStubs.sol";

contract ERC8262OracleTest is OracleTestBase {
    function setUp() public {
        _setUpOracle();
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    function test_constructor_setsState() public view {
        assertEq(address(oracle.verifier()), address(verifier));
        assertEq(oracle.owner(), owner);
        assertEq(oracle.providerConfigHash(), INITIAL_CONFIG);
        assertEq(oracle.attestationTTL(), 24 hours);
    }

    function test_constructor_revert_zeroVerifier() public {
        vm.expectRevert(Ownable2Step.ZeroAddress.selector);
        new ERC8262Oracle(address(0), owner, INITIAL_CONFIG, _defaultProviders());
    }

    function test_constructor_revert_zeroOwner() public {
        vm.expectRevert(Ownable2Step.ZeroAddress.selector);
        new ERC8262Oracle(address(verifier), address(0), INITIAL_CONFIG, _defaultProviders());
    }

    // -------------------------------------------------------------------------
    // submitCompliance
    // -------------------------------------------------------------------------

    function test_submitCompliance_recordsAttestation() public {
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = _complianceInputs();

        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH);

        assertEq(att.subject, alice);
        assertEq(att.jurisdictionId, 0);
        assertEq(att.proofType, ProofTypes.COMPLIANCE);
        assertTrue(att.meetsThreshold);
        assertEq(att.timestamp, block.timestamp);
        assertEq(att.expiresAt, block.timestamp + 24 hours);
        assertEq(att.proofHash, oracle.computeProofHash(proof, ProofTypes.COMPLIANCE));
        assertEq(att.providerSetHash, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_emitsEvent() public {
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = _complianceInputs();
        bytes32 expectedHash = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);

        vm.prank(alice);
        vm.expectEmit(true, true, true, true);
        emit IERC8262Oracle.ComplianceVerified(
            alice, 0, true, expectedHash, block.timestamp + 24 hours, 0, ProofTypes.COMPLIANCE
        );
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_emitsEvent_withPreviousExpiry() public {
        // First submission
        _submitForAlice(0);
        uint256 firstExpiresAt = block.timestamp + 24 hours;

        // Second submission should emit the first expiry
        bytes memory proof2 = _uniqueProof();
        bytes32 expectedHash = oracle.computeProofHash(proof2, ProofTypes.COMPLIANCE);
        vm.prank(alice);
        vm.expectEmit(true, true, true, true);
        emit IERC8262Oracle.ComplianceVerified(
            alice, 0, true, expectedHash, block.timestamp + 24 hours, firstExpiresAt, ProofTypes.COMPLIANCE
        );
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof2, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    /// Indexers tell the types apart from the event alone.
    function test_submitCompliance_emitsEvent_carriesProofType() public {
        bytes memory proof = _uniqueProof();
        bytes32 expectedHash = oracle.computeProofHash(proof, ProofTypes.RISK_SCORE);
        vm.prank(alice);
        vm.expectEmit(true, true, true, true, address(oracle));
        emit IERC8262Oracle.ComplianceVerified(
            alice, 0, true, expectedHash, block.timestamp + 24 hours, 0, ProofTypes.RISK_SCORE
        );
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, proof, _riskScoreInputs(INITIAL_CONFIG), bytes32(0));
    }

    function test_submitCompliance_revert_invalidJurisdiction() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(JurisdictionConfig.InvalidJurisdiction.selector, 5));
        oracle.submitCompliance(
            5,
            ProofTypes.COMPLIANCE,
            _uniqueProof(),
            _complianceInputsFor(5, DEFAULT_PROVIDER_SET_HASH),
            DEFAULT_PROVIDER_SET_HASH
        );
    }

    // -------------------------------------------------------------------------
    // checkCompliance
    // -------------------------------------------------------------------------

    function test_checkCompliance_validAttestation() public {
        _submitForAlice(0);

        (bool valid, IERC8262Oracle.ComplianceAttestation memory att) = oracle.checkCompliance(alice, 0);

        assertTrue(valid);
        assertEq(att.subject, alice);
    }

    function test_checkCompliance_expired() public {
        _submitForAlice(0);
        vm.warp(block.timestamp + 24 hours + 1);

        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertFalse(valid);
    }

    function test_checkCompliance_noAttestation() public view {
        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertFalse(valid);
    }

    function test_checkCompliance_wrongJurisdiction() public {
        _submitForAlice(0); // EU

        (bool valid,) = oracle.checkCompliance(alice, 1); // US
        assertFalse(valid);
    }

    // -------------------------------------------------------------------------
    // checkComplianceByType
    // -------------------------------------------------------------------------

    function test_checkComplianceByType_matches() public {
        _submitForAlice(0);

        (bool valid, IERC8262Oracle.ComplianceAttestation memory att) =
            oracle.checkComplianceByType(alice, 0, ProofTypes.COMPLIANCE);
        assertTrue(valid);
        assertEq(att.proofType, ProofTypes.COMPLIANCE);
    }

    function test_checkComplianceByType_mismatch() public {
        _submitForAlice(0); // submits COMPLIANCE

        (bool valid,) = oracle.checkComplianceByType(alice, 0, ProofTypes.RISK_SCORE);
        assertFalse(valid);
    }

    function test_checkComplianceByType_riskScore() public {
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), _riskScoreInputs(INITIAL_CONFIG), bytes32(0));

        (bool valid, IERC8262Oracle.ComplianceAttestation memory att) =
            oracle.checkComplianceByType(alice, 0, ProofTypes.RISK_SCORE);
        assertTrue(valid);
        assertEq(att.proofType, ProofTypes.RISK_SCORE);
    }

    // -------------------------------------------------------------------------
    // getHistoricalProof
    // -------------------------------------------------------------------------

    function test_getHistoricalProof_returnsAttestation() public {
        bytes memory proof = _uniqueProof();

        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);

        bytes32 proofHash = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.getHistoricalProof(proofHash);

        assertEq(att.subject, alice);
        assertEq(att.proofHash, proofHash);
    }

    function test_getHistoricalProof_revert_notFound() public {
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.AttestationNotFound.selector, bytes32(uint256(999)))
        );
        oracle.getHistoricalProof(bytes32(uint256(999)));
    }

    // -------------------------------------------------------------------------
    // getAttestationHistory
    // -------------------------------------------------------------------------

    function test_getAttestationHistory_tracksMultiple() public {
        bytes memory proof1 = _uniqueProof();
        bytes memory proof2 = _uniqueProof();

        vm.startPrank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof1, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof2, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
        vm.stopPrank();

        bytes32[] memory history = oracle.getAttestationHistory(alice, 0);
        assertEq(history.length, 2);
        assertEq(history[0], oracle.computeProofHash(proof1, ProofTypes.COMPLIANCE));
        assertEq(history[1], oracle.computeProofHash(proof2, ProofTypes.COMPLIANCE));
    }

    // -------------------------------------------------------------------------
    // Admin: provider config
    // -------------------------------------------------------------------------

    function test_updateProviderConfig() public {
        bytes32 newConfig = keccak256("new-config");
        string memory uri = "ipfs://QmNewConfig";

        vm.prank(owner);
        vm.expectEmit(true, false, false, true);
        emit IERC8262Oracle.ProviderWeightsUpdated(newConfig, block.timestamp, uri);
        oracle.updateProviderConfig(newConfig, uri, _defaultProviders());

        assertEq(oracle.providerConfigHash(), newConfig);
        assertEq(oracle.configHistoryLength(), 2);
        assertEq(oracle.configHistoryAt(1), newConfig);
    }

    function test_updateProviderConfig_revert_notOwner() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.updateProviderConfig(bytes32(0), "", _defaultProviders());
    }

    // -------------------------------------------------------------------------
    // Admin: attestation TTL
    // -------------------------------------------------------------------------

    function test_updateAttestationTTL() public {
        vm.prank(owner);
        vm.expectEmit(false, false, false, true);
        emit IERC8262Oracle.AttestationTTLUpdated(24 hours, 12 hours);
        oracle.updateAttestationTTL(12 hours);

        assertEq(oracle.attestationTTL(), 12 hours);
    }

    function test_updateAttestationTTL_revert_tooLow() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.InvalidTTL.selector);
        oracle.updateAttestationTTL(30 minutes);
    }

    function test_updateAttestationTTL_revert_tooHigh() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.InvalidTTL.selector);
        oracle.updateAttestationTTL(31 days);
    }

    // -------------------------------------------------------------------------
    // Proof replay protection
    // -------------------------------------------------------------------------

    function test_submitCompliance_revert_proofReplay() public {
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = _complianceInputs();
        bytes32 expectedHash = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);

        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofAlreadyUsed.selector, expectedHash));
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH);
    }

    // -------------------------------------------------------------------------
    // Public input validation
    // -------------------------------------------------------------------------

    function test_submitCompliance_revert_jurisdictionMismatch() public {
        // Public inputs say jurisdiction=0 (EU), but caller passes jurisdiction=2 (UK).
        // Both are permissive (no signed-signals requirement) so PublicInputMismatch fires
        // before any jurisdiction-policy check.
        bytes memory publicInputs = _complianceInputsFor(0, DEFAULT_PROVIDER_SET_HASH);
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.PublicInputMismatch.selector);
        oracle.submitCompliance(2, ProofTypes.COMPLIANCE, _uniqueProof(), publicInputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_revert_providerSetHashMismatch() public {
        // Public inputs have providerSetHash=0xaabb, but caller passes different hash
        bytes memory publicInputs = _complianceInputs();
        bytes32 wrongHash = keccak256("wrong");
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.PublicInputMismatch.selector);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _uniqueProof(), publicInputs, wrongHash);
    }

    // -------------------------------------------------------------------------
    // Paginated history
    // -------------------------------------------------------------------------

    function test_getAttestationHistoryPaginated() public {
        // Submit 5 proofs
        vm.startPrank(alice);
        bytes32[5] memory hashes;
        for (uint256 i; i < 5; i++) {
            bytes memory proof = _uniqueProof();
            hashes[i] = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
        }
        vm.stopPrank();

        // Page 1: offset=0, limit=2
        (bytes32[] memory page1, uint256 total1) = oracle.getAttestationHistoryPaginated(alice, 0, 0, 2);
        assertEq(total1, 5);
        assertEq(page1.length, 2);
        assertEq(page1[0], hashes[0]);
        assertEq(page1[1], hashes[1]);

        // Page 2: offset=2, limit=2
        (bytes32[] memory page2,) = oracle.getAttestationHistoryPaginated(alice, 0, 2, 2);
        assertEq(page2.length, 2);
        assertEq(page2[0], hashes[2]);

        // Page 3: offset=4, limit=2 (only 1 remaining)
        (bytes32[] memory page3,) = oracle.getAttestationHistoryPaginated(alice, 0, 4, 2);
        assertEq(page3.length, 1);
        assertEq(page3[0], hashes[4]);

        // Beyond end
        (bytes32[] memory empty,) = oracle.getAttestationHistoryPaginated(alice, 0, 10, 2);
        assertEq(empty.length, 0);
    }

    // -------------------------------------------------------------------------
    // Concurrent attestations (same user, multiple jurisdictions)
    // -------------------------------------------------------------------------

    function test_concurrentAttestations_multipleJurisdictions() public {
        // Alice submits unsigned COMPLIANCE for EU (0) and UK (2), the two permissive
        // jurisdictions. US (1), Singapore (3), and UAE (4) require signed-signals
        // proofs and are exercised by the COMPLIANCE_SIGNED test suite.
        uint8[2] memory permissive = [uint8(0), uint8(2)];
        for (uint256 i; i < permissive.length; i++) {
            _submitForAlice(permissive[i]);
        }

        for (uint256 i; i < permissive.length; i++) {
            uint8 j = permissive[i];
            (bool valid, IERC8262Oracle.ComplianceAttestation memory att) = oracle.checkCompliance(alice, j);
            assertTrue(valid);
            assertEq(att.jurisdictionId, j);
            assertEq(att.subject, alice);
        }

        // Singapore (3) has no attestation
        (bool valid3,) = oracle.checkCompliance(alice, 3);
        assertFalse(valid3);
    }

    function test_concurrentAttestations_independentExpiry() public {
        _submitForAlice(0); // EU
        vm.warp(block.timestamp + 12 hours);
        _submitForAlice(2); // UK (submitted 12h later, also permissive)

        // Fast forward to EU expiry but before UK expiry
        vm.warp(block.timestamp + 12 hours + 1);

        (bool euValid,) = oracle.checkCompliance(alice, 0);
        (bool ukValid,) = oracle.checkCompliance(alice, 2);
        assertFalse(euValid); // expired
        assertTrue(ukValid); // still valid
    }

    // -------------------------------------------------------------------------
    // Ownership
    // -------------------------------------------------------------------------

    function test_transferOwnership_twoStep() public {
        vm.prank(owner);
        oracle.transferOwnership(alice);

        vm.prank(alice);
        oracle.acceptOwnership();

        assertEq(oracle.owner(), alice);
    }

    function test_transferOwnership_revert_expired() public {
        vm.prank(owner);
        oracle.transferOwnership(alice);

        vm.warp(block.timestamp + 48 hours + 1);

        vm.prank(alice);
        vm.expectRevert(Ownable2Step.OwnershipTransferExpired.selector);
        oracle.acceptOwnership();
    }

    function test_transferOwnership_resetClearsPending() public {
        vm.prank(owner);
        oracle.transferOwnership(alice);

        // Owner can re-initiate, overwriting alice
        address bob = makeAddr("bob");
        vm.prank(owner);
        oracle.transferOwnership(bob);

        // Alice can no longer accept
        vm.prank(alice);
        vm.expectRevert(Ownable2Step.NotPendingOwner.selector);
        oracle.acceptOwnership();

        // Bob can accept
        vm.prank(bob);
        oracle.acceptOwnership();
        assertEq(oracle.owner(), bob);
    }

    // -------------------------------------------------------------------------
    // Non-compliance proof types bypass input validation
    // -------------------------------------------------------------------------

    function test_submitCompliance_riskScore_validConfigHash() public {
        bytes memory publicInputs = _riskScoreInputs(INITIAL_CONFIG);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
        assertEq(att.subject, alice);
    }

    // -------------------------------------------------------------------------
    // F2: providerSetHash zeroed for non-COMPLIANCE proofs
    // -------------------------------------------------------------------------

    function test_submitCompliance_nonComplianceProof_zerosProviderSetHash() public {
        bytes memory publicInputs = _riskScoreInputs(INITIAL_CONFIG);
        bytes32 arbitraryHash = keccak256("arbitrary");
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, arbitraryHash);
        assertEq(att.providerSetHash, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // Verifier used tracking
    // -------------------------------------------------------------------------

    function test_submitCompliance_capturesVerifierUsed() public {
        bytes memory proof = _uniqueProof();
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);

        assertEq(att.verifierUsed, address(stubVerifier));
    }

    function test_submitCompliance_verifierUsedSurvivesUpgrade() public {
        // Submit with original verifier
        bytes memory proof1 = _uniqueProof();
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att1 =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof1, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);

        // Upgrade verifier via timelock
        PassingVerifier newStub = new PassingVerifier();
        vm.prank(owner);
        verifier.proposeVerifier(ProofTypes.COMPLIANCE, address(newStub), address(newStub).codehash);
        vm.warp(block.timestamp + 24 hours);
        vm.prank(owner);
        verifier.executeVerifierUpdate(ProofTypes.COMPLIANCE);

        // Submit with new verifier
        bytes memory proof2 = _uniqueProof();
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att2 =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof2, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);

        // Historical proof preserves original verifier
        IERC8262Oracle.ComplianceAttestation memory historical =
            oracle.getHistoricalProof(oracle.computeProofHash(proof1, ProofTypes.COMPLIANCE));
        assertEq(historical.verifierUsed, address(stubVerifier));
        assertEq(att1.verifierUsed, address(stubVerifier));
        assertEq(att2.verifierUsed, address(newStub));
    }

    // -------------------------------------------------------------------------
    // Config hash validation
    // -------------------------------------------------------------------------

    function test_submitCompliance_revert_invalidConfigHash() public {
        // Build compliance inputs with an unregistered config hash
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(0)), // jurisdiction_id
            DEFAULT_PROVIDER_SET_HASH, // provider_set_hash
            bytes32(uint256(0xdead)), // config_hash (not registered)
            bytes32(uint256(1700000)), // timestamp
            bytes32(uint256(1)), // meets_threshold
            bytes32(uint256(uint160(alice))) // submitter
        );
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, bytes32(uint256(0xdead)))
        );
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _uniqueProof(), publicInputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_revert_riskScore_invalidConfigHash() public {
        bytes32 badConfig = bytes32(uint256(0xdead));
        bytes memory publicInputs = _riskScoreInputs(badConfig);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, badConfig));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // H-1: RISK_SCORE semantic public input validation
    // -------------------------------------------------------------------------

    function test_submitCompliance_revert_riskScore_thresholdGT_boundZero() public {
        // Exploit: "score > 0" is trivially true; reject as TrivialRiskBound.
        bytes memory publicInputs =
            _riskScoreInputsCustom(RISK_PROOF_THRESHOLD, RISK_DIRECTION_GT, 0, 0, INITIAL_CONFIG, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.TrivialRiskBound.selector, 0, 0));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_riskScore_thresholdGT_boundAtMax() public {
        // "score > 10000" impossible; reject.
        bytes memory publicInputs =
            _riskScoreInputsCustom(RISK_PROOF_THRESHOLD, RISK_DIRECTION_GT, 10000, 0, INITIAL_CONFIG, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.TrivialRiskBound.selector, 10000, 0));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_riskScore_thresholdLT_boundOverMax() public {
        // "score < 10001+" trivially true; reject.
        bytes memory publicInputs =
            _riskScoreInputsCustom(RISK_PROOF_THRESHOLD, RISK_DIRECTION_LT, 10001, 0, INITIAL_CONFIG, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.TrivialRiskBound.selector, 10001, 0));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_riskScore_thresholdLT_boundZero() public {
        // "score < 0" impossible; reject.
        bytes memory publicInputs =
            _riskScoreInputsCustom(RISK_PROOF_THRESHOLD, RISK_DIRECTION_LT, 0, 0, INITIAL_CONFIG, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.TrivialRiskBound.selector, 0, 0));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_riskScore_invalidDirection() public {
        bytes memory publicInputs = _riskScoreInputsCustom(RISK_PROOF_THRESHOLD, 3, 5000, 0, INITIAL_CONFIG, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidRiskDirection.selector, 3));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_riskScore_invalidProofType() public {
        bytes memory publicInputs = _riskScoreInputsCustom(7, RISK_DIRECTION_GT, 5000, 0, INITIAL_CONFIG, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidRiskProofType.selector, 7));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_riskScore_range_invertedBounds() public {
        bytes memory publicInputs = _riskScoreInputsCustom(RISK_PROOF_RANGE, 0, 5000, 4000, INITIAL_CONFIG, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidRiskBound.selector, 5000, 4000));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_riskScore_range_boundUpperOverMax() public {
        bytes memory publicInputs = _riskScoreInputsCustom(RISK_PROOF_RANGE, 0, 0, 10001, INITIAL_CONFIG, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidRiskBound.selector, 0, 10001));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_riskScore_range_fullDomain() public {
        bytes memory publicInputs = _riskScoreInputsCustom(RISK_PROOF_RANGE, 0, 0, 10000, INITIAL_CONFIG, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.TrivialRiskBound.selector, 0, 10000));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_riskScore_thresholdGT_acceptsMeaningfulBound() public {
        bytes memory publicInputs =
            _riskScoreInputsCustom(RISK_PROOF_THRESHOLD, RISK_DIRECTION_GT, 5000, 0, INITIAL_CONFIG, alice);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
        assertEq(att.subject, alice);
    }

    function test_submitCompliance_riskScore_thresholdLT_acceptsMeaningfulBound() public {
        bytes memory publicInputs =
            _riskScoreInputsCustom(RISK_PROOF_THRESHOLD, RISK_DIRECTION_LT, 7100, 0, INITIAL_CONFIG, alice);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
        assertEq(att.subject, alice);
    }

    function test_submitCompliance_riskScore_range_acceptsBoundedRange() public {
        bytes memory publicInputs = _riskScoreInputsCustom(RISK_PROOF_RANGE, 0, 4000, 5000, INITIAL_CONFIG, alice);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
        assertEq(att.subject, alice);
    }

    function test_submitCompliance_historicalConfigHashAccepted() public {
        // Update config so INITIAL_CONFIG becomes historical (not current)
        bytes32 newConfig = keccak256("new-config");
        vm.prank(owner);
        oracle.updateProviderConfig(newConfig, "", _defaultProviders());

        // Submit with INITIAL_CONFIG -- should still be accepted
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
        assertEq(att.subject, alice);
    }

    function test_submitCompliance_patternProofType_skipsConfigValidation() public {
        // PATTERN (0x03) should not validate config hash
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(1)), // analysis_type
            bytes32(uint256(1)), // result
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(uint256(86400)), // time_window
            bytes32(uint256(0xabcd)), // tx_set_hash
            bytes32(uint256(uint160(alice))), // submitter
            bytes32(0), // settlement_root (audit H-1)
            bytes32(block.timestamp) // timestamp
        );
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
        assertEq(att.subject, alice);
    }

    function test_isValidConfig() public view {
        assertTrue(oracle.isValidConfig(INITIAL_CONFIG));
        assertFalse(oracle.isValidConfig(bytes32(uint256(0xdead))));
    }

    // -------------------------------------------------------------------------
    // Fuzz tests
    // -------------------------------------------------------------------------

    function testFuzz_updateAttestationTTL_validRange(uint256 ttl) public {
        ttl = bound(ttl, 1 hours, 30 days);
        vm.prank(owner);
        oracle.updateAttestationTTL(ttl);
        assertEq(oracle.attestationTTL(), ttl);
    }

    function testFuzz_updateAttestationTTL_revert_outOfRange(uint256 ttl) public {
        vm.assume(ttl < 1 hours || ttl > 30 days);
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.InvalidTTL.selector);
        oracle.updateAttestationTTL(ttl);
    }

    function testFuzz_checkCompliance_expiryBoundary(uint256 elapsed) public {
        elapsed = bound(elapsed, 0, 48 hours);
        _submitForAlice(0);

        vm.warp(block.timestamp + elapsed);
        (bool valid,) = oracle.checkCompliance(alice, 0);

        if (elapsed <= 24 hours) {
            assertTrue(valid);
        } else {
            assertFalse(valid);
        }
    }

    function testFuzz_submitCompliance_revert_invalidJurisdiction(uint8 j) public {
        vm.assume(j > 4);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(JurisdictionConfig.InvalidJurisdiction.selector, j));
        oracle.submitCompliance(
            j,
            ProofTypes.COMPLIANCE,
            _uniqueProof(),
            _complianceInputsFor(j, DEFAULT_PROVIDER_SET_HASH),
            DEFAULT_PROVIDER_SET_HASH
        );
    }

    function testFuzz_providerConfigVersioning(uint8 numUpdates) public {
        numUpdates = uint8(bound(numUpdates, 1, 20));
        vm.startPrank(owner);
        for (uint8 i; i < numUpdates; i++) {
            bytes32 config = keccak256(abi.encodePacked("config-", i));
            oracle.updateProviderConfig(config, "", _defaultProviders());
        }
        vm.stopPrank();

        // +1 for initial config
        assertEq(oracle.configHistoryLength(), uint256(numUpdates) + 1);
    }

    // -------------------------------------------------------------------------
    // Finding 1: Unaligned public inputs
    // -------------------------------------------------------------------------

    function test_submitCompliance_revert_nonAlignedPublicInputs() public {
        // 193 bytes = 6*32 + 1 -- extra trailing byte
        // Build valid compliance inputs then append one byte
        bytes memory aligned = _complianceInputs();
        bytes memory unaligned = abi.encodePacked(aligned, uint8(0xff));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.UnalignedPublicInputs.selector, 193));
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _uniqueProof(), unaligned, DEFAULT_PROVIDER_SET_HASH);
    }

    // -------------------------------------------------------------------------
    // Finding 2: Input validation for all proof types
    // -------------------------------------------------------------------------

    function test_submitCompliance_membershipProof_revert_unregisteredMerkleRoot() public {
        bytes memory publicInputs = _membershipInputs(bytes32(uint256(0xdead)));
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.InvalidMerkleRoot.selector, bytes32(uint256(0xdead)))
        );
        oracle.submitCompliance(0, ProofTypes.MEMBERSHIP, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_membershipProof_registeredRoot() public {
        bytes32 root = bytes32(uint256(0xbeef));
        vm.prank(owner);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);

        bytes memory publicInputs = _membershipInputs(root);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.MEMBERSHIP, _uniqueProof(), publicInputs, bytes32(0));
        assertEq(att.subject, alice);
    }

    function test_submitCompliance_nonMembershipProof_revert_unregisteredMerkleRoot() public {
        bytes memory publicInputs = _nonMembershipInputs(bytes32(uint256(0xdead)));
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.InvalidMerkleRoot.selector, bytes32(uint256(0xdead)))
        );
        oracle.submitCompliance(0, ProofTypes.NON_MEMBERSHIP, _uniqueProof(), publicInputs, bytes32(0));
    }

    /// A submitter word with bits set above 160 is a different field element from
    /// msg.sender, so the circuit proved a claim about another value (e.g. a
    /// non-membership bracket around A + 2^160 rather than A).
    function test_submitCompliance_revert_submitterHighBitsSet() public {
        bytes32 root = bytes32(uint256(0xbeef));
        vm.prank(owner);
        oracle.registerMerkleRoot(ProofTypes.NON_MEMBERSHIP, root);

        bytes memory publicInputs = _nonMembershipInputs(root);
        uint256 aliased = uint256(uint160(alice)) + (uint256(1) << 160);
        assembly {
            mstore(add(publicInputs, 0xa0), aliased) // index 4: submitter
        }
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.SubmitterMismatch.selector);
        oracle.submitCompliance(0, ProofTypes.NON_MEMBERSHIP, _uniqueProof(), publicInputs, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // checkCompliance slot: only jurisdictional compliance claims write it
    // -------------------------------------------------------------------------

    /// RISK_SCORE_SIGNED does not satisfy checkCompliance.
    function test_riskScoreSigned_recordedByTypeOnly() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        vm.warp(1700000000);

        bytes memory inputs = _riskScoreSignedInputs(INITIAL_CONFIG, TEST_SIGNER_PUBKEY_HASH, alice, 1700000000);
        vm.prank(alice);
        oracle.submitCompliance(1, ProofTypes.RISK_SCORE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);

        (bool valid,) = oracle.checkCompliance(alice, 1);
        assertFalse(valid);
        (bool validByType,) = oracle.checkComplianceByType(alice, 1, ProofTypes.RISK_SCORE_SIGNED);
        assertTrue(validByType);
    }

    /// US needs >= 2 providers: a single-signer COMPLIANCE_SIGNED is refused outright, so
    /// neither checkCompliance nor checkComplianceByType(US, 0x07) can report one provider's word.
    function test_complianceSigned_belowMultiProviderFloor_refused() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);

        bytes memory inputs = _complianceSignedInputs(1, DEFAULT_PROVIDER_SET_HASH, TEST_SIGNER_PUBKEY_HASH, alice);
        bytes memory proof = _uniqueProof();
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.MultiProviderRequired.selector, uint8(1), ProofTypes.COMPLIANCE_SIGNED, uint8(2)
            )
        );
        oracle.submitCompliance(1, ProofTypes.COMPLIANCE_SIGNED, proof, inputs, DEFAULT_PROVIDER_SET_HASH);

        (bool valid,) = oracle.checkCompliance(alice, 1);
        assertFalse(valid);
        (bool validByType,) = oracle.checkComplianceByType(alice, 1, ProofTypes.COMPLIANCE_SIGNED);
        assertFalse(validByType);
    }

    /// Unsigned COMPLIANCE is also single-provider; strict jurisdictions refuse it first for
    /// lacking a signature (SignedSignalsRequired), which keeps its existing error.
    function test_compliance_strictJurisdiction_reportsSignedSignalsFirst() public {
        bytes memory inputs = _complianceInputsFor(1, DEFAULT_PROVIDER_SET_HASH);
        bytes memory proof = _uniqueProof();
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.SignedSignalsRequired.selector, uint8(1), ProofTypes.COMPLIANCE)
        );
        oracle.submitCompliance(1, ProofTypes.COMPLIANCE, proof, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_complianceSigned_floorOfOne_writesComplianceSlot() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);

        bytes memory inputs = _complianceSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, TEST_SIGNER_PUBKEY_HASH, alice);
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);

        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertTrue(valid);
    }

    /// A RISK_SCORE proof (no per-type ratchet) must not block a slightly older compliance proof.
    function test_ratchet_untimestampedTypeDoesNotBlockCompliance() public {
        vm.warp(1700000000 - 10);
        bytes memory complianceInputs = _complianceInputs();
        vm.warp(1700000000);

        vm.startPrank(alice);
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), _riskScoreInputs(INITIAL_CONFIG), bytes32(0));
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _uniqueProof(), complianceInputs, DEFAULT_PROVIDER_SET_HASH);
        vm.stopPrank();

        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertTrue(valid);
    }

    function test_submitCompliance_attestationProof_revert_unregisteredCredentialRoot() public {
        bytes32 unregistered = bytes32(uint256(0xdead));
        bytes memory publicInputs = _attestationInputs(unregistered);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.CredentialRootNotFound.selector, unregistered));
        oracle.submitCompliance(0, ProofTypes.ATTESTATION, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_patternProof_revert_zeroTxSetHash() public {
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(1)), // analysis_type
            bytes32(uint256(1)), // result
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(uint256(86400)), // time_window
            bytes32(uint256(0)), // tx_set_hash = 0 (invalid)
            bytes32(uint256(uint160(alice))), // submitter
            bytes32(0), // settlement_root
            bytes32(block.timestamp) // timestamp
        );
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.PublicInputMismatch.selector);
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // F1: Reject proofs with negative result fields
    // -------------------------------------------------------------------------

    function test_submitCompliance_revert_complianceNonCompliant() public {
        // meets_threshold = 0 (non-compliant)
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(0)), // jurisdiction_id
            DEFAULT_PROVIDER_SET_HASH, // provider_set_hash
            INITIAL_CONFIG, // config_hash
            bytes32(uint256(1700000)), // timestamp
            bytes32(uint256(0)), // meets_threshold = false
            bytes32(uint256(uint160(alice))) // submitter
        );
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _uniqueProof(), publicInputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_revert_riskScoreNegativeResult() public {
        // result = 0 (score doesn't satisfy condition)
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(1)), // proof_type
            bytes32(uint256(1)), // direction
            bytes32(uint256(5000)), // bound_lower
            bytes32(uint256(0)), // bound_upper
            bytes32(uint256(0)), // result = false
            INITIAL_CONFIG, // config_hash
            bytes32(uint256(0xeeff)), // provider_set_hash
            bytes32(block.timestamp), // timestamp
            bytes32(uint256(uint160(alice))) // submitter
        );
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_patternStructuringDetected() public {
        // result = 0 (structuring detected)
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(1)), // analysis_type
            bytes32(uint256(0)), // result = false (structuring detected)
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(uint256(86400)), // time_window
            bytes32(uint256(0xabcd)), // tx_set_hash
            bytes32(uint256(uint160(alice))), // submitter
            bytes32(0), // settlement_root
            bytes32(block.timestamp) // timestamp
        );
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_attestationInvalid() public {
        bytes32 root = bytes32(uint256(0xbeef));
        _publishCredentialRoot(root);

        // is_valid = 0 (credential invalid/expired)
        bytes memory publicInputs = abi.encodePacked(
            bytes32(DEFAULT_PROVIDER_ID), // provider_id
            bytes32(uint256(1)), // credential_type
            bytes32(uint256(0)), // is_valid = false
            root, // credential_root
            bytes32(block.timestamp), // current_timestamp
            bytes32(uint256(uint160(alice))) // submitter
        );
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        oracle.submitCompliance(0, ProofTypes.ATTESTATION, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_membershipNotMember() public {
        bytes32 root = bytes32(uint256(0xbeef));
        vm.prank(owner);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);

        // is_member = 0 (not a member)
        bytes memory publicInputs = abi.encodePacked(
            root, // merkle_root
            bytes32(uint256(1)), // set_id
            bytes32(block.timestamp), // timestamp
            bytes32(uint256(0)), // is_member = false
            bytes32(uint256(uint160(alice))) // submitter
        );
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        oracle.submitCompliance(0, ProofTypes.MEMBERSHIP, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_nonMembershipFailed() public {
        bytes32 root = bytes32(uint256(0xbeef));
        vm.prank(owner);
        oracle.registerMerkleRoot(ProofTypes.NON_MEMBERSHIP, root);

        // is_non_member = 0 (element IS in set)
        bytes memory publicInputs = abi.encodePacked(
            root, // merkle_root
            bytes32(uint256(1)), // set_id
            bytes32(block.timestamp), // timestamp
            bytes32(uint256(0)), // is_non_member = false
            bytes32(uint256(uint160(alice))) // submitter
        );
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        oracle.submitCompliance(0, ProofTypes.NON_MEMBERSHIP, _uniqueProof(), publicInputs, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // Finding 5: Proof replay across proof types
    // -------------------------------------------------------------------------

    function test_submitCompliance_proofReplayAcrossTypes_allowed() public {
        // Same proof bytes submitted for two different proof types should succeed
        // because proofHash is keyed on (proof, proofType)
        bytes memory proof = _uniqueProof();

        // Submit as COMPLIANCE
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);

        // Same proof bytes as PATTERN should succeed (different proofType in hash)
        bytes memory patternInputs = abi.encodePacked(
            bytes32(uint256(1)), // analysis_type
            bytes32(uint256(1)), // result
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(uint256(86400)), // time_window
            bytes32(uint256(0xabcd)), // tx_set_hash
            bytes32(uint256(uint160(alice))), // submitter
            bytes32(0), // settlement_root
            bytes32(block.timestamp) // timestamp
        );
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.PATTERN, proof, patternInputs, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // Finding 6: TTL boundary precision
    // -------------------------------------------------------------------------

    function test_checkCompliance_validAtExactExpiry() public {
        _submitForAlice(0);
        // warp to exactly expiresAt (block.timestamp + 24 hours)
        vm.warp(block.timestamp + 24 hours);
        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertTrue(valid); // <= means valid at exact boundary
    }

    function test_checkCompliance_invalidOneSecondAfterExpiry() public {
        _submitForAlice(0);
        vm.warp(block.timestamp + 24 hours + 1);
        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertFalse(valid);
    }

    // -------------------------------------------------------------------------
    // Finding 11: Config revocation
    // -------------------------------------------------------------------------

    function test_revokeConfig_preventsSubmission() public {
        // Add a second config, then revoke the initial one
        bytes32 newConfig = keccak256("new-config");
        vm.startPrank(owner);
        oracle.updateProviderConfig(newConfig, "", _defaultProviders());
        oracle.revokeConfig(INITIAL_CONFIG);
        vm.stopPrank();

        // Submit with revoked INITIAL_CONFIG should fail
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, INITIAL_CONFIG));
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_revokeConfig_revert_notOwner() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.revokeConfig(INITIAL_CONFIG);
    }

    function test_revokeConfig_revert_cannotRevokeCurrent() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.CannotRevokeCurrentConfig.selector);
        oracle.revokeConfig(INITIAL_CONFIG);
    }

    // -------------------------------------------------------------------------
    // M-3: Permanent config revocation
    // -------------------------------------------------------------------------

    function test_revokeConfig_marksRevoked() public {
        bytes32 newConfig = keccak256("new-config");
        vm.startPrank(owner);
        oracle.updateProviderConfig(newConfig, "", _defaultProviders());
        assertFalse(oracle.isRevokedConfig(INITIAL_CONFIG));
        oracle.revokeConfig(INITIAL_CONFIG);
        vm.stopPrank();

        assertTrue(oracle.isRevokedConfig(INITIAL_CONFIG));
        assertFalse(oracle.isValidConfig(INITIAL_CONFIG));
    }

    function test_updateProviderConfig_revert_reRegisterRevoked() public {
        // Rotate to a new config so INITIAL_CONFIG is no longer current and can be revoked
        bytes32 secondConfig = keccak256("second-config");
        vm.startPrank(owner);
        oracle.updateProviderConfig(secondConfig, "", _defaultProviders());
        oracle.revokeConfig(INITIAL_CONFIG);

        // Rotate to a third config so secondConfig is no longer current
        bytes32 thirdConfig = keccak256("third-config");
        oracle.updateProviderConfig(thirdConfig, "", _defaultProviders());

        // Try to re-register the revoked INITIAL_CONFIG -- must revert
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ConfigPermanentlyRevoked.selector, INITIAL_CONFIG));
        oracle.updateProviderConfig(INITIAL_CONFIG, "", _defaultProviders());
        vm.stopPrank();
    }

    function test_updateProviderConfig_unrevokedHashStillAllowed() public {
        // Sanity: adding a brand-new (never-revoked) hash still works under the new check
        bytes32 newConfig = keccak256("brand-new");
        vm.prank(owner);
        oracle.updateProviderConfig(newConfig, "", _defaultProviders());
        assertEq(oracle.providerConfigHash(), newConfig);
        assertTrue(oracle.isValidConfig(newConfig));
    }

    // -------------------------------------------------------------------------
    // Phase 1: Credential roots (per-provider TTL window)
    // -------------------------------------------------------------------------

    function test_setProviderPublisher_setsAndEmits() public {
        // Use a fresh providerId not pre-registered by setUp (which uses DEFAULT_PROVIDER_ID=42)
        uint256 providerId = 99;
        address pub99 = makeAddr("publisher-99");
        vm.prank(owner);
        vm.expectEmit(true, true, true, true);
        emit ERC8262Oracle.ProviderPublisherSet(providerId, address(0), pub99);
        oracle.setProviderPublisher(providerId, pub99);

        assertEq(oracle.getProviderPublisher(providerId), pub99);
    }

    function test_setProviderPublisher_revert_zeroProviderId() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.InvalidProviderId.selector);
        oracle.setProviderPublisher(0, makeAddr("publisher"));
    }

    function test_setProviderPublisher_revert_notOwner() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.setProviderPublisher(42, alice);
    }

    function test_setProviderPublisher_rotates() public {
        address pub1 = makeAddr("pub-1");
        address pub2 = makeAddr("pub-2");
        vm.startPrank(owner);
        oracle.setProviderPublisher(42, pub1);
        vm.expectEmit(true, true, true, true);
        emit ERC8262Oracle.ProviderPublisherSet(42, pub1, pub2);
        oracle.setProviderPublisher(42, pub2);
        vm.stopPrank();
        assertEq(oracle.getProviderPublisher(42), pub2);
    }

    function test_publishCredentialRoot_succeeds() public {
        bytes32 root = keccak256("root-v1");

        vm.expectEmit(true, true, false, true);
        emit ERC8262Oracle.CredentialRootPublished(DEFAULT_PROVIDER_ID, root, "ipfs://Qm...", block.timestamp);
        _publishCredentialRootSigned(DEFAULT_PROVIDER_ID, publisher, root, "ipfs://Qm...", CREDENTIAL_SIGNER_KEY);

        assertTrue(oracle.isValidCredentialRoot(root));
        IERC8262OracleErrors.CredentialRootInfo memory info = oracle.getCredentialRoot(root);
        assertEq(info.providerId, DEFAULT_PROVIDER_ID);
        assertEq(uint256(info.registeredAt), block.timestamp);
        assertFalse(info.revoked);
    }

    function test_publishCredentialRoot_revert_notAuthorized() public {
        // Owner cannot publish on behalf of provider (publisher EOA mismatch fires
        // before the signature check).
        bytes32 root = keccak256("r");
        bytes memory sig = _signCredentialRoot(
            DEFAULT_PROVIDER_ID,
            root,
            "",
            uint64(block.timestamp),
            uint64(block.timestamp + 1 hours),
            CREDENTIAL_SIGNER_KEY
        );
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.NotProviderPublisher.selector, DEFAULT_PROVIDER_ID, owner)
        );
        oracle.publishCredentialRoot(
            DEFAULT_PROVIDER_ID, root, "", uint64(block.timestamp), uint64(block.timestamp + 1 hours), sig
        );
    }

    function test_publishCredentialRoot_revert_unsetProvider() public {
        // Provider id never authorized -- publisher mapping is zero.
        bytes memory sig = new bytes(65);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.NotProviderPublisher.selector, 99, alice));
        oracle.publishCredentialRoot(
            99, keccak256("r"), "", uint64(block.timestamp), uint64(block.timestamp + 1 hours), sig
        );
    }

    function test_publishCredentialRoot_revert_duplicateRoot() public {
        bytes32 root = keccak256("root");
        _publishCredentialRoot(root);

        // Attempt to republish: signature is fresh, but the root already exists.
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);
        bytes memory sig = _signCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, CREDENTIAL_SIGNER_KEY);
        vm.prank(publisher);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.CredentialRootAlreadyPublished.selector, root));
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, sig);
    }

    /// @notice Audit F-4: signature malleability via high-s must revert.
    ///         Given a valid (r, s, v), the symmetric (r, n-s, v') would
    ///         normally also recover to the same signer. Enforcing low-s in
    ///         _recoverSigner rejects the symmetric form so there is exactly
    ///         one canonical encoding per (signer, digest).
    function test_publishCredentialRoot_revert_highSMalleability() public {
        bytes32 root = keccak256("root-malleable");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);

        bytes32 digest = EIP712CredentialRoot.toTypedDataHash(
            EIP712CredentialRoot.buildDomainSeparator(address(oracle)),
            DEFAULT_PROVIDER_ID,
            root,
            keccak256(bytes("")),
            nb,
            na
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(CREDENTIAL_SIGNER_KEY, digest);
        // Flip s -> n - s (invert v parity)
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 sFlipped = bytes32(n - uint256(s));
        uint8 vFlipped = v == 27 ? 28 : 27;
        bytes memory sigMalleable = abi.encodePacked(r, sFlipped, vFlipped);

        vm.prank(publisher);
        vm.expectRevert(IERC8262OracleErrors.InvalidCredentialSignature.selector);
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, sigMalleable);
    }

    function test_credentialRoot_expiresAfterTTL() public {
        bytes32 root = keccak256("root");
        _publishCredentialRoot(root);

        assertTrue(oracle.isValidCredentialRoot(root));
        // Just before TTL: still valid
        vm.warp(block.timestamp + oracle.CREDENTIAL_ROOT_TTL());
        assertTrue(oracle.isValidCredentialRoot(root));
        // One second past TTL: invalid
        vm.warp(block.timestamp + 1);
        assertFalse(oracle.isValidCredentialRoot(root));
    }

    function test_revokeCredentialRoot_byOwner() public {
        bytes32 root = keccak256("root");
        _publishCredentialRoot(root);

        vm.prank(owner);
        vm.expectEmit(true, false, false, false);
        emit ERC8262Oracle.CredentialRootRevoked(root);
        oracle.revokeCredentialRoot(root);

        assertFalse(oracle.isValidCredentialRoot(root));
    }

    function test_revokeCredentialRoot_byPublisher() public {
        bytes32 root = keccak256("root");
        _publishCredentialRoot(root);

        vm.prank(publisher);
        oracle.revokeCredentialRoot(root);

        assertFalse(oracle.isValidCredentialRoot(root));
    }

    function test_revokeCredentialRoot_revert_notAuthorized() public {
        bytes32 root = keccak256("root");
        _publishCredentialRoot(root);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.NotProviderPublisher.selector, DEFAULT_PROVIDER_ID, alice)
        );
        oracle.revokeCredentialRoot(root);
    }

    function test_revokeCredentialRoot_revert_notFound() public {
        bytes32 root = keccak256("never-published");
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.CredentialRootNotFound.selector, root));
        oracle.revokeCredentialRoot(root);
    }

    function test_credentialRoot_overlapWindow() public {
        // Publish v1 then v2 within TTL: both remain provable simultaneously.
        bytes32 r1 = keccak256("r1");
        bytes32 r2 = keccak256("r2");

        _publishCredentialRoot(r1);

        vm.warp(block.timestamp + 6 hours);
        _publishCredentialRoot(r2);

        assertTrue(oracle.isValidCredentialRoot(r1));
        assertTrue(oracle.isValidCredentialRoot(r2));
    }

    // -------------------------------------------------------------------------
    // Credential signer registry + signed publish flow (audit C-1 closure)
    // -------------------------------------------------------------------------

    uint256 internal constant ATTACKER_KEY = uint256(keccak256("erc8262-test-attacker"));
    uint256 internal constant ROTATED_SIGNER_KEY = uint256(keccak256("erc8262-test-rotated-signer"));

    function test_setCredentialSigner_emitsEvent() public {
        address newSigner = makeAddr("new-signer");
        address previous = oracle.getCredentialSigner(DEFAULT_PROVIDER_ID);

        vm.prank(owner);
        vm.expectEmit(true, true, true, false);
        emit ERC8262Oracle.CredentialSignerSet(DEFAULT_PROVIDER_ID, previous, newSigner);
        oracle.setCredentialSigner(DEFAULT_PROVIDER_ID, newSigner);

        assertEq(oracle.getCredentialSigner(DEFAULT_PROVIDER_ID), newSigner);
    }

    function test_setCredentialSigner_revert_zeroProviderId() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.InvalidProviderId.selector);
        oracle.setCredentialSigner(0, makeAddr("s"));
    }

    function test_setCredentialSigner_revert_notRegistrar() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.setCredentialSigner(DEFAULT_PROVIDER_ID, makeAddr("s"));
    }

    function test_publishCredentialRoot_revert_signerNotSet() public {
        // Provider with publisher set but no credential signer.
        uint256 pid = 99;
        address pub99 = makeAddr("pub99");
        vm.prank(owner);
        oracle.setProviderPublisher(pid, pub99);

        bytes32 root = keccak256("root");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);
        bytes memory sig = _signCredentialRoot(pid, root, "", nb, na, CREDENTIAL_SIGNER_KEY);

        vm.prank(pub99);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.CredentialSignerNotSet.selector, pid));
        oracle.publishCredentialRoot(pid, root, "", nb, na, sig);
    }

    function test_publishCredentialRoot_revert_wrongSigner() public {
        bytes32 root = keccak256("root");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);
        // Sign with the attacker's key, not the registered signer.
        bytes memory sig = _signCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, ATTACKER_KEY);

        vm.prank(publisher);
        vm.expectRevert(IERC8262OracleErrors.InvalidCredentialSignature.selector);
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, sig);
    }

    function test_publishCredentialRoot_revert_tamperedRoot() public {
        bytes32 signedRoot = keccak256("signed-root");
        bytes32 swappedRoot = keccak256("swapped-root");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);
        // Signature is over signedRoot; publisher tries to use it for swappedRoot.
        bytes memory sig = _signCredentialRoot(DEFAULT_PROVIDER_ID, signedRoot, "", nb, na, CREDENTIAL_SIGNER_KEY);

        vm.prank(publisher);
        vm.expectRevert(IERC8262OracleErrors.InvalidCredentialSignature.selector);
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, swappedRoot, "", nb, na, sig);
    }

    function test_publishCredentialRoot_revert_tamperedCid() public {
        bytes32 root = keccak256("root");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);
        // Signature is over cid="ipfs://A"; publisher submits with cid="ipfs://B".
        bytes memory sig = _signCredentialRoot(DEFAULT_PROVIDER_ID, root, "ipfs://A", nb, na, CREDENTIAL_SIGNER_KEY);

        vm.prank(publisher);
        vm.expectRevert(IERC8262OracleErrors.InvalidCredentialSignature.selector);
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "ipfs://B", nb, na, sig);
    }

    function test_publishCredentialRoot_revert_outsideWindow_before() public {
        bytes32 root = keccak256("root");
        uint64 nb = uint64(block.timestamp + 1 hours);
        uint64 na = uint64(block.timestamp + 2 hours);
        bytes memory sig = _signCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, CREDENTIAL_SIGNER_KEY);

        vm.prank(publisher);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.CredentialSignatureOutOfWindow.selector, nb, na));
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, sig);
    }

    function test_publishCredentialRoot_revert_outsideWindow_after() public {
        bytes32 root = keccak256("root");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);
        bytes memory sig = _signCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, CREDENTIAL_SIGNER_KEY);

        // Warp past notAfter and try to publish.
        vm.warp(uint256(na) + 1);
        vm.prank(publisher);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.CredentialSignatureOutOfWindow.selector, nb, na));
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, sig);
    }

    function test_publishCredentialRoot_revert_invalidSignatureLength() public {
        bytes32 root = keccak256("root");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);
        bytes memory shortSig = new bytes(64);

        vm.prank(publisher);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidSignatureLength.selector, 64));
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, shortSig);
    }

    /// @notice C-1 regression: a compromised publisher EOA cannot mint credential
    ///         roots without holding the credential signing key. Models the threat
    ///         the two-key separation closes.
    function test_publishCredentialRoot_compromisedPublisher_cannotForge() public {
        // The "compromised publisher" attempts to publish with a signature from
        // their own key. The Oracle's signer registry resolves to the legitimate
        // credential signer, not the publisher EOA, so the signature does not
        // recover to the registered signer and the publish reverts.
        uint256 publisherKey = uint256(keccak256("compromised-publisher-key"));
        address publisherEoa = vm.addr(publisherKey);
        uint256 pid = 1234;

        vm.startPrank(owner);
        oracle.setProviderPublisher(pid, publisherEoa);
        oracle.setCredentialSigner(pid, vm.addr(CREDENTIAL_SIGNER_KEY));
        vm.stopPrank();

        bytes32 root = keccak256("forged-root");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);
        bytes memory sig = _signCredentialRoot(pid, root, "", nb, na, publisherKey);

        vm.prank(publisherEoa);
        vm.expectRevert(IERC8262OracleErrors.InvalidCredentialSignature.selector);
        oracle.publishCredentialRoot(pid, root, "", nb, na, sig);
    }

    function test_setCredentialSigner_rotation_oldSigRejected() public {
        // Rotate the signer; signatures from the old key must be rejected for
        // new publishes.
        bytes32 root = keccak256("post-rotation-root");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);

        // Rotate
        vm.prank(owner);
        oracle.setCredentialSigner(DEFAULT_PROVIDER_ID, vm.addr(ROTATED_SIGNER_KEY));

        // Old key tries to sign a new root: rejected.
        bytes memory oldSig = _signCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, CREDENTIAL_SIGNER_KEY);
        vm.prank(publisher);
        vm.expectRevert(IERC8262OracleErrors.InvalidCredentialSignature.selector);
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, oldSig);

        // New key signs same root: accepted.
        bytes memory newSig = _signCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, ROTATED_SIGNER_KEY);
        vm.prank(publisher);
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, newSig);
        assertTrue(oracle.isValidCredentialRoot(root));
    }

    function test_setCredentialSigner_rotation_priorRootsStillProvable() public {
        // Roots published with the old key remain valid after rotation; only
        // *new* publishes need the new key.
        bytes32 oldRoot = keccak256("pre-rotation-root");
        _publishCredentialRoot(oldRoot);
        assertTrue(oracle.isValidCredentialRoot(oldRoot));

        vm.prank(owner);
        oracle.setCredentialSigner(DEFAULT_PROVIDER_ID, vm.addr(ROTATED_SIGNER_KEY));

        // Same root remains provable -- registry lookup is by root, not by signer.
        assertTrue(oracle.isValidCredentialRoot(oldRoot));
    }

    function test_setCredentialSigner_disable_blocksFuturePublishes() public {
        // Setting signer to address(0) trips the CredentialSignerNotSet guard
        // for any future publish, even with a previously-valid signature.
        vm.prank(owner);
        oracle.setCredentialSigner(DEFAULT_PROVIDER_ID, address(0));

        bytes32 root = keccak256("post-disable-root");
        uint64 nb = uint64(block.timestamp);
        uint64 na = uint64(block.timestamp + 1 hours);
        bytes memory sig = _signCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, CREDENTIAL_SIGNER_KEY);

        vm.prank(publisher);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.CredentialSignerNotSet.selector, DEFAULT_PROVIDER_ID)
        );
        oracle.publishCredentialRoot(DEFAULT_PROVIDER_ID, root, "", nb, na, sig);
    }

    // -------------------------------------------------------------------------
    // Config history compaction
    // -------------------------------------------------------------------------

    function test_compactConfigHistory_removesRevokedEntries() public {
        vm.startPrank(owner);
        // Add 4 more configs (total 5 with initial)
        bytes32 c2 = keccak256("c2");
        bytes32 c3 = keccak256("c3");
        bytes32 c4 = keccak256("c4");
        bytes32 c5 = keccak256("c5");
        oracle.updateProviderConfig(c2, "", _defaultProviders());
        oracle.updateProviderConfig(c3, "", _defaultProviders());
        oracle.updateProviderConfig(c4, "", _defaultProviders());
        oracle.updateProviderConfig(c5, "", _defaultProviders());
        assertEq(oracle.configHistoryLength(), 5);

        // Revoke 2 non-current entries
        oracle.revokeConfig(INITIAL_CONFIG);
        oracle.revokeConfig(c3);

        // Compact
        uint256 removed = oracle.compactConfigHistory();
        vm.stopPrank();

        assertEq(removed, 2);
        assertEq(oracle.configHistoryLength(), 3);
        // Current config is still the last entry
        assertEq(oracle.configHistoryAt(2), c5);
        // Ordering preserved: c2, c4, c5
        assertEq(oracle.configHistoryAt(0), c2);
        assertEq(oracle.configHistoryAt(1), c4);
    }

    function test_compactConfigHistory_noOp_whenNoneRevoked() public {
        vm.prank(owner);
        uint256 removed = oracle.compactConfigHistory();
        assertEq(removed, 0);
        assertEq(oracle.configHistoryLength(), 1);
    }

    function test_compactConfigHistory_revert_notOwner() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.compactConfigHistory();
    }

    function test_compactConfigHistory_allowsUpdatesAfterCompaction() public {
        vm.startPrank(owner);
        // Fill history to near capacity
        for (uint256 i = 1; i < oracle.MAX_CONFIG_HISTORY(); i++) {
            oracle.updateProviderConfig(keccak256(abi.encode(i)), "", _defaultProviders());
        }
        assertEq(oracle.configHistoryLength(), oracle.MAX_CONFIG_HISTORY());

        // Revoke a few old entries and compact
        oracle.revokeConfig(INITIAL_CONFIG);
        oracle.revokeConfig(keccak256(abi.encode(uint256(1))));
        oracle.compactConfigHistory();

        // Now we can add again
        oracle.updateProviderConfig(keccak256("new-after-compact"), "", _defaultProviders());
        vm.stopPrank();

        assertTrue(oracle.configHistoryLength() <= oracle.MAX_CONFIG_HISTORY());
    }

    // -------------------------------------------------------------------------
    // Merkle root registry
    // -------------------------------------------------------------------------

    function test_registerMerkleRoot() public {
        bytes32 root = bytes32(uint256(0xbeef));
        vm.prank(owner);
        vm.expectEmit(true, false, false, false);
        emit IERC8262Oracle.MerkleRootRegistered(ProofTypes.MEMBERSHIP, root);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);
        assertTrue(oracle.isValidMerkleRoot(ProofTypes.MEMBERSHIP, root));
    }

    function test_revokeMerkleRoot() public {
        bytes32 root = bytes32(uint256(0xbeef));
        vm.startPrank(owner);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);
        oracle.revokeMerkleRoot(ProofTypes.MEMBERSHIP, root);
        vm.stopPrank();
        assertFalse(oracle.isValidMerkleRoot(ProofTypes.MEMBERSHIP, root));
    }

    function test_registerMerkleRoot_revert_notOwner() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, bytes32(uint256(0xbeef)));
    }

    /// A NON_MEMBERSHIP root must not accept a MEMBERSHIP proof.
    function test_submitCompliance_membership_revert_rootRegisteredForNonMembership() public {
        bytes32 denylistRoot = bytes32(uint256(0xbad));
        vm.prank(owner);
        oracle.registerMerkleRoot(ProofTypes.NON_MEMBERSHIP, denylistRoot);

        bytes memory publicInputs = _membershipInputs(denylistRoot);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidMerkleRoot.selector, denylistRoot));
        oracle.submitCompliance(0, ProofTypes.MEMBERSHIP, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_registerMerkleRoot_revert_nonSetProofType() public {
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.InvalidMerkleRootProofType.selector, ProofTypes.COMPLIANCE)
        );
        oracle.registerMerkleRoot(ProofTypes.COMPLIANCE, bytes32(uint256(0xbeef)));
    }

    // -------------------------------------------------------------------------
    // PATTERN reporting threshold validation
    // -------------------------------------------------------------------------

    function test_submitCompliance_patternProof_revert_unregisteredThreshold() public {
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(1)), // analysis_type
            bytes32(uint256(1)), // result
            bytes32(uint256(99999)), // reporting_threshold (not registered)
            bytes32(uint256(86400)), // time_window
            bytes32(uint256(0xabcd)), // tx_set_hash
            bytes32(uint256(uint160(alice))), // submitter
            bytes32(0), // settlement_root
            bytes32(block.timestamp) // timestamp
        );
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.InvalidReportingThreshold.selector, bytes32(uint256(99999)))
        );
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_patternProof_revert_timeWindowTooSmall() public {
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(1)), // analysis_type
            bytes32(uint256(1)), // result
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(uint256(1)), // time_window = 1 second (too small)
            bytes32(uint256(0xabcd)), // tx_set_hash
            bytes32(uint256(uint160(alice))), // submitter
            bytes32(0), // settlement_root
            bytes32(block.timestamp) // timestamp
        );
        uint256 minWindow = oracle.MIN_TIME_WINDOW();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.TimeWindowTooSmall.selector, 1, minWindow));
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_patternProof_exactMinTimeWindow() public {
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(1)), // analysis_type
            bytes32(uint256(1)), // result
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(uint256(3600)), // time_window = exactly MIN_TIME_WINDOW
            bytes32(uint256(0xabcd)), // tx_set_hash
            bytes32(uint256(uint160(alice))), // submitter
            bytes32(0), // settlement_root
            bytes32(block.timestamp) // timestamp
        );
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
        assertEq(att.subject, alice);
    }

    function _patternInputsWithWindow(uint256 timeWindow) internal view returns (bytes memory) {
        return abi.encodePacked(
            bytes32(uint256(1)), // analysis_type
            bytes32(uint256(1)), // result
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(timeWindow), // time_window
            bytes32(uint256(0xabcd)), // tx_set_hash
            bytes32(uint256(uint160(alice))), // submitter
            bytes32(0), // settlement_root
            bytes32(block.timestamp) // timestamp
        );
    }

    function test_submitCompliance_patternProof_exactMaxTimeWindow() public {
        bytes memory publicInputs = _patternInputsWithWindow(oracle.MAX_TIME_WINDOW());
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
        assertEq(att.subject, alice);
    }

    function test_submitCompliance_patternProof_revert_timeWindowTooLarge() public {
        uint256 maxWindow = oracle.MAX_TIME_WINDOW();
        bytes memory publicInputs = _patternInputsWithWindow(maxWindow + 1);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.TimeWindowTooLarge.selector, maxWindow + 1, maxWindow)
        );
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    /// @dev A u64-max window would admit transactions of any age into a fresh proof.
    function test_submitCompliance_patternProof_revert_timeWindowU64Max() public {
        uint256 maxWindow = oracle.MAX_TIME_WINDOW();
        bytes memory publicInputs = _patternInputsWithWindow(type(uint64).max);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.TimeWindowTooLarge.selector, uint256(type(uint64).max), maxWindow
            )
        );
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // Timestamp staleness
    // -------------------------------------------------------------------------

    function test_submitCompliance_revert_staleComplianceTimestamp() public {
        vm.warp(1700000000);
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(0)), // jurisdiction_id
            DEFAULT_PROVIDER_SET_HASH,
            INITIAL_CONFIG,
            bytes32(uint256(1700000000 - 3601)), // timestamp: 1 second past MAX_PROOF_AGE
            bytes32(uint256(1)), // meets_threshold
            bytes32(uint256(uint160(alice))) // submitter
        );
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampStale.selector, 1700000000 - 3601, 1700000000)
        );
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _uniqueProof(), publicInputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_revert_futureComplianceTimestamp() public {
        vm.warp(1700000000);
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(0)),
            DEFAULT_PROVIDER_SET_HASH,
            INITIAL_CONFIG,
            bytes32(uint256(1700000000 + 1)), // timestamp: any future is rejected (audit M-1)
            bytes32(uint256(1)),
            bytes32(uint256(uint160(alice)))
        );
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampInFuture.selector, 1700000000 + 1, 1700000000)
        );
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _uniqueProof(), publicInputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_staleness_exactBoundary() public {
        vm.warp(1700000000);
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(0)),
            DEFAULT_PROVIDER_SET_HASH,
            INITIAL_CONFIG,
            bytes32(uint256(1700000000 - 3600)), // exactly at MAX_PROOF_AGE boundary
            bytes32(uint256(1)),
            bytes32(uint256(uint160(alice)))
        );
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _uniqueProof(), publicInputs, DEFAULT_PROVIDER_SET_HASH);
        assertEq(att.subject, alice);
    }

    function test_submitCompliance_revert_staleMembershipTimestamp() public {
        bytes32 root = bytes32(uint256(0xbeef));
        vm.prank(owner);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);

        vm.warp(1700000000);
        bytes memory publicInputs = abi.encodePacked(
            root,
            bytes32(uint256(1)),
            bytes32(uint256(1700000000 - 3601)), // stale
            bytes32(uint256(1)),
            bytes32(uint256(uint160(alice)))
        );
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampStale.selector, 1700000000 - 3601, 1700000000)
        );
        oracle.submitCompliance(0, ProofTypes.MEMBERSHIP, _uniqueProof(), publicInputs, bytes32(0));
    }

    uint256 internal constant FRESHNESS_NOW = 1700000000;

    function test_submitCompliance_revert_staleRiskScoreTimestamp() public {
        vm.warp(FRESHNESS_NOW);
        uint256 stale = FRESHNESS_NOW - oracle.MAX_PROOF_AGE() - 1;
        bytes memory publicInputs = _riskScoreInputs(INITIAL_CONFIG, alice, stale);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampStale.selector, stale, FRESHNESS_NOW));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_futureRiskScoreTimestamp() public {
        vm.warp(FRESHNESS_NOW);
        bytes memory publicInputs = _riskScoreInputs(INITIAL_CONFIG, alice, FRESHNESS_NOW + 1);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.ProofTimestampInFuture.selector, FRESHNESS_NOW + 1, FRESHNESS_NOW
            )
        );
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_riskScoreStaleness_exactBoundary() public {
        vm.warp(FRESHNESS_NOW);
        bytes memory publicInputs = _riskScoreInputs(INITIAL_CONFIG, alice, FRESHNESS_NOW - oracle.MAX_PROOF_AGE());
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    /// @dev Zero future tolerance: a proof stamped exactly at block.timestamp is accepted.
    function test_submitCompliance_riskScoreTimestamp_atBlockTimestamp() public {
        vm.warp(FRESHNESS_NOW);
        bytes memory publicInputs = _riskScoreInputs(INITIAL_CONFIG, alice, FRESHNESS_NOW);
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_stalePatternTimestamp() public {
        vm.warp(FRESHNESS_NOW);
        uint256 stale = FRESHNESS_NOW - oracle.MAX_PROOF_AGE() - 1;
        bytes memory publicInputs = _patternInputs(alice, stale);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampStale.selector, stale, FRESHNESS_NOW));
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_revert_futurePatternTimestamp() public {
        vm.warp(FRESHNESS_NOW);
        bytes memory publicInputs = _patternInputs(alice, FRESHNESS_NOW + 1);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.ProofTimestampInFuture.selector, FRESHNESS_NOW + 1, FRESHNESS_NOW
            )
        );
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    function test_submitCompliance_patternStaleness_exactBoundary() public {
        vm.warp(FRESHNESS_NOW);
        bytes memory publicInputs = _patternInputs(alice, FRESHNESS_NOW - oracle.MAX_PROOF_AGE());
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    /// @dev Zero future tolerance: a proof stamped exactly at block.timestamp is accepted.
    function test_submitCompliance_patternTimestamp_atBlockTimestamp() public {
        vm.warp(FRESHNESS_NOW);
        bytes memory publicInputs = _patternInputs(alice, FRESHNESS_NOW);
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), publicInputs, bytes32(0));
    }

    /// @dev RISK_SCORE / PATTERN do not ratchet: a fresh proof dated before an already accepted
    ///      one of the same type is accepted, and the per-type slot stays 0. MAX_PROOF_AGE is
    ///      their only time bound.
    function test_riskScoreAndPattern_acceptOlderFreshProofAfterNewer() public {
        vm.warp(FRESHNESS_NOW);
        uint256 older = FRESHNESS_NOW - 60;
        vm.startPrank(alice);
        oracle.submitCompliance(
            0, ProofTypes.RISK_SCORE, _uniqueProof(), _riskScoreInputs(INITIAL_CONFIG, alice, FRESHNESS_NOW), bytes32(0)
        );
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), _patternInputs(alice, FRESHNESS_NOW), bytes32(0));
        oracle.submitCompliance(
            0, ProofTypes.RISK_SCORE, _uniqueProof(), _riskScoreInputs(INITIAL_CONFIG, alice, older), bytes32(0)
        );
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), _patternInputs(alice, older), bytes32(0));
        vm.stopPrank();

        assertEq(oracle.lastProofTimestampByType(alice, 0, ProofTypes.RISK_SCORE), 0);
        assertEq(oracle.lastProofTimestampByType(alice, 0, ProofTypes.PATTERN), 0);
        // Neither type writes the checkCompliance slot, so the jurisdiction ratchet is untouched.
        assertEq(oracle.lastProofTimestamp(alice, 0), 0);
    }

    /// @dev A pre-#33 layout (8-word RISK_SCORE, 7-word PATTERN) reverts with a decodable
    ///      length error before any validator slices the inputs.
    function test_submitCompliance_revert_legacyLayoutLength() public {
        vm.warp(FRESHNESS_NOW);
        bytes memory risk = _riskScoreInputs(INITIAL_CONFIG, alice, FRESHNESS_NOW);
        bytes memory legacyRisk = new bytes(256);
        for (uint256 i; i < 256; i++) {
            legacyRisk[i] = risk[i];
        }
        bytes memory pattern = _patternInputs(alice, FRESHNESS_NOW);
        bytes memory legacyPattern = new bytes(224);
        for (uint256 i; i < 224; i++) {
            legacyPattern[i] = pattern[i];
        }

        vm.startPrank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(ProofTypes.InvalidPublicInputLength.selector, ProofTypes.RISK_SCORE, 9, 8)
        );
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), legacyRisk, bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.InvalidPublicInputLength.selector, ProofTypes.PATTERN, 8, 7));
        oracle.submitCompliance(0, ProofTypes.PATTERN, _uniqueProof(), legacyPattern, bytes32(0));
        vm.stopPrank();
    }

    function test_registerReportingThreshold_revert_notOwner() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.registerReportingThreshold(0, bytes32(uint256(20000)));
    }

    function test_revokeReportingThreshold() public {
        bytes32 threshold = bytes32(uint256(10000));
        vm.prank(owner);
        oracle.revokeReportingThreshold(threshold);
        assertFalse(oracle.isValidReportingThreshold(threshold));
        // The jurisdiction keeps pointing at it; registries refuse new trades on a revoked value.
        assertEq(oracle.jurisdictionReportingThreshold(0), threshold);
    }

    /// @notice Review L-4: 0 retires a jurisdiction's split support without adding 0 to the
    ///         PATTERN set or touching a value other jurisdictions share.
    function test_registerReportingThreshold_zeroUnsetsJurisdiction() public {
        bytes32 shared = oracle.jurisdictionReportingThreshold(0);
        vm.prank(owner);
        oracle.registerReportingThreshold(1, shared);

        vm.expectEmit(true, false, false, true, address(oracle));
        emit ERC8262Oracle.JurisdictionReportingThresholdSet(1, bytes32(0));
        vm.prank(owner);
        oracle.registerReportingThreshold(1, bytes32(0));
        assertEq(oracle.jurisdictionReportingThreshold(1), bytes32(0));
        assertFalse(oracle.isValidReportingThreshold(bytes32(0)));
        assertTrue(oracle.isValidReportingThreshold(shared));
        assertEq(oracle.jurisdictionReportingThreshold(0), shared);
    }

    /// @notice Review L-4: only jurisdictions 0-4 exist.
    function test_registerReportingThreshold_revert_invalidJurisdiction() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(JurisdictionConfig.InvalidJurisdiction.selector, 5));
        oracle.registerReportingThreshold(5, bytes32(uint256(20000)));
    }

    /// @notice A new value joins the PATTERN set and becomes the jurisdiction's threshold.
    function test_registerReportingThreshold_setsJurisdiction() public {
        bytes32 threshold = bytes32(uint256(20000));
        vm.expectEmit(true, false, false, true, address(oracle));
        emit IERC8262Oracle.ReportingThresholdRegistered(threshold);
        vm.expectEmit(true, false, false, true, address(oracle));
        emit ERC8262Oracle.JurisdictionReportingThresholdSet(1, threshold);
        vm.prank(owner);
        oracle.registerReportingThreshold(1, threshold);
        assertTrue(oracle.isValidReportingThreshold(threshold));
        assertEq(oracle.jurisdictionReportingThreshold(1), threshold);
        assertEq(oracle.jurisdictionReportingThreshold(0), bytes32(uint256(10000)));
    }

    // -------------------------------------------------------------------------
    // TOCTOU: view verifier prevents reentrancy
    // -------------------------------------------------------------------------

    function test_submitCompliance_viewVerifierPreventsReentrancy() public {
        // After the view fix, the verifier's verify() is view, so it cannot
        // call back into setVerifier(). This test confirms verifierUsed matches
        // the actual verifier used for verification by checking consistency
        // across a verifier upgrade scenario.
        bytes memory proof1 = _uniqueProof();
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att1 =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof1, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);

        // Upgrade verifier mid-session via timelock
        PassingVerifier newStub = new PassingVerifier();
        vm.prank(owner);
        verifier.proposeVerifier(ProofTypes.COMPLIANCE, address(newStub), address(newStub).codehash);
        vm.warp(block.timestamp + 24 hours);
        vm.prank(owner);
        verifier.executeVerifierUpdate(ProofTypes.COMPLIANCE);

        bytes memory proof2 = _uniqueProof();
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att2 =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof2, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);

        // Each attestation records the verifier that was actually used
        assertEq(att1.verifierUsed, address(stubVerifier));
        assertEq(att2.verifierUsed, address(newStub));
        assertTrue(att1.verifierUsed != att2.verifierUsed);
    }

    // -------------------------------------------------------------------------
    // Ownership edge case (Oracle)
    // -------------------------------------------------------------------------

    function test_transferOwnership_revert_zeroAddress() public {
        vm.prank(owner);
        vm.expectRevert(Ownable2Step.ZeroAddress.selector);
        oracle.transferOwnership(address(0));
    }

    // -------------------------------------------------------------------------
    // Additional fuzz tests
    // -------------------------------------------------------------------------

    function testFuzz_publicInputEncoding_roundTrips(bytes32 a, bytes32 b, bytes32 c) public pure {
        // Verify that abi.encodePacked produces correctly aligned 32-byte slots
        bytes memory packed = abi.encodePacked(a, b, c);
        assertEq(packed.length, 96);
        assertEq(packed.length % 32, 0);
        // Verify individual slots via direct memory reads
        bytes32 slot0;
        bytes32 slot1;
        bytes32 slot2;
        assembly {
            slot0 := mload(add(packed, 32))
            slot1 := mload(add(packed, 64))
            slot2 := mload(add(packed, 96))
        }
        assertEq(slot0, a);
        assertEq(slot1, b);
        assertEq(slot2, c);
    }

    function testFuzz_proofHash_uniquePerType(bytes memory proof, uint8 typeA, uint8 typeB) public view {
        vm.assume(typeA != typeB);
        bytes32 hashA = oracle.computeProofHash(proof, typeA);
        bytes32 hashB = oracle.computeProofHash(proof, typeB);
        assertTrue(hashA != hashB);
    }

    function test_proofHash_boundToChainAndAddress() public {
        bytes memory proof = _uniqueProof();
        bytes32 hashHere = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);

        // Same proof on a different chain id must produce a different hash
        vm.chainId(block.chainid + 1);
        bytes32 hashOtherChain = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);
        assertTrue(hashHere != hashOtherChain);

        // Same proof on a different oracle deployment must produce a different hash
        vm.chainId(block.chainid - 1);
        ERC8262Oracle other = new ERC8262Oracle(address(verifier), owner, INITIAL_CONFIG, _defaultProviders());
        bytes32 hashOtherOracle = other.computeProofHash(proof, ProofTypes.COMPLIANCE);
        assertTrue(hashHere != hashOtherOracle);
    }

    function testFuzz_submitCompliance_allProofTypes(uint8 proofType) public {
        proofType = uint8(bound(proofType, 1, 6));
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs;

        if (proofType == ProofTypes.COMPLIANCE) {
            publicInputs = _complianceInputs();
        } else if (proofType == ProofTypes.RISK_SCORE) {
            publicInputs = _riskScoreInputs(INITIAL_CONFIG);
        } else if (proofType == ProofTypes.PATTERN) {
            publicInputs = abi.encodePacked(
                bytes32(uint256(1)),
                bytes32(uint256(1)),
                bytes32(uint256(10000)),
                bytes32(uint256(86400)),
                bytes32(uint256(0xabcd)),
                bytes32(uint256(uint160(alice))),
                bytes32(0), // settlement_root
                bytes32(block.timestamp) // timestamp
            );
        } else if (proofType == ProofTypes.ATTESTATION) {
            bytes32 root = bytes32(uint256(0xbeef));
            _publishCredentialRoot(root);
            publicInputs = _attestationInputs(root);
        } else if (proofType == ProofTypes.MEMBERSHIP) {
            bytes32 root = bytes32(uint256(0xbeef));
            vm.prank(owner);
            oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);
            publicInputs = _membershipInputs(root);
        } else {
            bytes32 root = bytes32(uint256(0xbeef));
            vm.prank(owner);
            oracle.registerMerkleRoot(ProofTypes.NON_MEMBERSHIP, root);
            publicInputs = _nonMembershipInputs(root);
        }

        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            0,
            proofType,
            proof,
            publicInputs,
            proofType == ProofTypes.COMPLIANCE ? DEFAULT_PROVIDER_SET_HASH : bytes32(0)
        );
        assertEq(att.subject, alice);
        assertEq(att.jurisdictionId, 0);
        assertTrue(att.meetsThreshold);
    }

    // -------------------------------------------------------------------------
    // Stateful invariant properties
    // -------------------------------------------------------------------------

    function testFuzz_expiredAttestationNeverValid(uint256 elapsed) public {
        elapsed = bound(elapsed, 24 hours + 1, 365 days);
        _submitForAlice(0);
        vm.warp(block.timestamp + elapsed);
        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertFalse(valid);
    }

    function testFuzz_replayAlwaysReverts(uint8 jurisdictionId) public {
        // Test exercises replay protection on unsigned COMPLIANCE; bound to permissive
        // jurisdictions (EU=0, UK=2) since strict ones (US, SG, UAE) reject the unsigned variant.
        uint8[2] memory permissive = [uint8(0), uint8(2)];
        jurisdictionId = permissive[uint256(bound(jurisdictionId, 0, 1))];
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = _complianceInputsFor(jurisdictionId, DEFAULT_PROVIDER_SET_HASH);

        bytes32 expectedHash = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);

        vm.prank(alice);
        oracle.submitCompliance(jurisdictionId, ProofTypes.COMPLIANCE, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH);

        // Replay with same proof and same type always reverts
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofAlreadyUsed.selector, expectedHash));
        oracle.submitCompliance(jurisdictionId, ProofTypes.COMPLIANCE, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function testFuzz_attestationFieldsConsistent(uint8 jurisdictionId) public {
        uint8[2] memory permissive = [uint8(0), uint8(2)];
        jurisdictionId = permissive[uint256(bound(jurisdictionId, 0, 1))];
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = _complianceInputsFor(jurisdictionId, DEFAULT_PROVIDER_SET_HASH);

        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            jurisdictionId, ProofTypes.COMPLIANCE, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH
        );

        // Attestation fields must be internally consistent
        assertEq(att.subject, alice);
        assertEq(att.jurisdictionId, jurisdictionId);
        assertTrue(att.meetsThreshold);
        assertEq(att.expiresAt, att.timestamp + oracle.attestationTTL());
        assertEq(att.proofHash, oracle.computeProofHash(proof, ProofTypes.COMPLIANCE));
        assertEq(att.publicInputsHash, keccak256(publicInputs));
        assertEq(att.providerSetHash, DEFAULT_PROVIDER_SET_HASH);
        assertTrue(att.verifierUsed != address(0));

        // Stored attestation must match returned attestation
        (bool valid, IERC8262Oracle.ComplianceAttestation memory stored) = oracle.checkCompliance(alice, jurisdictionId);
        assertTrue(valid);
        assertEq(stored.proofHash, att.proofHash);
        assertEq(stored.verifierUsed, att.verifierUsed);
    }

    function testFuzz_revokedConfigBlocksSubmission(bytes32 newConfig) public {
        vm.assume(newConfig != INITIAL_CONFIG && newConfig != bytes32(0));

        vm.startPrank(owner);
        oracle.updateProviderConfig(newConfig, "", _defaultProviders());
        oracle.revokeConfig(INITIAL_CONFIG);
        vm.stopPrank();

        // Proof using revoked config must fail
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, INITIAL_CONFIG));
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
    }

    // -------------------------------------------------------------------------
    // Pause mechanism
    // -------------------------------------------------------------------------

    /// Pausing the Verifier stops Oracle submissions.
    function test_verifierRouterPause_blocksSubmitCompliance() public {
        vm.prank(owner);
        verifier.pause();

        vm.prank(alice);
        vm.expectRevert(Pausable.ContractPaused.selector);
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_verifierRouterProofTypePause_blocksSubmitCompliance() public {
        vm.prank(owner);
        verifier.pauseProofType(ProofTypes.COMPLIANCE);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ERC8262Verifier.ProofTypePaused.selector, ProofTypes.COMPLIANCE));
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_pause_blocksSubmitCompliance() public {
        vm.prank(owner);
        oracle.pause();

        vm.prank(alice);
        vm.expectRevert(Pausable.ContractPaused.selector);
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_pause_allowsCheckCompliance() public {
        _submitForAlice(0);
        vm.prank(owner);
        oracle.pause();

        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertTrue(valid);
    }

    function test_pause_allowsGetHistoricalProof() public {
        bytes memory proof = _uniqueProof();
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);

        vm.prank(owner);
        oracle.pause();

        bytes32 proofHash = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.getHistoricalProof(proofHash);
        assertEq(att.subject, alice);
    }

    function test_unpause_resumesSubmitCompliance() public {
        vm.startPrank(owner);
        oracle.pause();
        oracle.unpause();
        vm.stopPrank();

        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
        assertEq(att.subject, alice);
    }

    function test_pause_revert_notOwner() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.pause();
    }

    function test_unpause_revert_notOwner() public {
        vm.prank(owner);
        oracle.pause();

        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.unpause();
    }

    function test_pause_revert_alreadyPaused() public {
        vm.startPrank(owner);
        oracle.pause();
        vm.expectRevert(Pausable.ContractPaused.selector);
        oracle.pause();
        vm.stopPrank();
    }

    function test_unpause_revert_notPaused() public {
        vm.prank(owner);
        vm.expectRevert(Pausable.ContractNotPaused.selector);
        oracle.unpause();
    }

    function test_pause_emitsEvent() public {
        vm.prank(owner);
        vm.expectEmit(false, false, false, true);
        emit Pausable.Paused(owner);
        oracle.pause();
    }

    function test_unpause_emitsEvent() public {
        vm.prank(owner);
        oracle.pause();

        vm.prank(owner);
        vm.expectEmit(false, false, false, true);
        emit Pausable.Unpaused(owner);
        oracle.unpause();
    }

    // -------------------------------------------------------------------------
    // Per-proof-type pause
    // -------------------------------------------------------------------------

    function test_pauseProofType_blocksSubmitCompliance() public {
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.COMPLIANCE);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofTypePaused.selector, ProofTypes.COMPLIANCE));
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _dummyProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function test_pauseProofType_allowsOtherTypes() public {
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.RISK_SCORE);

        // COMPLIANCE should still work (stub verifier passes)
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _dummyProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function test_pauseProofType_allowsCheckCompliance() public {
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.COMPLIANCE);

        // Read functions should still work
        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertFalse(valid);
    }

    function test_unpauseProofType_resumesSubmissions() public {
        vm.startPrank(owner);
        oracle.pauseProofType(ProofTypes.COMPLIANCE);
        oracle.unpauseProofType(ProofTypes.COMPLIANCE);
        vm.stopPrank();

        // After unpausing, submission should succeed (stub verifier passes)
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, _dummyProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function test_pauseProofType_revert_notOwner() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.pauseProofType(ProofTypes.COMPLIANCE);
    }

    function test_isProofTypePaused() public {
        assertFalse(oracle.isProofTypePaused(ProofTypes.COMPLIANCE));
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.COMPLIANCE);
        assertTrue(oracle.isProofTypePaused(ProofTypes.COMPLIANCE));
    }

    // -------------------------------------------------------------------------
    // Config history bounds
    // -------------------------------------------------------------------------

    /// A full history evicts its oldest entry (FIFO) instead of blocking weight rotation.
    function test_updateProviderConfig_historyFull_evictsOldest() public {
        vm.startPrank(owner);
        // setUp already pushed 1 (initial config). Push 255 more to reach 256.
        for (uint256 i; i < 255; i++) {
            oracle.updateProviderConfig(keccak256(abi.encodePacked("fill-", i)), "", _defaultProviders());
        }
        assertEq(oracle.configHistoryLength(), 256);

        bytes32 next = keccak256("overflow");
        vm.expectEmit(true, false, false, false);
        emit ERC8262Oracle.ConfigEvicted(INITIAL_CONFIG);
        oracle.updateProviderConfig(next, "", _defaultProviders());
        vm.stopPrank();

        assertEq(oracle.configHistoryLength(), 256);
        assertEq(oracle.configHistoryAt(0), keccak256(abi.encodePacked("fill-", uint256(0))));
        assertEq(oracle.configHistoryAt(255), next);
        assertFalse(oracle.isValidConfig(INITIAL_CONFIG));
        assertEq(oracle.getProviderConfigExpansion(INITIAL_CONFIG).length, 0);
    }

    /// Re-registering a historical hash reverts.
    function test_updateProviderConfig_revert_historicalHash() public {
        vm.startPrank(owner);
        oracle.updateProviderConfig(keccak256("second"), "", _defaultProviders());
        vm.expectRevert(IERC8262OracleErrors.AlreadyRegistered.selector);
        oracle.updateProviderConfig(INITIAL_CONFIG, "", _defaultProviders());
        vm.stopPrank();
    }

    function test_updateProviderConfig_revert_zeroHash() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, bytes32(0)));
        oracle.updateProviderConfig(bytes32(0), "", _defaultProviders());
    }

    function test_revokeConfig_revert_unregistered() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.NotRegistered.selector);
        oracle.revokeConfig(keccak256("never-registered"));
    }

    function test_updateProviderConfig_revert_duplicateConfig() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.ConfigAlreadyCurrent.selector);
        oracle.updateProviderConfig(INITIAL_CONFIG, "", _defaultProviders());
    }

    // -------------------------------------------------------------------------
    // Constructor: zero config hash
    // -------------------------------------------------------------------------

    function test_constructor_revert_zeroConfigHash() public {
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, bytes32(0)));
        new ERC8262Oracle(address(verifier), owner, bytes32(0), _defaultProviders());
    }

    // -------------------------------------------------------------------------
    // Idempotency guards
    // -------------------------------------------------------------------------

    function test_registerMerkleRoot_revert_alreadyRegistered() public {
        bytes32 root = bytes32(uint256(0xbeef));
        vm.startPrank(owner);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);
        vm.expectRevert(IERC8262OracleErrors.AlreadyRegistered.selector);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);
        vm.stopPrank();
    }

    function test_revokeMerkleRoot_revert_notRegistered() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.NotRegistered.selector);
        oracle.revokeMerkleRoot(ProofTypes.MEMBERSHIP, bytes32(uint256(0xdead)));
    }

    /// @notice Jurisdictions may share a value: registering one already in the set only moves
    ///         the jurisdiction to it (one event), instead of reverting `AlreadyRegistered`.
    function test_registerReportingThreshold_sharedValue() public {
        // 10000 already registered for jurisdiction 0 in setUp
        bytes32 threshold = bytes32(uint256(10000));
        vm.recordLogs();
        vm.prank(owner);
        oracle.registerReportingThreshold(2, threshold);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics[0], ERC8262Oracle.JurisdictionReportingThresholdSet.selector);
        assertEq(oracle.jurisdictionReportingThreshold(2), threshold);
        assertEq(oracle.jurisdictionReportingThreshold(0), threshold);
    }

    function test_revokeReportingThreshold_revert_notRegistered() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.NotRegistered.selector);
        oracle.revokeReportingThreshold(bytes32(uint256(99999)));
    }

    // -------------------------------------------------------------------------
    // Unknown proof type guard
    // -------------------------------------------------------------------------

    function test_submitCompliance_revert_unknownProofType_zero() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.InvalidProofType.selector, 0x00));
        oracle.submitCompliance(0, 0x00, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_revert_unknownProofType_outOfRange() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.InvalidProofType.selector, 0x0a));
        oracle.submitCompliance(0, 0x0a, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    /// @dev Unknown types never reach `validatePublicInputs`: unaligned inputs still report
    ///      InvalidProofType, not UnalignedPublicInputs.
    function test_submitCompliance_revert_unknownProofType_unalignedInputs() public {
        bytes memory unaligned = new bytes(33);
        vm.startPrank(alice);
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.InvalidProofType.selector, 0x00));
        oracle.submitCompliance(0, 0x00, _uniqueProof(), unaligned, DEFAULT_PROVIDER_SET_HASH);
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.InvalidProofType.selector, 0x0a));
        oracle.submitCompliance(0, 0x0a, _uniqueProof(), unaligned, DEFAULT_PROVIDER_SET_HASH);
        vm.stopPrank();
    }

    // -------------------------------------------------------------------------
    // Canonical proof words
    // -------------------------------------------------------------------------

    uint256 internal constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function test_submitCompliance_revert_nonCanonicalProofWord() public {
        bytes memory proof = _uniqueProof();
        _setProofWord(proof, 3, SCALAR_FIELD);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.NonCanonicalProof.selector, 3));
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    /// @dev The loop covers every full word, the last included.
    function test_submitCompliance_revert_nonCanonicalLastProofWord() public {
        bytes memory proof = _uniqueProof();
        uint256 last = proof.length / 32 - 1;
        _setProofWord(proof, last, SCALAR_FIELD);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.NonCanonicalProof.selector, last));
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_acceptsLargestCanonicalProofWord() public {
        bytes memory proof = _uniqueProof();
        _setProofWord(proof, proof.length / 32 - 1, SCALAR_FIELD - 1);
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function _setProofWord(bytes memory proof, uint256 word, uint256 value) internal pure {
        uint256 offset = 0x20 + word * 0x20;
        assembly {
            mstore(add(proof, offset), value)
        }
    }

    // -------------------------------------------------------------------------
    // Ownership transfer cancellation
    // -------------------------------------------------------------------------

    function test_transferOwnership_emitsCancellation_whenPendingExists() public {
        address bob = makeAddr("bob");
        vm.startPrank(owner);
        oracle.transferOwnership(alice);

        vm.expectEmit(true, false, false, false);
        emit Ownable2Step.OwnershipTransferCancelled(alice);
        oracle.transferOwnership(bob);
        vm.stopPrank();
    }

    function test_transferOwnership_noCancellation_whenNoPending() public {
        // First transfer should not emit cancellation
        vm.prank(owner);
        vm.recordLogs();
        oracle.transferOwnership(alice);

        Vm.Log[] memory entries = vm.getRecordedLogs();
        for (uint256 i; i < entries.length; i++) {
            assertTrue(
                entries[i].topics[0] != keccak256("OwnershipTransferCancelled(address)"), "should not emit cancellation"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Fuzz: negative result fields always revert
    // -------------------------------------------------------------------------

    function testFuzz_submitCompliance_revert_negativeResult_allTypes(uint8 proofType) public {
        proofType = uint8(bound(proofType, 1, 6));
        bytes memory publicInputs;

        if (proofType == ProofTypes.COMPLIANCE) {
            publicInputs = abi.encodePacked(
                bytes32(uint256(0)),
                DEFAULT_PROVIDER_SET_HASH,
                INITIAL_CONFIG,
                bytes32(block.timestamp),
                bytes32(uint256(0)), // meets_threshold = 0
                bytes32(uint256(uint160(alice))) // submitter
            );
        } else if (proofType == ProofTypes.RISK_SCORE) {
            publicInputs = abi.encodePacked(
                bytes32(uint256(1)),
                bytes32(uint256(1)),
                bytes32(uint256(5000)),
                bytes32(uint256(0)),
                bytes32(uint256(0)),
                INITIAL_CONFIG, // result = 0
                bytes32(uint256(0xeeff)), // provider_set_hash
                bytes32(block.timestamp), // timestamp
                bytes32(uint256(uint160(alice))) // submitter
            );
        } else if (proofType == ProofTypes.PATTERN) {
            publicInputs = abi.encodePacked(
                bytes32(uint256(1)),
                bytes32(uint256(0)), // result = 0
                bytes32(uint256(10000)),
                bytes32(uint256(86400)),
                bytes32(uint256(0xabcd)),
                bytes32(uint256(uint160(alice))), // submitter
                bytes32(0), // settlement_root
                bytes32(block.timestamp) // timestamp
            );
        } else if (proofType == ProofTypes.ATTESTATION) {
            bytes32 root = bytes32(uint256(0xbeef));
            _publishCredentialRoot(root);
            publicInputs = abi.encodePacked(
                bytes32(DEFAULT_PROVIDER_ID),
                bytes32(uint256(1)),
                bytes32(uint256(0)), // is_valid = 0
                root,
                bytes32(block.timestamp),
                bytes32(uint256(uint160(alice))) // submitter
            );
        } else if (proofType == ProofTypes.MEMBERSHIP) {
            bytes32 root = bytes32(uint256(0xbeef));
            vm.prank(owner);
            oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, root);
            publicInputs = abi.encodePacked(
                root,
                bytes32(uint256(1)),
                bytes32(block.timestamp),
                bytes32(uint256(0)), // is_member = 0
                bytes32(uint256(uint160(alice))) // submitter
            );
        } else {
            bytes32 root = bytes32(uint256(0xbeef));
            vm.prank(owner);
            oracle.registerMerkleRoot(ProofTypes.NON_MEMBERSHIP, root);
            publicInputs = abi.encodePacked(
                root,
                bytes32(uint256(1)),
                bytes32(block.timestamp),
                bytes32(uint256(0)), // is_non_member = 0
                bytes32(uint256(uint160(alice))) // submitter
            );
        }

        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        oracle.submitCompliance(
            0,
            proofType,
            _uniqueProof(),
            publicInputs,
            proofType == ProofTypes.COMPLIANCE ? DEFAULT_PROVIDER_SET_HASH : bytes32(0)
        );
    }

    function testFuzz_submitCompliance_revert_unknownProofType(uint8 proofType) public {
        // 0x01..0x09 are valid; 0x0a+ are out of range.
        vm.assume(proofType == 0 || proofType > 9);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.InvalidProofType.selector, proofType));
        oracle.submitCompliance(0, proofType, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    // -------------------------------------------------------------------------
    // Additional fuzz tests
    // -------------------------------------------------------------------------

    function testFuzz_submitCompliance_validJurisdictionPermutations(uint8 j) public {
        // Unsigned COMPLIANCE only valid for permissive jurisdictions.
        uint8[2] memory permissive = [uint8(0), uint8(2)];
        j = permissive[uint256(bound(j, 0, 1))];
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = _complianceInputsFor(j, DEFAULT_PROVIDER_SET_HASH);

        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(j, ProofTypes.COMPLIANCE, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH);
        assertEq(att.jurisdictionId, j);
        assertTrue(att.meetsThreshold);
    }

    function testFuzz_updateProviderConfig_metadataURI(uint256 seed) public {
        // Generate various URI strings: empty, short, long, special chars
        bytes memory raw;
        uint256 len = seed % 1025; // 0 to 1024 chars
        raw = new bytes(len);
        for (uint256 i; i < len; i++) {
            raw[i] = bytes1(uint8((seed >> (i % 32)) % 256));
        }
        string memory uri = string(raw);
        bytes32 config = keccak256(abi.encodePacked("fuzz-config-", seed));

        vm.prank(owner);
        oracle.updateProviderConfig(config, uri, _defaultProviders());
        assertEq(oracle.providerConfigHash(), config);
    }

    function testFuzz_corruptedProof_reverts(uint256 corruptionOffset, uint8 corruptionByte) public {
        // Load a real proof, corrupt at various positions, verify it fails
        bytes memory proof = _uniqueProof();
        uint256 proofLen = proof.length;
        corruptionOffset = bound(corruptionOffset, 0, proofLen - 1);

        // Flip a byte at corruptionOffset
        proof[corruptionOffset] = bytes1(corruptionByte);

        // Submit -- should either revert or return (verifier will decide).
        // With PassingVerifier stub, this actually passes. Use FailingVerifier instead.
        FailingVerifier failVerifier = new FailingVerifier();
        vm.startPrank(owner);
        verifier.proposeVerifier(ProofTypes.COMPLIANCE, address(failVerifier), address(failVerifier).codehash);
        vm.warp(block.timestamp + 24 hours);
        verifier.executeVerifierUpdate(ProofTypes.COMPLIANCE);
        vm.stopPrank();

        // A corrupted word at or above the scalar modulus is refused before verification.
        uint256 wordIndex = corruptionOffset / 32;
        uint256 word;
        assembly {
            word := mload(add(proof, add(0x20, mul(wordIndex, 0x20))))
        }
        vm.prank(alice);
        if (word >= SCALAR_FIELD) {
            vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.NonCanonicalProof.selector, wordIndex));
        } else {
            vm.expectRevert(IERC8262OracleErrors.ProofVerificationFailed.selector);
        }
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function testFuzz_paginatedHistory_arbitraryOffsetLimit(uint8 numProofs, uint256 offset, uint256 limit) public {
        numProofs = uint8(bound(numProofs, 0, 10));
        offset = bound(offset, 0, 20);
        limit = bound(limit, 0, 20);

        // Submit numProofs attestations
        vm.startPrank(alice);
        for (uint8 i; i < numProofs; i++) {
            oracle.submitCompliance(
                0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
            );
        }
        vm.stopPrank();

        // Paginated query should never revert
        (bytes32[] memory hashes, uint256 total) = oracle.getAttestationHistoryPaginated(alice, 0, offset, limit);

        assertEq(total, numProofs);

        if (offset >= total) {
            assertEq(hashes.length, 0);
        } else {
            uint256 expectedLen = offset + limit > total ? total - offset : limit;
            assertEq(hashes.length, expectedLen);
        }
    }

    function test_revokedConfig_proofsStillRetrievable() public {
        // Submit a proof with INITIAL_CONFIG
        bytes memory proof = _uniqueProof();
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
        bytes32 proofHash = att.proofHash;

        // Add new config, revoke old one
        vm.startPrank(owner);
        oracle.updateProviderConfig(keccak256("new-config"), "", _defaultProviders());
        oracle.revokeConfig(INITIAL_CONFIG);
        vm.stopPrank();

        // Historical proof should still be retrievable
        IERC8262Oracle.ComplianceAttestation memory historical = oracle.getHistoricalProof(proofHash);
        assertEq(historical.subject, alice);
        assertEq(historical.proofHash, proofHash);
        assertEq(historical.timestamp, att.timestamp);
    }

    // -------------------------------------------------------------------------
    // submitComplianceBatch
    // -------------------------------------------------------------------------

    function test_submitComplianceBatch_recordsAllAttestations() public {
        bytes memory proof1 = _uniqueProof();
        bytes memory proof2 = _uniqueProof();
        bytes memory proof3 = _uniqueProof();

        uint8[] memory proofTypes = new uint8[](3);
        proofTypes[0] = ProofTypes.COMPLIANCE;
        proofTypes[1] = ProofTypes.COMPLIANCE;
        proofTypes[2] = ProofTypes.COMPLIANCE;

        bytes[] memory proofs = new bytes[](3);
        proofs[0] = proof1;
        proofs[1] = proof2;
        proofs[2] = proof3;

        bytes[] memory inputs = new bytes[](3);
        inputs[0] = _complianceInputs();
        inputs[1] = _complianceInputs();
        inputs[2] = _complianceInputs();

        bytes32[] memory hashes = new bytes32[](3);
        hashes[0] = DEFAULT_PROVIDER_SET_HASH;
        hashes[1] = DEFAULT_PROVIDER_SET_HASH;
        hashes[2] = DEFAULT_PROVIDER_SET_HASH;

        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation[] memory atts =
            oracle.submitComplianceBatch(0, proofTypes, proofs, inputs, hashes);

        assertEq(atts.length, 3);
        for (uint256 i; i < 3; i++) {
            assertEq(atts[i].subject, alice);
            assertEq(atts[i].jurisdictionId, 0);
            assertTrue(atts[i].meetsThreshold);

            // Verify each is retrievable via getHistoricalProof
            IERC8262Oracle.ComplianceAttestation memory stored = oracle.getHistoricalProof(atts[i].proofHash);
            assertEq(stored.subject, alice);
            assertEq(stored.proofHash, atts[i].proofHash);
        }
    }

    function test_submitComplianceBatch_emitsEventsPerEntry() public {
        bytes memory proof1 = _uniqueProof();
        bytes memory proof2 = _uniqueProof();
        bytes memory proof3 = _uniqueProof();

        uint8[] memory proofTypes = new uint8[](3);
        proofTypes[0] = ProofTypes.COMPLIANCE;
        proofTypes[1] = ProofTypes.COMPLIANCE;
        proofTypes[2] = ProofTypes.COMPLIANCE;

        bytes[] memory proofs = new bytes[](3);
        proofs[0] = proof1;
        proofs[1] = proof2;
        proofs[2] = proof3;

        bytes[] memory inputs = new bytes[](3);
        inputs[0] = _complianceInputs();
        inputs[1] = _complianceInputs();
        inputs[2] = _complianceInputs();

        bytes32[] memory hashes = new bytes32[](3);
        hashes[0] = DEFAULT_PROVIDER_SET_HASH;
        hashes[1] = DEFAULT_PROVIDER_SET_HASH;
        hashes[2] = DEFAULT_PROVIDER_SET_HASH;

        vm.prank(alice);
        vm.recordLogs();
        oracle.submitComplianceBatch(0, proofTypes, proofs, inputs, hashes);

        Vm.Log[] memory entries = vm.getRecordedLogs();
        uint256 complianceVerifiedCount;
        bytes32 eventSig = keccak256("ComplianceVerified(address,uint8,bool,bytes32,uint256,uint256,uint8)");
        for (uint256 i; i < entries.length; i++) {
            if (entries[i].topics[0] == eventSig) {
                complianceVerifiedCount++;
            }
        }
        assertEq(complianceVerifiedCount, 3);
    }

    function test_submitComplianceBatch_revert_arrayLengthMismatch() public {
        uint8[] memory proofTypes = new uint8[](2);
        bytes[] memory proofs = new bytes[](3);
        bytes[] memory inputs = new bytes[](2);
        bytes32[] memory hashes = new bytes32[](2);

        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.BatchLengthMismatch.selector);
        oracle.submitComplianceBatch(0, proofTypes, proofs, inputs, hashes);
    }

    function test_submitComplianceBatch_revert_exceedsMaxBatchSize() public {
        uint256 size = oracle.MAX_BATCH_SIZE() + 1;
        uint8[] memory proofTypes = new uint8[](size);
        bytes[] memory proofs = new bytes[](size);
        bytes[] memory inputs = new bytes[](size);
        bytes32[] memory hashes = new bytes32[](size);

        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.BatchTooLarge.selector);
        oracle.submitComplianceBatch(0, proofTypes, proofs, inputs, hashes);
    }

    function test_submitComplianceBatch_revert_replayInBatch() public {
        bytes memory proof = _uniqueProof();

        uint8[] memory proofTypes = new uint8[](2);
        proofTypes[0] = ProofTypes.COMPLIANCE;
        proofTypes[1] = ProofTypes.COMPLIANCE;

        bytes[] memory proofs = new bytes[](2);
        proofs[0] = proof;
        proofs[1] = proof; // same proof

        bytes[] memory inputs = new bytes[](2);
        inputs[0] = _complianceInputs();
        inputs[1] = _complianceInputs();

        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = DEFAULT_PROVIDER_SET_HASH;
        hashes[1] = DEFAULT_PROVIDER_SET_HASH;
        bytes32 expectedHash = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofAlreadyUsed.selector, expectedHash));
        oracle.submitComplianceBatch(0, proofTypes, proofs, inputs, hashes);
    }

    function test_submitComplianceBatch_revert_anyProofFails() public {
        // Deploy a verifier that always fails, upgrade via timelock
        FailingVerifier failVerifier = new FailingVerifier();
        vm.prank(owner);
        verifier.proposeVerifier(ProofTypes.RISK_SCORE, address(failVerifier), address(failVerifier).codehash);
        vm.warp(block.timestamp + 24 hours);
        vm.prank(owner);
        verifier.executeVerifierUpdate(ProofTypes.RISK_SCORE);

        uint8[] memory proofTypes = new uint8[](2);
        proofTypes[0] = ProofTypes.COMPLIANCE;
        proofTypes[1] = ProofTypes.RISK_SCORE; // will fail verification

        bytes[] memory proofs = new bytes[](2);
        proofs[0] = _uniqueProof();
        proofs[1] = _uniqueProof();

        bytes[] memory inputs = new bytes[](2);
        inputs[0] = _complianceInputs();
        inputs[1] = _riskScoreInputs(INITIAL_CONFIG);

        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = DEFAULT_PROVIDER_SET_HASH;
        hashes[1] = bytes32(0);

        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.ProofVerificationFailed.selector);
        oracle.submitComplianceBatch(0, proofTypes, proofs, inputs, hashes);
    }

    function test_submitComplianceBatch_mixedProofTypes() public {
        uint8[] memory proofTypes = new uint8[](2);
        proofTypes[0] = ProofTypes.COMPLIANCE;
        proofTypes[1] = ProofTypes.RISK_SCORE;

        bytes[] memory proofs = new bytes[](2);
        proofs[0] = _uniqueProof();
        proofs[1] = _uniqueProof();

        bytes[] memory inputs = new bytes[](2);
        inputs[0] = _complianceInputs();
        inputs[1] = _riskScoreInputs(INITIAL_CONFIG);

        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = DEFAULT_PROVIDER_SET_HASH;
        hashes[1] = bytes32(0);

        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation[] memory atts =
            oracle.submitComplianceBatch(0, proofTypes, proofs, inputs, hashes);

        assertEq(atts.length, 2);
        // First is COMPLIANCE
        assertEq(oracle.getProofType(atts[0].proofHash), ProofTypes.COMPLIANCE);
        assertEq(atts[0].providerSetHash, DEFAULT_PROVIDER_SET_HASH);
        // Second is RISK_SCORE
        assertEq(oracle.getProofType(atts[1].proofHash), ProofTypes.RISK_SCORE);
        assertEq(atts[1].providerSetHash, bytes32(0)); // zeroed for non-COMPLIANCE
    }

    function test_submitComplianceBatch_revert_emptyBatch() public {
        uint8[] memory proofTypes = new uint8[](0);
        bytes[] memory proofs = new bytes[](0);
        bytes[] memory inputs = new bytes[](0);
        bytes32[] memory hashes = new bytes32[](0);

        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.EmptyBatch.selector);
        oracle.submitComplianceBatch(0, proofTypes, proofs, inputs, hashes);
    }

    function test_submitComplianceBatch_revert_whenPaused() public {
        vm.prank(owner);
        oracle.pause();

        uint8[] memory proofTypes = new uint8[](1);
        proofTypes[0] = ProofTypes.COMPLIANCE;
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _uniqueProof();
        bytes[] memory inputs = new bytes[](1);
        inputs[0] = _complianceInputs();
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = DEFAULT_PROVIDER_SET_HASH;

        vm.prank(alice);
        vm.expectRevert(Pausable.ContractPaused.selector);
        oracle.submitComplianceBatch(0, proofTypes, proofs, inputs, hashes);
    }

    // -------------------------------------------------------------------------
    // Signer pubkey hash registry (audit I-1)
    // -------------------------------------------------------------------------

    bytes32 internal constant TEST_SIGNER_PUBKEY_HASH = bytes32(uint256(0x5111));
    bytes32 internal constant OTHER_SIGNER_PUBKEY_HASH = bytes32(uint256(0x5222));

    function test_registerSignerPubkeyHash_happy() public {
        assertFalse(oracle.isValidSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH));
        vm.prank(owner);
        vm.expectEmit(true, true, false, false);
        emit ERC8262Oracle.SignerPubkeyHashRegistered(TEST_SIGNER_PUBKEY_HASH, 1);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        assertTrue(oracle.isValidSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH));
    }

    function test_registerSignerPubkeyHash_revert_zero() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidSignerPubkeyHash.selector, bytes32(0)));
        oracle.registerSignerPubkeyHash(bytes32(0), 1);
    }

    function test_registerSignerPubkeyHash_revert_alreadyRegistered() public {
        vm.startPrank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        vm.expectRevert(IERC8262OracleErrors.AlreadyRegistered.selector);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        vm.stopPrank();
    }

    function test_registerSignerPubkeyHash_revert_notRegistrar() public {
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
    }

    function test_revokeSignerPubkeyHash_happy() public {
        vm.startPrank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        vm.expectEmit(true, false, false, false);
        emit ERC8262Oracle.SignerPubkeyHashRevoked(TEST_SIGNER_PUBKEY_HASH);
        oracle.revokeSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH);
        vm.stopPrank();
        assertFalse(oracle.isValidSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH));
    }

    function test_revokeSignerPubkeyHash_revert_notRegistered() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.NotRegistered.selector);
        oracle.revokeSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH);
    }

    function test_revokeSignerPubkeyHash_revert_notRegistrar() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.revokeSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH);
    }

    // -------------------------------------------------------------------------
    // COMPLIANCE_SIGNED submission paths
    // -------------------------------------------------------------------------

    function test_submitCompliance_signed_happy() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);

        bytes memory inputs = _complianceSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, TEST_SIGNER_PUBKEY_HASH, alice);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
        assertEq(att.proofType, ProofTypes.COMPLIANCE_SIGNED);
        assertEq(att.providerSetHash, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_signed_revert_unregisteredSignerPubkeyHash() public {
        bytes memory inputs = _complianceSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, OTHER_SIGNER_PUBKEY_HASH, alice);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.InvalidSignerPubkeyHash.selector, OTHER_SIGNER_PUBKEY_HASH)
        );
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_signed_revert_revokedSignerPubkeyHash() public {
        vm.startPrank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        oracle.revokeSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH);
        vm.stopPrank();

        bytes memory inputs = _complianceSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, TEST_SIGNER_PUBKEY_HASH, alice);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.InvalidSignerPubkeyHash.selector, TEST_SIGNER_PUBKEY_HASH)
        );
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_signed_revert_submitterMismatch() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);

        // Inputs claim alice; caller is bob. Submitter check fires inside the signed validator.
        bytes memory inputs = _complianceSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, TEST_SIGNER_PUBKEY_HASH, alice);
        address bob = makeAddr("bob");
        vm.prank(bob);
        vm.expectRevert(IERC8262OracleErrors.SubmitterMismatch.selector);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    // -------------------------------------------------------------------------
    // RISK_SCORE_SIGNED submission paths
    // -------------------------------------------------------------------------

    function test_submitCompliance_riskScoreSigned_happy() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);

        bytes memory inputs = _riskScoreSignedInputs(INITIAL_CONFIG, TEST_SIGNER_PUBKEY_HASH, alice);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.RISK_SCORE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
        assertEq(att.proofType, ProofTypes.RISK_SCORE_SIGNED);
        // RISK_SCORE-class proofs do not carry providerSetHash on the attestation.
        assertEq(att.providerSetHash, bytes32(0));
    }

    function test_submitCompliance_riskScoreSigned_revert_unregisteredSignerPubkeyHash() public {
        bytes memory inputs = _riskScoreSignedInputs(INITIAL_CONFIG, OTHER_SIGNER_PUBKEY_HASH, alice);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.InvalidSignerPubkeyHash.selector, OTHER_SIGNER_PUBKEY_HASH)
        );
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    // Review #5: the 0x08 signed timestamp is the proof time and is freshness-checked
    // like 0x07's, so a provider signature cannot mint attestations after MAX_PROOF_AGE.

    function test_submitCompliance_riskScoreSigned_ratchetsOnSignedTimestamp() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        vm.warp(1700000000);

        bytes memory inputs = _riskScoreSignedInputs(INITIAL_CONFIG, TEST_SIGNER_PUBKEY_HASH, alice, 1700000000 - 1800);
        vm.prank(alice);
        oracle.submitCompliance(1, ProofTypes.RISK_SCORE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
        assertEq(oracle.lastProofTimestampByType(alice, 1, ProofTypes.RISK_SCORE_SIGNED), 1700000000 - 1800);
    }

    function test_submitCompliance_riskScoreSigned_staleness_exactBoundary() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        vm.warp(1700000000);

        bytes memory inputs = _riskScoreSignedInputs(INITIAL_CONFIG, TEST_SIGNER_PUBKEY_HASH, alice, 1700000000 - 3600);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(1, ProofTypes.RISK_SCORE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
        assertEq(att.proofType, ProofTypes.RISK_SCORE_SIGNED);
    }

    function test_submitCompliance_riskScoreSigned_revert_staleTimestamp() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        vm.warp(1700000000);

        bytes memory inputs = _riskScoreSignedInputs(INITIAL_CONFIG, TEST_SIGNER_PUBKEY_HASH, alice, 1700000000 - 3601);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampStale.selector, 1700000000 - 3601, 1700000000)
        );
        oracle.submitCompliance(1, ProofTypes.RISK_SCORE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_riskScoreSigned_revert_futureTimestamp() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        vm.warp(1700000000);

        bytes memory inputs = _riskScoreSignedInputs(INITIAL_CONFIG, TEST_SIGNER_PUBKEY_HASH, alice, 1700000000 + 1);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampInFuture.selector, 1700000000 + 1, 1700000000)
        );
        oracle.submitCompliance(1, ProofTypes.RISK_SCORE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_submitCompliance_riskScoreSigned_revert_complianceSignedInputs() public {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);

        // A COMPLIANCE_SIGNED bundle is not a RISK_SCORE_SIGNED one: rejected as 0x08...
        bytes memory inputs = _complianceSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, TEST_SIGNER_PUBKEY_HASH, alice);
        vm.prank(alice);
        vm.expectRevert();
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);

        // ...while the same inputs are accepted as the type they were built for.
        vm.prank(alice);
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    // -------------------------------------------------------------------------
    // Jurisdiction-flag enforcement (US, SG, UAE strict; EU, UK permissive)
    // -------------------------------------------------------------------------

    function test_strictJurisdiction_rejects_unsignedCompliance() public {
        bytes memory inputs = _complianceInputsFor(
            1,
            /* US */
            DEFAULT_PROVIDER_SET_HASH,
            alice
        );
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.SignedSignalsRequired.selector, 1, ProofTypes.COMPLIANCE)
        );
        oracle.submitCompliance(1, ProofTypes.COMPLIANCE, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_strictJurisdiction_rejects_unsignedRiskScore() public {
        bytes memory inputs = _riskScoreInputs(INITIAL_CONFIG);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.SignedSignalsRequired.selector, 3, ProofTypes.RISK_SCORE)
        );
        oracle.submitCompliance(
            3,
            /* SG */
            ProofTypes.RISK_SCORE,
            _uniqueProof(),
            inputs,
            DEFAULT_PROVIDER_SET_HASH
        );
    }

    /// A strict jurisdiction accepts signed screening only from M >= 2 providers: single-signer
    /// COMPLIANCE_SIGNED is refused (see test_complianceSigned_belowMultiProviderFloor_refused),
    /// COMPLIANCE_MULTI_SIGNED at the floor is accepted.
    function test_strictJurisdiction_acceptsMultiSignedCompliance() public {
        bytes32 signerB = bytes32(uint256(0x51B));
        vm.startPrank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);
        oracle.registerSignerPubkeyHash(signerB, 2);
        vm.stopPrank();

        bytes32[5] memory signers = [TEST_SIGNER_PUBKEY_HASH, signerB, bytes32(0), bytes32(0), bytes32(0)];
        bytes memory inputs = _complianceMultiSignedInputs(1, DEFAULT_PROVIDER_SET_HASH, 2, signers, alice);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            1, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
        assertEq(att.jurisdictionId, 1);
    }

    function test_permissiveJurisdiction_acceptsSignedCompliance() public {
        // Permissive jurisdictions also accept signed proofs (signed is a stricter
        // proof and never rejected on policy grounds).
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 1);

        bytes memory inputs = _complianceSignedInputs(
            0,
            /* EU */
            DEFAULT_PROVIDER_SET_HASH,
            TEST_SIGNER_PUBKEY_HASH,
            alice
        );
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
        assertEq(att.jurisdictionId, 0);
    }

    // -------------------------------------------------------------------------
    // COMPLIANCE_MULTI_SIGNED submission paths (M-of-N quorum, up to 5 signers)
    // -------------------------------------------------------------------------

    bytes32 internal constant SIGNER_HASH_A = bytes32(uint256(0x5AAA));
    bytes32 internal constant SIGNER_HASH_B = bytes32(uint256(0x5BBB));
    bytes32 internal constant SIGNER_HASH_C = bytes32(uint256(0x5CCC));
    bytes32 internal constant SIGNER_HASH_D = bytes32(uint256(0x5DDD));
    bytes32 internal constant SIGNER_HASH_E = bytes32(uint256(0x5EEE));

    function _registerThreeSigners() internal {
        vm.startPrank(owner);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_A, 1);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_B, 2);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_C, 3);
        vm.stopPrank();
    }

    function _registerFiveSigners() internal {
        vm.startPrank(owner);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_A, 1);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_B, 2);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_C, 3);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_D, 4);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_E, 5);
        vm.stopPrank();
    }

    function test_submitCompliance_multiSigned_happy_2of3() public {
        _registerThreeSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, SIGNER_HASH_C, bytes32(0), bytes32(0)];

        bytes memory inputs = _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 2, hashes, alice);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
        assertEq(att.proofType, ProofTypes.COMPLIANCE_MULTI_SIGNED);
        assertEq(att.providerSetHash, DEFAULT_PROVIDER_SET_HASH);
        assertEq(att.jurisdictionId, 0);
    }

    function test_submitCompliance_multiSigned_happy_3of5() public {
        _registerFiveSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, SIGNER_HASH_C, SIGNER_HASH_D, SIGNER_HASH_E];

        bytes memory inputs = _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 3, hashes, alice);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
        assertEq(att.proofType, ProofTypes.COMPLIANCE_MULTI_SIGNED);
    }

    function test_submitCompliance_multiSigned_revert_insufficientSigners() public {
        _registerThreeSigners();
        // Only 2 active slots but threshold_m requires 3.
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, bytes32(0), bytes32(0), bytes32(0)];

        bytes memory inputs = _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 3, hashes, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InsufficientSigners.selector, 2, 3));
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_submitCompliance_multiSigned_revert_oneSignerRevoked() public {
        _registerThreeSigners();
        vm.prank(owner);
        oracle.revokeSignerPubkeyHash(SIGNER_HASH_B);

        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, SIGNER_HASH_C, bytes32(0), bytes32(0)];
        bytes memory inputs = _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 2, hashes, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidSignerPubkeyHash.selector, SIGNER_HASH_B));
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_submitCompliance_multiSigned_revert_duplicateSigner() public {
        _registerThreeSigners();
        // SIGNER_HASH_A appears twice in active slots.
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, SIGNER_HASH_A, bytes32(0), bytes32(0)];

        bytes memory inputs = _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 2, hashes, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.DuplicateSigner.selector, SIGNER_HASH_A));
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_submitCompliance_multiSigned_revert_invalidThresholdM_zero() public {
        _registerThreeSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, bytes32(0), bytes32(0), bytes32(0)];

        bytes memory inputs = _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 0, hashes, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidThresholdM.selector, 0));
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_submitCompliance_multiSigned_revert_invalidThresholdM_tooHigh() public {
        _registerFiveSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, SIGNER_HASH_C, SIGNER_HASH_D, SIGNER_HASH_E];

        bytes memory inputs = _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 6, hashes, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidThresholdM.selector, 6));
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_submitCompliance_multiSigned_revert_belowJurisdictionFloor_US() public {
        // US requires minMultiProviderThreshold >= 2; M=1 must be rejected.
        _registerThreeSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, bytes32(0), bytes32(0), bytes32(0), bytes32(0)];

        bytes memory inputs = _complianceMultiSignedInputs(1, DEFAULT_PROVIDER_SET_HASH, 1, hashes, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.BelowJurisdictionMinProviders.selector, 1, 1, 2));
        oracle.submitCompliance(
            1, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_submitCompliance_multiSigned_revert_belowJurisdictionFloor_SG() public {
        // SG also requires M >= 2.
        _registerThreeSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, bytes32(0), bytes32(0), bytes32(0), bytes32(0)];

        bytes memory inputs = _complianceMultiSignedInputs(3, DEFAULT_PROVIDER_SET_HASH, 1, hashes, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.BelowJurisdictionMinProviders.selector, 3, 1, 2));
        oracle.submitCompliance(
            3, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_strictJurisdiction_acceptsMultiSigned_USwithM2() public {
        // US accepts M=2 (matches the jurisdiction floor).
        _registerThreeSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, bytes32(0), bytes32(0), bytes32(0)];

        bytes memory inputs = _complianceMultiSignedInputs(1, DEFAULT_PROVIDER_SET_HASH, 2, hashes, alice);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            1, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
        assertEq(att.jurisdictionId, 1);
    }

    /// Test vector: threshold_m is not stored. Two 0x09 attestations for one subject in EU
    /// (floor 1), M=1 then M=2, are both accepted and differ on-chain only in their hashes and
    /// times; a reader recovers M from the public inputs once they match `publicInputsHash`.
    function test_multiSigned_thresholdM_onlyInPublicInputs() public {
        _registerThreeSigners();
        bytes memory inputsM1 = _complianceMultiSignedInputs(
            0, DEFAULT_PROVIDER_SET_HASH, 1, [SIGNER_HASH_A, bytes32(0), bytes32(0), bytes32(0), bytes32(0)], alice
        );
        vm.prank(alice);
        bytes32 hashM1 =
            oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputsM1, DEFAULT_PROVIDER_SET_HASH
        )
        .proofHash;

        vm.warp(block.timestamp + 1);
        bytes memory inputsM2 = _complianceMultiSignedInputs(
            0, DEFAULT_PROVIDER_SET_HASH, 2, [SIGNER_HASH_A, SIGNER_HASH_B, bytes32(0), bytes32(0), bytes32(0)], alice
        );
        vm.prank(alice);
        bytes32 hashM2 =
            oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputsM2, DEFAULT_PROVIDER_SET_HASH
        )
        .proofHash;

        assertTrue(oracle.isAttestationValid(hashM1));
        assertTrue(oracle.isAttestationValid(hashM2));

        IERC8262Oracle.ComplianceAttestation memory m1 = oracle.getHistoricalProof(hashM1);
        IERC8262Oracle.ComplianceAttestation memory m2 = oracle.getHistoricalProof(hashM2);
        assertEq(m1.subject, m2.subject);
        assertEq(m1.jurisdictionId, m2.jurisdictionId);
        assertEq(m1.proofType, m2.proofType);
        assertEq(m1.meetsThreshold, m2.meetsThreshold);
        assertEq(m1.providerSetHash, m2.providerSetHash);
        assertEq(m1.verifierUsed, m2.verifierUsed);
        assertTrue(m1.publicInputsHash != m2.publicInputsHash);

        // Reader: accept a receipt's public inputs only if they hash to the stored value.
        assertEq(keccak256(inputsM1), m1.publicInputsHash);
        assertEq(keccak256(inputsM2), m2.publicInputsHash);
        assertTrue(keccak256(inputsM1) != m2.publicInputsHash);
        assertEq(_thresholdM(inputsM1), 1);
        assertEq(_thresholdM(inputsM2), 2);
    }

    /// @dev Public input 5 of COMPLIANCE_MULTI_SIGNED.
    function _thresholdM(bytes memory publicInputs) internal pure returns (uint256 m) {
        assembly {
            m := mload(add(publicInputs, 0xc0))
        }
    }

    function test_submitCompliance_multiSigned_revert_chainIdMismatch() public {
        _registerThreeSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, bytes32(0), bytes32(0), bytes32(0)];

        // Tamper chain_id (slot [11]) with a wrong value.
        bytes memory inputs = abi.encodePacked(
            bytes32(uint256(0)), // [0] jurisdiction_id
            DEFAULT_PROVIDER_SET_HASH, // [1]
            INITIAL_CONFIG, // [2]
            bytes32(block.timestamp), // [3]
            bytes32(uint256(1)), // [4] meets_threshold
            bytes32(uint256(2)), // [5] threshold_m
            hashes[0],
            hashes[1],
            hashes[2],
            hashes[3],
            hashes[4],
            bytes32(uint256(0xdeadbeef)), // [11] wrong chain_id
            bytes32(uint256(uint160(address(oracle)))), // [12]
            bytes32(uint256(uint160(alice))) // [13]
        );
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.PublicInputMismatch.selector);
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_submitCompliance_multiSigned_revert_oracleAddressMismatch() public {
        _registerThreeSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, bytes32(0), bytes32(0), bytes32(0)];

        bytes memory inputs = abi.encodePacked(
            bytes32(uint256(0)),
            DEFAULT_PROVIDER_SET_HASH,
            INITIAL_CONFIG,
            bytes32(block.timestamp),
            bytes32(uint256(1)),
            bytes32(uint256(2)),
            hashes[0],
            hashes[1],
            hashes[2],
            hashes[3],
            hashes[4],
            bytes32(block.chainid),
            bytes32(uint256(uint160(address(0xdead)))), // [12] wrong oracle_address
            bytes32(uint256(uint160(alice)))
        );
        vm.prank(alice);
        vm.expectRevert(IERC8262OracleErrors.PublicInputMismatch.selector);
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    function test_submitCompliance_multiSigned_revert_submitterMismatch() public {
        _registerThreeSigners();
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, bytes32(0), bytes32(0), bytes32(0)];

        // Inputs claim alice; caller is bob.
        bytes memory inputs = _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 2, hashes, alice);
        address bob = makeAddr("bob");
        vm.prank(bob);
        vm.expectRevert(IERC8262OracleErrors.SubmitterMismatch.selector);
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    // -------------------------------------------------------------------------
    // EIP-165
    // -------------------------------------------------------------------------

    function test_supportsInterface_self() public view {
        assertTrue(oracle.supportsInterface(type(IERC8262Oracle).interfaceId));
    }

    /// ERC-165 probes hardcode this value; a change to the interface must update it deliberately.
    function test_interfaceId_pinned() public pure {
        assertEq(type(IERC8262Oracle).interfaceId, bytes4(0x7eaed86a));
    }

    function test_supportsInterface_erc165() public view {
        assertTrue(oracle.supportsInterface(type(IERC165).interfaceId));
    }

    function test_supportsInterface_invalidSelector_returnsFalse() public view {
        assertFalse(oracle.supportsInterface(0xffffffff));
    }

    function test_supportsInterface_unknownSelector_returnsFalse() public view {
        assertFalse(oracle.supportsInterface(0xdeadbeef));
    }

    // -------------------------------------------------------------------------
    // Revocation and denial reach issued attestations and every config consumer
    // -------------------------------------------------------------------------

    /// Denying a provider must also stop RISK_SCORE proofs built on a config that expands to it.
    function test_riskScore_revert_configExpandsToDeniedProvider() public {
        vm.prank(owner);
        oracle.denyProvider(DEFAULT_PROVIDER_ID);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProviderDenied.selector, DEFAULT_PROVIDER_ID));
        oracle.submitCompliance(0, ProofTypes.RISK_SCORE, _uniqueProof(), _riskScoreInputs(INITIAL_CONFIG), bytes32(0));
    }

    /// Attestations minted by a verifier version that is later revoked stop counting.
    function test_checkCompliance_falseAfterVerifierVersionRevoked() public {
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
        (bool validBefore,) = oracle.checkCompliance(alice, 0);
        assertTrue(validBefore);

        PassingVerifier replacement = new PassingVerifier();
        vm.startPrank(owner);
        verifier.proposeVerifier(ProofTypes.COMPLIANCE, address(replacement), address(replacement).codehash);
        vm.warp(block.timestamp + verifier.VERIFIER_TIMELOCK());
        verifier.executeVerifierUpdate(ProofTypes.COMPLIANCE);
        verifier.revokeVerifierVersion(ProofTypes.COMPLIANCE, 1);
        vm.stopPrank();

        (bool validAfter,) = oracle.checkCompliance(alice, 0);
        assertFalse(validAfter);
        assertFalse(oracle.isAttestationValid(att.proofHash));
    }

    function test_invalidateAttestation_guardianRevokesIssuedAttestation() public {
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
        assertTrue(oracle.isAttestationValid(att.proofHash));

        vm.expectEmit(true, true, false, false, address(oracle));
        emit IERC8262Oracle.AttestationInvalidated(att.proofHash, alice);
        vm.prank(owner);
        oracle.invalidateAttestation(att.proofHash);

        (bool valid,) = oracle.checkCompliance(alice, 0);
        assertFalse(valid);
        (bool validByType,) = oracle.checkComplianceByType(alice, 0, ProofTypes.COMPLIANCE);
        assertFalse(validByType);
        assertFalse(oracle.isAttestationValid(att.proofHash));
        // The historical record itself is kept for audit.
        assertEq(oracle.getHistoricalProof(att.proofHash).subject, alice);
    }

    /// @notice Review L-6: the storage-pointer `isAttestationRevoked` gives the same answer as
    ///         `_isLive`'s revocation check for both causes, and false for an unknown hash.
    function test_isAttestationRevoked_invalidationAndVersionRevocation() public {
        bytes memory proof1 = _uniqueProof();
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att1 =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof1, _complianceInputs(), DEFAULT_PROVIDER_SET_HASH);
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att2 = oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
        assertFalse(oracle.isAttestationRevoked(att1.proofHash));
        assertFalse(oracle.isAttestationRevoked(bytes32(uint256(1))));

        vm.prank(owner);
        oracle.invalidateAttestation(att1.proofHash);
        assertTrue(oracle.isAttestationRevoked(att1.proofHash));
        assertFalse(oracle.isAttestationRevoked(att2.proofHash));

        // Rotate COMPLIANCE to a new verifier, then revoke version 1, which minted att2.
        PassingVerifier newStub = new PassingVerifier();
        vm.prank(owner);
        verifier.proposeVerifier(ProofTypes.COMPLIANCE, address(newStub), address(newStub).codehash);
        vm.warp(block.timestamp + 24 hours);
        vm.startPrank(owner);
        verifier.executeVerifierUpdate(ProofTypes.COMPLIANCE);
        verifier.revokeVerifierVersion(ProofTypes.COMPLIANCE, 1);
        vm.stopPrank();
        assertTrue(oracle.isAttestationRevoked(att2.proofHash));
        assertFalse(oracle.isAttestationValid(att2.proofHash));
    }

    function test_invalidateAttestation_revert_notGuardian() public {
        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att = oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE, _uniqueProof(), _complianceInputs(), DEFAULT_PROVIDER_SET_HASH
        );
        vm.prank(alice);
        vm.expectPartialRevert(AccessControl.NotRole.selector);
        oracle.invalidateAttestation(att.proofHash);
    }

    function test_invalidateAttestation_revert_unknownProof() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.AttestationNotFound.selector, bytes32(uint256(1))));
        oracle.invalidateAttestation(bytes32(uint256(1)));
    }

    function test_isAttestationValid_unknownProof_returnsFalse() public view {
        assertFalse(oracle.isAttestationValid(bytes32(uint256(1))));
    }

    /// Two keys held by one provider are one provider: they must not satisfy threshold_m = 2.
    function test_multiSigned_revert_twoKeysSameProvider() public {
        vm.startPrank(owner);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_A, 7);
        oracle.registerSignerPubkeyHash(SIGNER_HASH_B, 7);
        vm.stopPrank();
        bytes32[5] memory hashes = [SIGNER_HASH_A, SIGNER_HASH_B, bytes32(0), bytes32(0), bytes32(0)];

        bytes memory inputs = _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 2, hashes, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.DuplicateSignerProvider.selector, uint256(7)));
        oracle.submitCompliance(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH
        );
    }

    /// Denying the provider that operates a signer key stops that key's signed proofs.
    function test_complianceSigned_revert_signerProviderDenied() public {
        vm.startPrank(owner);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 9);
        oracle.denyProvider(9);
        vm.stopPrank();

        bytes memory inputs = _complianceSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, TEST_SIGNER_PUBKEY_HASH, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProviderDenied.selector, uint256(9)));
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE_SIGNED, _uniqueProof(), inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_registerSignerPubkeyHash_revert_zeroProvider() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.InvalidProviderId.selector);
        oracle.registerSignerPubkeyHash(TEST_SIGNER_PUBKEY_HASH, 0);
    }

    // -------------------------------------------------------------------------
    // Provider-set registry (provider_set_hash binding)
    // -------------------------------------------------------------------------

    bytes32 internal constant NEW_PROVIDER_SET = bytes32(uint256(0xc0ffee));

    function test_registerProviderSetHash_acceptsProofs() public {
        bytes memory inputs = _complianceInputsFor(0, NEW_PROVIDER_SET);
        bytes memory proof = _uniqueProof();
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.InvalidProviderSetHash.selector, INITIAL_CONFIG, NEW_PROVIDER_SET
            )
        );
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, inputs, NEW_PROVIDER_SET);

        vm.expectEmit(true, true, false, false, address(oracle));
        emit ERC8262Oracle.ProviderSetHashRegistered(INITIAL_CONFIG, NEW_PROVIDER_SET);
        vm.prank(owner);
        oracle.registerProviderSetHash(INITIAL_CONFIG, NEW_PROVIDER_SET);
        assertTrue(oracle.isValidProviderSetHash(INITIAL_CONFIG, NEW_PROVIDER_SET));

        vm.prank(alice);
        IERC8262Oracle.ComplianceAttestation memory att =
            oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, inputs, NEW_PROVIDER_SET);
        assertEq(att.providerSetHash, NEW_PROVIDER_SET);
    }

    function test_revokeProviderSetHash_refusesNewProofs() public {
        vm.expectEmit(true, true, false, false, address(oracle));
        emit ERC8262Oracle.ProviderSetHashRevoked(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);
        vm.prank(owner);
        oracle.revokeProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);
        assertFalse(oracle.isValidProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH));

        bytes memory inputs = _complianceInputs();
        bytes memory proof = _uniqueProof();
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.InvalidProviderSetHash.selector, INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH
            )
        );
        oracle.submitCompliance(0, ProofTypes.COMPLIANCE, proof, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_registerProviderSetHash_revert_zero() public {
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.InvalidProviderSetHash.selector, INITIAL_CONFIG, bytes32(0))
        );
        oracle.registerProviderSetHash(INITIAL_CONFIG, bytes32(0));
    }

    function test_registerProviderSetHash_revert_unknownConfig() public {
        bytes32 unknown = bytes32(uint256(0xbad));
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, unknown));
        oracle.registerProviderSetHash(unknown, NEW_PROVIDER_SET);
    }

    function test_registerProviderSetHash_revert_revokedConfig() public {
        bytes32 next = bytes32(uint256(0xbeef));
        vm.startPrank(owner);
        oracle.updateProviderConfig(next, "", _defaultProviders());
        oracle.revokeConfig(INITIAL_CONFIG);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, INITIAL_CONFIG));
        oracle.registerProviderSetHash(INITIAL_CONFIG, NEW_PROVIDER_SET);
        vm.stopPrank();
    }

    function test_registerProviderSetHash_revert_duplicate() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.AlreadyRegistered.selector);
        oracle.registerProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_revokeProviderSetHash_revert_notRegistered() public {
        vm.prank(owner);
        vm.expectRevert(IERC8262OracleErrors.NotRegistered.selector);
        oracle.revokeProviderSetHash(INITIAL_CONFIG, NEW_PROVIDER_SET);
    }

    function test_providerSetRegistry_registrarOnly() public {
        bytes32 configRole = oracle.CONFIG_ROLE();
        bytes32 registrarRole = oracle.REGISTRAR_ROLE();
        address config = makeAddr("config-role");
        vm.prank(owner);
        oracle.grantRole(configRole, config);

        vm.prank(config);
        vm.expectRevert(abi.encodeWithSelector(AccessControl.NotRole.selector, registrarRole, config));
        oracle.registerProviderSetHash(INITIAL_CONFIG, NEW_PROVIDER_SET);

        vm.prank(config);
        vm.expectRevert(abi.encodeWithSelector(AccessControl.NotRole.selector, registrarRole, config));
        oracle.revokeProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);

        address registrar = makeAddr("registrar-role");
        vm.prank(owner);
        oracle.grantRole(registrarRole, registrar);
        vm.startPrank(registrar);
        oracle.registerProviderSetHash(INITIAL_CONFIG, NEW_PROVIDER_SET);
        oracle.revokeProviderSetHash(INITIAL_CONFIG, NEW_PROVIDER_SET);
        vm.stopPrank();
    }

    /// The binding is per config: the same commitment under a rotated config is a new entry.
    function test_providerSet_isPerConfig() public {
        bytes32 next = bytes32(uint256(0xbeef));
        vm.prank(owner);
        oracle.updateProviderConfig(next, "", _defaultProviders());
        assertTrue(oracle.isValidProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH));
        assertFalse(oracle.isValidProviderSetHash(next, DEFAULT_PROVIDER_SET_HASH));
    }

    // -------------------------------------------------------------------------
    // Provider-set lifecycle (review F2, F4)
    // -------------------------------------------------------------------------

    /// Review F4: revocation is permanent; the binding cannot be registered again.
    function test_revokeProviderSetHash_isPermanent() public {
        vm.startPrank(owner);
        oracle.revokeProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);
        assertTrue(oracle.isRevokedProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH));
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.ProviderSetPermanentlyRevoked.selector, INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH
            )
        );
        oracle.registerProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);
        vm.expectRevert(IERC8262OracleErrors.NotRegistered.selector);
        oracle.revokeProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);
        vm.stopPrank();
        assertFalse(oracle.isValidProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH));
    }

    /// Review F4 (documented behaviour): revoking a set blocks new submissions only; an issued
    /// attestation stays live until it expires or the GUARDIAN invalidates it.
    function test_revokeProviderSetHash_issuedAttestationNeedsInvalidation() public {
        bytes memory proof = _uniqueProof();
        bytes32 proofHash = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);
        _submitForAliceWith(0, proof);

        vm.prank(owner);
        oracle.revokeProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);
        (bool valid, IERC8262Oracle.ComplianceAttestation memory att) = oracle.checkCompliance(alice, 0);
        assertTrue(valid);
        assertEq(att.providerSetHash, DEFAULT_PROVIDER_SET_HASH);

        vm.prank(owner);
        oracle.invalidateAttestation(proofHash);
        (valid,) = oracle.checkCompliance(alice, 0);
        assertFalse(valid);
    }

    /// Review F2 PoC: an evicted config re-registered by CONFIG used to revive the REGISTRAR's
    /// old provider-set bindings. Eviction now retires them; the REGISTRAR must bind again.
    function test_evictedConfig_doesNotReviveProviderSets() public {
        bytes32 c0 = INITIAL_CONFIG;
        bytes32 revokedSet = bytes32(uint256(0x7e7));
        uint256 max = oracle.MAX_CONFIG_HISTORY();
        vm.startPrank(owner);
        oracle.registerProviderSetHash(c0, revokedSet);
        oracle.revokeProviderSetHash(c0, revokedSet);
        for (uint256 i = 1; i <= max; i++) {
            oracle.updateProviderConfig(bytes32(i), "", _defaultProviders());
        }
        assertFalse(oracle.isValidConfig(c0));
        oracle.updateProviderConfig(c0, "", _defaultProviders());
        assertTrue(oracle.isValidConfig(c0));
        assertFalse(oracle.isValidProviderSetHash(c0, DEFAULT_PROVIDER_SET_HASH));
        assertFalse(oracle.isValidProviderSetHash(c0, RISK_PROVIDER_SET_HASH));

        // A tombstone outlives eviction.
        assertTrue(oracle.isRevokedProviderSetHash(c0, revokedSet));
        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.ProviderSetPermanentlyRevoked.selector, c0, revokedSet)
        );
        oracle.registerProviderSetHash(c0, revokedSet);

        // Re-binding is an explicit REGISTRAR act, and it works.
        oracle.registerProviderSetHash(c0, DEFAULT_PROVIDER_SET_HASH);
        vm.stopPrank();
        assertTrue(oracle.isValidProviderSetHash(c0, DEFAULT_PROVIDER_SET_HASH));
        _submitForAlice(0);
    }
}
