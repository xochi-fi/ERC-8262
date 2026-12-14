// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";
import {IERC8262OracleErrors} from "../src/interfaces/IERC8262OracleErrors.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {OracleTestBase} from "./utils/OracleTestBase.sol";

/// @dev Rejection tests for ERC8262Oracle's public-input validators, one per check
///      and proof type. Each test starts from inputs the Oracle accepts and breaks one
///      field (or one piece of registry state), so it pins that check at that call
///      site. `scripts/mutate-validators.py` (CI job "Validator mutation") fails when
///      a validator check can be deleted with every test still passing; a new case
///      for this file is usually the fix.
contract ValidatorChecksTest is OracleTestBase {
    address internal mallory = makeAddr("mallory");

    /// @dev Signer keys for the signed types, registered to providers 1 and 2, which are in
    ///      INITIAL_CONFIG's expansion (a signer must be, review F1) but are not
    ///      DEFAULT_PROVIDER_ID, so denying that provider leaves the signers authorized.
    bytes32 internal constant SIGNER_A = bytes32(uint256(0x51A));
    bytes32 internal constant SIGNER_B = bytes32(uint256(0x51B));

    bytes32 internal constant UNKNOWN_CONFIG = keccak256("validator-checks-unregistered-config");
    bytes32 internal constant OTHER_PROVIDER_SET = bytes32(uint256(0xdead));
    bytes32 internal constant MERKLE_ROOT = bytes32(uint256(keccak256("validator-checks-merkle-root")) % FR_MODULUS);
    bytes32 internal constant CREDENTIAL_ROOT =
        bytes32(uint256(keccak256("validator-checks-credential-root")) % FR_MODULUS);
    uint256 internal constant T0 = 1_700_000_000;

    // Word indices into the public inputs (each input is one 32-byte word).
    uint256 internal constant COMPLIANCE_CONFIG = 2;
    uint256 internal constant COMPLIANCE_TIMESTAMP = 3;
    uint256 internal constant COMPLIANCE_RESULT = 4;
    uint256 internal constant RISK_DIRECTION = 1;
    uint256 internal constant RISK_RESULT = 4;
    uint256 internal constant RISK_CONFIG = 5;
    uint256 internal constant ATTESTATION_PROVIDER = 0;
    uint256 internal constant ATTESTATION_TIMESTAMP = 4;
    uint256 internal constant SET_TIMESTAMP = 2;

    function setUp() public {
        vm.warp(T0);
        _setUpOracle();
        vm.startPrank(owner);
        oracle.registerSignerPubkeyHash(SIGNER_A, 1);
        oracle.registerSignerPubkeyHash(SIGNER_B, 2);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, MERKLE_ROOT);
        oracle.registerMerkleRoot(ProofTypes.NON_MEMBERSHIP, MERKLE_ROOT);
        vm.stopPrank();
        _publishCredentialRoot(CREDENTIAL_ROOT);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /// @dev Overwrite public input `index` in place and return the same buffer.
    function _setWord(bytes memory inputs, uint256 index, bytes32 value) internal pure returns (bytes memory) {
        assembly {
            mstore(add(inputs, mul(add(index, 1), 32)), value)
        }
        return inputs;
    }

    /// @dev Submit as alice. Callers arm `vm.expectRevert` first.
    function _submit(uint8 jurisdictionId, uint8 proofType, bytes memory inputs, bytes32 providerSetHash) internal {
        bytes memory proof = _uniqueProof();
        vm.prank(alice);
        oracle.submitCompliance(jurisdictionId, proofType, proof, inputs, providerSetHash);
    }

    /// @dev The 8-word PATTERN layout (proof timestamp at word 7), dated now.
    function _patternInputs(address submitter) internal view returns (bytes memory) {
        return _patternInputs(submitter, block.timestamp);
    }

    function _signedInputs() internal view returns (bytes memory) {
        return _complianceSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, SIGNER_A, alice);
    }

    function _multiSignedInputs() internal view returns (bytes memory) {
        bytes32[5] memory signers = [SIGNER_A, SIGNER_B, bytes32(0), bytes32(0), bytes32(0)];
        return _complianceMultiSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, 2, signers, alice);
    }

    function _denyConfigProvider() internal {
        vm.prank(owner);
        oracle.denyProvider(DEFAULT_PROVIDER_ID);
    }

    // -------------------------------------------------------------------------
    // Unsigned types: submitter binding and timestamps
    // -------------------------------------------------------------------------

    function test_compliance_revert_submitterMismatch() public {
        bytes memory inputs = _complianceInputsFor(0, DEFAULT_PROVIDER_SET_HASH, mallory);
        vm.expectRevert(IERC8262OracleErrors.SubmitterMismatch.selector);
        _submit(0, ProofTypes.COMPLIANCE, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_riskScore_revert_submitterMismatch() public {
        vm.expectRevert(IERC8262OracleErrors.SubmitterMismatch.selector);
        _submit(0, ProofTypes.RISK_SCORE, _riskScoreInputs(INITIAL_CONFIG, mallory), bytes32(0));
    }

    function test_pattern_revert_submitterMismatch() public {
        vm.expectRevert(IERC8262OracleErrors.SubmitterMismatch.selector);
        _submit(0, ProofTypes.PATTERN, _patternInputs(mallory), bytes32(0));
    }

    function test_membership_revert_submitterMismatch() public {
        vm.expectRevert(IERC8262OracleErrors.SubmitterMismatch.selector);
        _submit(0, ProofTypes.MEMBERSHIP, _membershipInputs(MERKLE_ROOT, mallory), bytes32(0));
    }

    function test_nonMembership_revert_futureTimestamp() public {
        bytes memory inputs = _setWord(_nonMembershipInputs(MERKLE_ROOT), SET_TIMESTAMP, bytes32(T0 + 1));
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampInFuture.selector, T0 + 1, T0));
        _submit(0, ProofTypes.NON_MEMBERSHIP, inputs, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // ATTESTATION: provider id, credential root lifecycle, timestamp, submitter
    // -------------------------------------------------------------------------

    function test_attestation_revert_zeroProviderId() public {
        bytes memory inputs = _setWord(_attestationInputs(CREDENTIAL_ROOT), ATTESTATION_PROVIDER, bytes32(0));
        vm.expectRevert(IERC8262OracleErrors.InvalidProviderId.selector);
        _submit(0, ProofTypes.ATTESTATION, inputs, bytes32(0));
    }

    function test_attestation_revert_revokedRoot() public {
        vm.prank(owner);
        oracle.revokeCredentialRoot(CREDENTIAL_ROOT);

        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.RevokedCredentialRoot.selector, CREDENTIAL_ROOT));
        _submit(0, ProofTypes.ATTESTATION, _attestationInputs(CREDENTIAL_ROOT), bytes32(0));
    }

    /// @dev Revocation is reported as such even once the root is also past its TTL.
    function test_attestation_revert_revokedRoot_pastTtl_reportsRevocation() public {
        vm.prank(owner);
        oracle.revokeCredentialRoot(CREDENTIAL_ROOT);
        vm.warp(T0 + oracle.CREDENTIAL_ROOT_TTL() + 1);
        bytes memory inputs = _attestationInputs(CREDENTIAL_ROOT);

        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.RevokedCredentialRoot.selector, CREDENTIAL_ROOT));
        _submit(0, ProofTypes.ATTESTATION, inputs, bytes32(0));
    }

    function test_attestation_revert_rootPastTtl() public {
        vm.warp(T0 + oracle.CREDENTIAL_ROOT_TTL() + 1);
        // Inputs dated now: only the root's age is wrong.
        bytes memory inputs = _attestationInputs(CREDENTIAL_ROOT);

        vm.expectRevert(
            abi.encodeWithSelector(IERC8262OracleErrors.CredentialRootExpired.selector, CREDENTIAL_ROOT, T0)
        );
        _submit(0, ProofTypes.ATTESTATION, inputs, bytes32(0));
    }

    function test_attestation_revert_rootOfOtherProvider() public {
        uint256 otherProvider = DEFAULT_PROVIDER_ID + 1;
        bytes memory inputs =
            _setWord(_attestationInputs(CREDENTIAL_ROOT), ATTESTATION_PROVIDER, bytes32(otherProvider));
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.CredentialRootProviderMismatch.selector, DEFAULT_PROVIDER_ID, otherProvider
            )
        );
        _submit(0, ProofTypes.ATTESTATION, inputs, bytes32(0));
    }

    function test_attestation_revert_futureTimestamp() public {
        bytes memory inputs = _setWord(_attestationInputs(CREDENTIAL_ROOT), ATTESTATION_TIMESTAMP, bytes32(T0 + 1));
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampInFuture.selector, T0 + 1, T0));
        _submit(0, ProofTypes.ATTESTATION, inputs, bytes32(0));
    }

    function test_attestation_revert_submitterMismatch() public {
        vm.expectRevert(IERC8262OracleErrors.SubmitterMismatch.selector);
        _submit(0, ProofTypes.ATTESTATION, _attestationInputs(CREDENTIAL_ROOT, mallory), bytes32(0));
    }

    // -------------------------------------------------------------------------
    // COMPLIANCE_SIGNED (0x07)
    // -------------------------------------------------------------------------

    function test_complianceSigned_revert_jurisdictionMismatch() public {
        vm.expectRevert(IERC8262OracleErrors.PublicInputMismatch.selector);
        _submit(2, ProofTypes.COMPLIANCE_SIGNED, _signedInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function test_complianceSigned_revert_providerSetMismatch() public {
        vm.expectRevert(IERC8262OracleErrors.PublicInputMismatch.selector);
        _submit(0, ProofTypes.COMPLIANCE_SIGNED, _signedInputs(), OTHER_PROVIDER_SET);
    }

    function test_complianceSigned_revert_unknownConfig() public {
        bytes memory inputs = _setWord(_signedInputs(), COMPLIANCE_CONFIG, UNKNOWN_CONFIG);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, UNKNOWN_CONFIG));
        _submit(0, ProofTypes.COMPLIANCE_SIGNED, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_complianceSigned_revert_negativeResult() public {
        bytes memory inputs = _setWord(_signedInputs(), COMPLIANCE_RESULT, bytes32(0));
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        _submit(0, ProofTypes.COMPLIANCE_SIGNED, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_complianceSigned_revert_deniedConfigProvider() public {
        _denyConfigProvider();
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProviderDenied.selector, DEFAULT_PROVIDER_ID));
        _submit(0, ProofTypes.COMPLIANCE_SIGNED, _signedInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function test_complianceSigned_revert_futureTimestamp() public {
        bytes memory inputs = _setWord(_signedInputs(), COMPLIANCE_TIMESTAMP, bytes32(T0 + 1));
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampInFuture.selector, T0 + 1, T0));
        _submit(0, ProofTypes.COMPLIANCE_SIGNED, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    // -------------------------------------------------------------------------
    // COMPLIANCE_MULTI_SIGNED (0x09)
    // -------------------------------------------------------------------------

    function test_multiSigned_revert_jurisdictionMismatch() public {
        vm.expectRevert(IERC8262OracleErrors.PublicInputMismatch.selector);
        _submit(2, ProofTypes.COMPLIANCE_MULTI_SIGNED, _multiSignedInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function test_multiSigned_revert_providerSetMismatch() public {
        vm.expectRevert(IERC8262OracleErrors.PublicInputMismatch.selector);
        _submit(0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _multiSignedInputs(), OTHER_PROVIDER_SET);
    }

    function test_multiSigned_revert_unknownConfig() public {
        bytes memory inputs = _setWord(_multiSignedInputs(), COMPLIANCE_CONFIG, UNKNOWN_CONFIG);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, UNKNOWN_CONFIG));
        _submit(0, ProofTypes.COMPLIANCE_MULTI_SIGNED, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_multiSigned_revert_negativeResult() public {
        bytes memory inputs = _setWord(_multiSignedInputs(), COMPLIANCE_RESULT, bytes32(0));
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        _submit(0, ProofTypes.COMPLIANCE_MULTI_SIGNED, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_multiSigned_revert_deniedConfigProvider() public {
        _denyConfigProvider();
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProviderDenied.selector, DEFAULT_PROVIDER_ID));
        _submit(0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _multiSignedInputs(), DEFAULT_PROVIDER_SET_HASH);
    }

    function test_multiSigned_revert_futureTimestamp() public {
        bytes memory inputs = _setWord(_multiSignedInputs(), COMPLIANCE_TIMESTAMP, bytes32(T0 + 1));
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProofTimestampInFuture.selector, T0 + 1, T0));
        _submit(0, ProofTypes.COMPLIANCE_MULTI_SIGNED, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    // -------------------------------------------------------------------------
    // RISK_SCORE_SIGNED (0x08)
    // -------------------------------------------------------------------------

    function test_riskScoreSigned_revert_negativeResult() public {
        bytes memory inputs = _setWord(_riskScoreSignedInputs(INITIAL_CONFIG, SIGNER_A, alice), RISK_RESULT, 0);
        vm.expectRevert(IERC8262OracleErrors.ProofResultNegative.selector);
        _submit(0, ProofTypes.RISK_SCORE_SIGNED, inputs, bytes32(0));
    }

    function test_riskScoreSigned_revert_unknownConfig() public {
        bytes memory inputs =
            _setWord(_riskScoreSignedInputs(INITIAL_CONFIG, SIGNER_A, alice), RISK_CONFIG, UNKNOWN_CONFIG);
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidConfigHash.selector, UNKNOWN_CONFIG));
        _submit(0, ProofTypes.RISK_SCORE_SIGNED, inputs, bytes32(0));
    }

    function test_riskScoreSigned_revert_deniedConfigProvider() public {
        _denyConfigProvider();
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.ProviderDenied.selector, DEFAULT_PROVIDER_ID));
        _submit(0, ProofTypes.RISK_SCORE_SIGNED, _riskScoreSignedInputs(INITIAL_CONFIG, SIGNER_A, alice), bytes32(0));
    }

    function test_riskScoreSigned_revert_submitterMismatch() public {
        vm.expectRevert(IERC8262OracleErrors.SubmitterMismatch.selector);
        _submit(0, ProofTypes.RISK_SCORE_SIGNED, _riskScoreSignedInputs(INITIAL_CONFIG, SIGNER_A, mallory), bytes32(0));
    }

    function test_riskScoreSigned_revert_invalidDirection() public {
        bytes memory inputs =
            _setWord(_riskScoreSignedInputs(INITIAL_CONFIG, SIGNER_A, alice), RISK_DIRECTION, bytes32(uint256(3)));
        vm.expectRevert(abi.encodeWithSelector(IERC8262OracleErrors.InvalidRiskDirection.selector, 3));
        _submit(0, ProofTypes.RISK_SCORE_SIGNED, inputs, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // Provider-set binding: every type carrying provider_set_hash (0x01, 0x02, 0x07,
    // 0x08, 0x09) must present a (config_hash, provider_set_hash) pair the REGISTRAR
    // registered. The caller's argument matches the input, so only the registry refuses.
    // -------------------------------------------------------------------------

    uint256 internal constant RISK_PROVIDER_SET = 6;

    function _expectUnregisteredSet(bytes32 providerSetHash) internal {
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.InvalidProviderSetHash.selector, INITIAL_CONFIG, providerSetHash
            )
        );
    }

    function test_compliance_revert_unregisteredProviderSet() public {
        _expectUnregisteredSet(OTHER_PROVIDER_SET);
        _submit(0, ProofTypes.COMPLIANCE, _complianceInputsFor(0, OTHER_PROVIDER_SET), OTHER_PROVIDER_SET);
    }

    function test_complianceSigned_revert_unregisteredProviderSet() public {
        bytes memory inputs = _complianceSignedInputs(0, OTHER_PROVIDER_SET, SIGNER_A, alice);
        _expectUnregisteredSet(OTHER_PROVIDER_SET);
        _submit(0, ProofTypes.COMPLIANCE_SIGNED, inputs, OTHER_PROVIDER_SET);
    }

    function test_multiSigned_revert_unregisteredProviderSet() public {
        bytes32[5] memory signers = [SIGNER_A, SIGNER_B, bytes32(0), bytes32(0), bytes32(0)];
        bytes memory inputs = _complianceMultiSignedInputs(0, OTHER_PROVIDER_SET, 2, signers, alice);
        _expectUnregisteredSet(OTHER_PROVIDER_SET);
        _submit(0, ProofTypes.COMPLIANCE_MULTI_SIGNED, inputs, OTHER_PROVIDER_SET);
    }

    function test_riskScore_revert_unregisteredProviderSet() public {
        bytes memory inputs = _setWord(_riskScoreInputs(INITIAL_CONFIG, alice), RISK_PROVIDER_SET, OTHER_PROVIDER_SET);
        _expectUnregisteredSet(OTHER_PROVIDER_SET);
        _submit(0, ProofTypes.RISK_SCORE, inputs, bytes32(0));
    }

    function test_riskScoreSigned_revert_unregisteredProviderSet() public {
        bytes memory inputs =
            _setWord(_riskScoreSignedInputs(INITIAL_CONFIG, SIGNER_A, alice), RISK_PROVIDER_SET, OTHER_PROVIDER_SET);
        _expectUnregisteredSet(OTHER_PROVIDER_SET);
        _submit(0, ProofTypes.RISK_SCORE_SIGNED, inputs, bytes32(0));
    }

    /// @dev A set registered under one config does not satisfy another config.
    function test_compliance_revert_providerSetOfOtherConfig() public {
        bytes32 otherConfig = bytes32(uint256(keccak256("validator-checks-other-config")) % FR_MODULUS);
        uint256[] memory ids = _defaultProviders();
        vm.startPrank(owner);
        oracle.updateProviderConfig(otherConfig, "", ids);
        oracle.registerProviderSetHash(otherConfig, OTHER_PROVIDER_SET);
        vm.stopPrank();

        _expectUnregisteredSet(OTHER_PROVIDER_SET);
        _submit(0, ProofTypes.COMPLIANCE, _complianceInputsFor(0, OTHER_PROVIDER_SET), OTHER_PROVIDER_SET);
    }

    // -------------------------------------------------------------------------
    // Signer bound to the config (review F1): a signed proof's signer must belong to a
    // provider in its config's on-chain expansion, the providers its provider set names.
    // -------------------------------------------------------------------------

    /// @dev Registered and undenied, but its provider (99) is not in INITIAL_CONFIG's expansion.
    bytes32 internal constant OUTSIDER_SIGNER = bytes32(uint256(0x51C));
    uint256 internal constant OUTSIDER_PROVIDER = 99;

    function _registerOutsider() internal {
        vm.prank(owner);
        oracle.registerSignerPubkeyHash(OUTSIDER_SIGNER, OUTSIDER_PROVIDER);
    }

    function _expectOutsider() internal {
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC8262OracleErrors.SignerProviderNotInConfig.selector, OUTSIDER_PROVIDER, INITIAL_CONFIG
            )
        );
    }

    function test_complianceSigned_revert_signerOutsideConfig() public {
        _registerOutsider();
        bytes memory inputs = _complianceSignedInputs(0, DEFAULT_PROVIDER_SET_HASH, OUTSIDER_SIGNER, alice);
        _expectOutsider();
        _submit(0, ProofTypes.COMPLIANCE_SIGNED, inputs, DEFAULT_PROVIDER_SET_HASH);
    }

    function test_riskScoreSigned_revert_signerOutsideConfig() public {
        _registerOutsider();
        _expectOutsider();
        _submit(
            0, ProofTypes.RISK_SCORE_SIGNED, _riskScoreSignedInputs(INITIAL_CONFIG, OUTSIDER_SIGNER, alice), bytes32(0)
        );
    }

    /// Review F1 PoC: a US 2-of-2 whose second signer's provider is outside the config used to
    /// be accepted and to answer checkCompliance(US).
    function test_multiSigned_revert_signerOutsideConfig() public {
        _registerOutsider();
        bytes32[5] memory signers = [SIGNER_A, OUTSIDER_SIGNER, bytes32(0), bytes32(0), bytes32(0)];
        bytes memory inputs = _complianceMultiSignedInputs(1, DEFAULT_PROVIDER_SET_HASH, 2, signers, alice);
        _expectOutsider();
        _submit(1, ProofTypes.COMPLIANCE_MULTI_SIGNED, inputs, DEFAULT_PROVIDER_SET_HASH);
        (bool valid,) = oracle.checkCompliance(alice, 1);
        assertFalse(valid);
    }

    // -------------------------------------------------------------------------
    // Single-provider types in strict jurisdictions (multi-provider floor > 1)
    // -------------------------------------------------------------------------

    function test_complianceSigned_revert_strictJurisdiction() public {
        uint8[3] memory strict = [1, 3, 4]; // US, SG, UAE
        for (uint256 i; i < strict.length; i++) {
            uint8 j = strict[i];
            bytes memory inputs = _complianceSignedInputs(j, DEFAULT_PROVIDER_SET_HASH, SIGNER_A, alice);
            vm.expectRevert(
                abi.encodeWithSelector(
                    IERC8262OracleErrors.MultiProviderRequired.selector, j, ProofTypes.COMPLIANCE_SIGNED, uint8(2)
                )
            );
            _submit(j, ProofTypes.COMPLIANCE_SIGNED, inputs, DEFAULT_PROVIDER_SET_HASH);
        }
    }

    // -------------------------------------------------------------------------
    // Canonical public inputs (ERC-8262#41)
    //
    // The verifiers reduce every public input mod r, but the attestation records
    // keccak256(publicInputs) and events carry the raw bytes. Each test aliases one
    // slot no validator pins to `x + r` (`x` the accepted value); the Oracle must
    // refuse it before verification, naming the slot.
    // -------------------------------------------------------------------------

    function _alias(bytes32 x) internal pure returns (bytes32) {
        return bytes32(uint256(x) + FR_MODULUS);
    }

    function _wordAt(bytes memory inputs, uint256 index) internal pure returns (bytes32 w) {
        assembly {
            w := mload(add(inputs, mul(add(index, 1), 32)))
        }
    }

    function _expectNonCanonical(uint256 index) internal {
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.NonCanonicalPublicInput.selector, index));
    }

    function _aliased(bytes memory inputs, uint256 index) internal pure returns (bytes memory) {
        return _setWord(inputs, index, _alias(_wordAt(inputs, index)));
    }

    /// @dev provider_set_hash is registry-checked; bind the alias too, so only the
    ///      canonical-input check is left to refuse it.
    function _bindAliasedSet(bytes32 aliased) internal {
        vm.prank(owner);
        oracle.registerProviderSetHash(INITIAL_CONFIG, aliased);
    }

    function test_compliance_revert_aliasedProviderSetHash() public {
        bytes32 aliased = _alias(DEFAULT_PROVIDER_SET_HASH);
        _bindAliasedSet(aliased);
        _expectNonCanonical(1);
        _submit(0, ProofTypes.COMPLIANCE, _complianceInputsFor(0, aliased, alice), aliased);
    }

    function test_complianceSigned_revert_aliasedProviderSetHash() public {
        bytes32 aliased = _alias(DEFAULT_PROVIDER_SET_HASH);
        _bindAliasedSet(aliased);
        _expectNonCanonical(1);
        _submit(0, ProofTypes.COMPLIANCE_SIGNED, _complianceSignedInputs(0, aliased, SIGNER_A, alice), aliased);
    }

    function test_complianceMultiSigned_revert_aliasedProviderSetHash() public {
        bytes32 aliased = _alias(DEFAULT_PROVIDER_SET_HASH);
        _bindAliasedSet(aliased);
        bytes32[5] memory signers = [SIGNER_A, SIGNER_B, bytes32(0), bytes32(0), bytes32(0)];
        _expectNonCanonical(1);
        _submit(
            0, ProofTypes.COMPLIANCE_MULTI_SIGNED, _complianceMultiSignedInputs(0, aliased, 2, signers, alice), aliased
        );
    }

    function test_riskScore_revert_aliasedProviderSetHash() public {
        _bindAliasedSet(_alias(RISK_PROVIDER_SET_HASH));
        _expectNonCanonical(6);
        _submit(0, ProofTypes.RISK_SCORE, _aliased(_riskScoreInputs(INITIAL_CONFIG, alice), 6), bytes32(0));
    }

    function test_riskScoreSigned_revert_aliasedProviderSetHash() public {
        _bindAliasedSet(_alias(RISK_PROVIDER_SET_HASH));
        bytes memory inputs = _aliased(_riskScoreSignedInputs(INITIAL_CONFIG, SIGNER_A, alice), 6);
        _expectNonCanonical(6);
        _submit(0, ProofTypes.RISK_SCORE_SIGNED, inputs, bytes32(0));
    }

    function test_pattern_revert_aliasedTxSetHash() public {
        _expectNonCanonical(4);
        _submit(0, ProofTypes.PATTERN, _aliased(_patternInputs(alice), 4), bytes32(0));
    }

    /// @dev Opaque to the Oracle; SettlementRegistry reduces its own root, so an alias
    ///      would otherwise pass here and only fail the registry's equality check.
    function test_pattern_revert_aliasedSettlementRoot() public {
        _expectNonCanonical(6);
        _submit(0, ProofTypes.PATTERN, _aliased(_patternInputs(alice), 6), bytes32(0));
    }

    function test_attestation_revert_aliasedCredentialType() public {
        _expectNonCanonical(1);
        _submit(0, ProofTypes.ATTESTATION, _aliased(_attestationInputs(CREDENTIAL_ROOT), 1), bytes32(0));
    }

    function test_membership_revert_aliasedSetId() public {
        _expectNonCanonical(1);
        _submit(0, ProofTypes.MEMBERSHIP, _aliased(_membershipInputs(MERKLE_ROOT), 1), bytes32(0));
    }

    function test_nonMembership_revert_aliasedSetId() public {
        _expectNonCanonical(1);
        _submit(0, ProofTypes.NON_MEMBERSHIP, _aliased(_nonMembershipInputs(MERKLE_ROOT), 1), bytes32(0));
    }

    /// @dev Any word >= r, not only `x + r`.
    function test_pattern_revert_maxWord() public {
        _expectNonCanonical(4);
        _submit(0, ProofTypes.PATTERN, _setWord(_patternInputs(alice), 4, bytes32(type(uint256).max)), bytes32(0));
    }

    function test_pattern_acceptsLargestCanonicalWord() public {
        bytes32 largest = bytes32(FR_MODULUS - 1);
        bytes memory inputs = _setWord(_setWord(_patternInputs(alice), 4, largest), 6, largest);
        _submit(0, ProofTypes.PATTERN, inputs, bytes32(0));
    }

    function test_batch_revert_aliasedInput() public {
        uint8[] memory types = new uint8[](1);
        bytes[] memory proofs = new bytes[](1);
        bytes[] memory inputs = new bytes[](1);
        bytes32[] memory providerSetHashes = new bytes32[](1);
        types[0] = ProofTypes.MEMBERSHIP;
        proofs[0] = _uniqueProof();
        inputs[0] = _aliased(_membershipInputs(MERKLE_ROOT), 1);
        vm.prank(alice);
        _expectNonCanonical(1);
        oracle.submitComplianceBatch(0, types, proofs, inputs, providerSetHashes);
    }
}
