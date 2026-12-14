// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

/// @title IERC8262OracleErrors -- the reference Oracle's errors and credential-root record
/// @notice Leaf file shared by `ERC8262Oracle` and its linked `OracleValidation` library, so the
///         library's bytecode (and CREATE2 address) does not depend on the Oracle's source.
///         The Oracle inherits it: selectors and the Oracle's ABI are unchanged.
interface IERC8262OracleErrors {
    /// @notice Metadata for a published credential tree root
    struct CredentialRootInfo {
        uint256 providerId;
        uint64 registeredAt;
        bool revoked;
    }

    error ProofVerificationFailed();
    error ProofAlreadyUsed(bytes32 proofHash);
    error NonCanonicalProof(uint256 wordIndex);
    error InvalidTTL();
    error AttestationNotFound(bytes32 proofHash);
    error PublicInputMismatch();
    error InvalidConfigHash(bytes32 configHash);
    error InvalidMerkleRoot(bytes32 merkleRoot);
    error InvalidMerkleRootProofType(uint8 proofType);
    error InvalidReportingThreshold(bytes32 threshold);
    error CannotRevokeCurrentConfig();
    error ProofResultNegative();
    error SubmitterMismatch();
    error ConfigAlreadyCurrent();
    error AlreadyRegistered();
    error NotRegistered();
    error BatchLengthMismatch();
    error EmptyBatch();
    error BatchTooLarge();
    error TimeWindowTooSmall(uint256 timeWindow, uint256 minimum);
    error TimeWindowTooLarge(uint256 timeWindow, uint256 maximum);
    error ProofTimestampStale(uint256 proofTimestamp, uint256 blockTimestamp);
    error ProofTimestampInFuture(uint256 proofTimestamp, uint256 blockTimestamp);
    error ProofTypePaused(uint8 proofType);
    error ProofTypeNotPaused(uint8 proofType);
    error InvalidRiskProofType(uint256 proofType);
    error InvalidRiskDirection(uint256 direction);
    error TrivialRiskBound(uint256 boundLower, uint256 boundUpper);
    error InvalidRiskBound(uint256 boundLower, uint256 boundUpper);
    error InvalidAnalysisType(uint256 analysisType);
    error ConfigPermanentlyRevoked(bytes32 configHash);
    error NotProviderPublisher(uint256 providerId, address caller);
    error CredentialRootAlreadyPublished(bytes32 root);
    error CredentialRootNotFound(bytes32 root);
    error InvalidProviderId();
    error CredentialRootExpired(bytes32 root, uint256 registeredAt);
    error RevokedCredentialRoot(bytes32 root);
    error CredentialRootProviderMismatch(uint256 expected, uint256 actual);
    error ConfigExpansionNotRegistered(bytes32 configHash);
    error ProviderDenied(uint256 providerId);
    error EmptyProviderExpansion();
    error ProofTimestampNotMonotonic(uint256 proofTimestamp, uint256 lastTimestamp);
    error SignedSignalsRequired(uint8 jurisdictionId, uint8 proofType);
    error InvalidSignerPubkeyHash(bytes32 signerPubkeyHash);
    error InsufficientSigners(uint8 active, uint8 required);
    error DuplicateSignerProvider(uint256 providerId);
    error AttestationAlreadyInvalidated(bytes32 proofHash);
    error BelowJurisdictionMinProviders(uint8 jurisdictionId, uint8 m, uint8 floor);
    error DuplicateSigner(bytes32 signerPubkeyHash);
    error InvalidThresholdM(uint8 thresholdM);
    error CredentialSignerNotSet(uint256 providerId);
    error InvalidCredentialSignature();
    error CredentialSignatureOutOfWindow(uint64 notBefore, uint64 notAfter);
    error InvalidSignatureLength(uint256 length);
    /// @notice Raised when revoking a credential root that has already been revoked.
    ///         Distinct from `AlreadyRegistered` so consumers can distinguish
    ///         "double-revoke" from "duplicate registration".
    error CredentialRootAlreadyRevoked(bytes32 root);
    /// @notice A submitted proof's (config_hash, provider_set_hash) pair is not a registered
    ///         binding, or `registerProviderSetHash` was given a zero provider set hash.
    ///         (Revoking a pair that is not registered reverts `NotRegistered`.)
    error InvalidProviderSetHash(bytes32 configHash, bytes32 providerSetHash);
    /// @notice Re-registering a revoked (config, provider set) binding; revocation is permanent.
    error ProviderSetPermanentlyRevoked(bytes32 configHash, bytes32 providerSetHash);
    /// @notice A signed proof's signer belongs to a provider outside its config's expansion.
    error SignerProviderNotInConfig(uint256 providerId, bytes32 configHash);
    /// @notice A single-provider compliance type (0x01, 0x07) submitted for a jurisdiction whose
    ///         multi-provider floor is above 1; use COMPLIANCE_MULTI_SIGNED (0x09) there.
    error MultiProviderRequired(uint8 jurisdictionId, uint8 proofType, uint8 floor);
}
