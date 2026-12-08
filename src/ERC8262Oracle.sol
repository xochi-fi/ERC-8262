// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {IERC8262Oracle} from "./interfaces/IERC8262Oracle.sol";
import {ERC8262Verifier} from "./ERC8262Verifier.sol";
import {IUltraVerifier} from "./interfaces/IUltraVerifier.sol";
import {IERC165} from "./interfaces/IERC165.sol";
import {ProofTypes} from "./libraries/ProofTypes.sol";
import {JurisdictionConfig} from "./libraries/JurisdictionConfig.sol";
import {OracleValidation} from "./libraries/OracleValidation.sol";
import {AccessControl} from "./libraries/AccessControl.sol";
import {Pausable} from "./libraries/Pausable.sol";
import {EIP712Attestation} from "./libraries/EIP712Attestation.sol";
import {EIP712CredentialRoot} from "./libraries/EIP712CredentialRoot.sol";

/// @title ERC8262Oracle -- Reference implementation of the ERC-8262 compliance oracle
/// @notice Records compliance attestations backed by verified ZK proofs and supports
///         retroactive proof-of-innocence lookups
/// @dev Privileged actions are split across roles (see AccessControl):
///      - GUARDIAN: pause/unpause (global + per-proof-type), revokeConfig, denyProvider
///      - REGISTRAR: register/revoke merkle roots, reporting thresholds, signer keys and
///        provider sets; set provider publishers
///      - CONFIG: updateProviderConfig (atomic with provider expansion),
///        updateAttestationTTL, compactConfigHistory
///      - owner: grant/revoke roles, transfer ownership
contract ERC8262Oracle is IERC8262Oracle, IERC165, AccessControl, Pausable {
    /// @notice The verifier contract used to validate proofs
    ERC8262Verifier public immutable verifier;

    /// @notice Hash of the current provider weight configuration
    bytes32 internal _providerConfigHash;

    /// @notice Duration in seconds that attestations remain valid (default: 24 hours)
    uint256 internal _attestationTTL;

    /// @notice Latest attestation per subject per jurisdiction
    /// @dev subject => jurisdictionId => attestation
    mapping(address subject => mapping(uint8 jurisdictionId => ComplianceAttestation attestation)) internal
        _attestations;

    /// @notice Attestation lookup by proof hash (for retroactive verification)
    mapping(bytes32 proofHash => ComplianceAttestation attestation) internal _proofIndex;

    /// @notice History of proof hashes per subject per jurisdiction
    /// @dev subject => jurisdictionId => proofHash[]
    mapping(address subject => mapping(uint8 jurisdictionId => bytes32[] proofHashes)) internal _attestationHistory;

    /// @notice Historical provider config hashes (versioned)
    bytes32[] internal _configHistory;

    /// @notice Track used proof hashes to prevent replay
    mapping(bytes32 proofHash => bool used) internal _usedProofs;

    /// @notice Proof type per proof hash (for downstream proof-type verification)
    mapping(bytes32 proofHash => uint8 proofType) internal _proofTypes;

    /// @notice Config, provider, signer, provider-set, root and threshold registries the
    ///         validators read (`OracleValidation.Registries`); admin functions write them.
    OracleValidation.Registries internal _registries;

    /// @notice Permanently-revoked provider config hashes; cannot be re-registered
    mapping(bytes32 configHash => bool revoked) internal _revokedConfigs;

    /// @notice Reporting threshold per jurisdiction for split trades (XIP-1), set by
    ///         `registerReportingThreshold`. A settlement registry copies it onto a trade at
    ///         registration and requires the PATTERN proof that finalizes the trade to use it;
    ///         0 = never set, no split trades in that jurisdiction.
    mapping(uint8 jurisdictionId => bytes32 threshold) public jurisdictionReportingThreshold;

    /// @notice Bumped by every change that can lift a block on PATTERN proofs: `unpause`,
    ///         `unpauseProofType(PATTERN)`, and a reporting threshold becoming valid. A settlement
    ///         registry reads it (with the router's) to tell a block that held throughout from two
    ///         separate ones. Never decreases.
    uint256 public resumeCount;

    /// @notice Per-proof-type pause state for surgical incident response
    mapping(uint8 proofType => bool isPaused) internal _proofTypePaused;

    /// @notice Per-provider authorized publisher EOA for ATTESTATION credential roots
    mapping(uint256 providerId => address publisher) internal _providerPublisher;

    /// @notice Per-provider credential-root signing key (audit C-1 closure).
    /// @dev Distinct from the publisher EOA. The publisher submits the publish tx;
    ///      the signing key (held in HSM/KMS) authorizes the *content* of the tree
    ///      via an EIP-712 signature over `CredentialRootPublication`. Compromise
    ///      of the publisher alone cannot forge credentials -- the publish tx
    ///      reverts unless the signature verifies against `_credentialSigner[providerId]`.
    mapping(uint256 providerId => address signer) internal _credentialSigner;

    /// @notice Highest proof-internal timestamp recorded per (subject, jurisdiction).
    /// @dev `checkCompliance` slot ratchet on the proof's `timestamp` input (equal allowed).
    ///      Only `_writesComplianceSlot` types advance it, so other types cannot lock it.
    mapping(address subject => mapping(uint8 jurisdictionId => uint256 lastProofTimestamp)) internal
        _lastProofTimestamp;

    /// @dev Latest attestation per (subject, jurisdiction, proofType); read by `checkComplianceByType`.
    mapping(address subject => mapping(uint8 jurisdictionId => mapping(uint8 proofType => ComplianceAttestation)))
        internal _typedAttestations;

    /// @dev Per-type ratchet on each proof's public timestamp. RISK_SCORE and PATTERN never
    ///      ratchet (see `_submitSingle`), so their slots stay 0.
    mapping(address subject => mapping(uint8 jurisdictionId => mapping(uint8 proofType => uint256))) internal
        _typedLastProofTimestamp;

    /// @notice Metadata for a published credential tree root
    struct CredentialRootInfo {
        uint256 providerId;
        uint64 registeredAt;
        bool revoked;
    }

    /// @dev `_registries.providerSets` tombstone: a revoked binding can never be registered again.
    uint256 internal constant PROVIDER_SET_REVOKED = type(uint256).max;

    /// @notice Attestations a guardian has invalidated after issue (key, config or root compromise).
    mapping(bytes32 proofHash => bool invalidated) internal _invalidatedProofs;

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

    event ConfigHistoryCompacted(uint256 entriesRemoved, uint256 newLength);
    event ConfigEvicted(bytes32 indexed configHash);
    event ProviderPublisherSet(uint256 indexed providerId, address indexed previous, address indexed publisher);
    event CredentialSignerSet(uint256 indexed providerId, address indexed previous, address indexed signer);
    event CredentialRootPublished(uint256 indexed providerId, bytes32 indexed root, string cid, uint256 registeredAt);
    event CredentialRootRevoked(bytes32 indexed root);
    event ProviderConfigExpansionRegistered(bytes32 indexed configHash, uint256[] providerIds);
    event ProviderDeniedEvent(uint256 indexed providerId);
    event ProviderUndeniedEvent(uint256 indexed providerId);
    event SignerPubkeyHashRegistered(bytes32 indexed signerPubkeyHash, uint256 indexed providerId);
    event SignerPubkeyHashRevoked(bytes32 indexed signerPubkeyHash);
    event ProviderSetHashRegistered(bytes32 indexed configHash, bytes32 indexed providerSetHash);
    event ProviderSetHashRevoked(bytes32 indexed configHash, bytes32 indexed providerSetHash);
    event JurisdictionReportingThresholdSet(uint8 indexed jurisdictionId, bytes32 threshold);

    /// @notice Maximum number of entries in the config history array
    uint256 public constant MAX_CONFIG_HISTORY = 256;

    /// @notice Maximum number of proofs in a single batch submission.
    /// @dev 10 entries ~24.1M gas (`test_gas_batch_atMaxSize_fitsBlockGasTarget`), under a
    ///      30M block. Recalibrate per chain.
    uint256 public constant MAX_BATCH_SIZE = 10;

    /// @notice Minimum time window for PATTERN (anti-structuring) proofs in seconds
    ///         (`OracleValidation.MIN_TIME_WINDOW`, where it is documented)
    uint256 public constant MIN_TIME_WINDOW = OracleValidation.MIN_TIME_WINDOW;

    /// @notice Maximum time window for PATTERN proofs in seconds (`OracleValidation.MAX_TIME_WINDOW`)
    uint256 public constant MAX_TIME_WINDOW = OracleValidation.MAX_TIME_WINDOW;

    /// @notice Maximum age of a proof timestamp relative to block.timestamp
    uint256 public constant MAX_PROOF_AGE = OracleValidation.MAX_PROOF_AGE;

    /// @notice Maximum risk score in basis points (matches risk_score circuit semantics)
    uint256 public constant MAX_RISK_SCORE_BPS = OracleValidation.MAX_RISK_SCORE_BPS;

    /// @notice Pattern analysis identifiers (must match circuits/pattern)
    uint8 public constant PATTERN_STRUCTURING = OracleValidation.PATTERN_STRUCTURING;
    uint8 public constant PATTERN_VELOCITY = OracleValidation.PATTERN_VELOCITY;
    uint8 public constant PATTERN_ROUND_AMOUNT = OracleValidation.PATTERN_ROUND_AMOUNT;

    /// @notice Lifetime of a published credential root before it auto-expires
    ///         (`OracleValidation.CREDENTIAL_ROOT_TTL`)
    uint256 public constant CREDENTIAL_ROOT_TTL = OracleValidation.CREDENTIAL_ROOT_TTL;

    /// @param _verifier The ERC8262Verifier contract address
    /// @param initialOwner The initial owner address
    /// @param initialConfigHash The initial provider weight configuration hash
    /// @param initialProviderIds Provider IDs whose weights are committed-to by
    ///        `initialConfigHash`. The expansion is written atomically with the
    ///        config so `denyProvider` enforcement is in effect from block one.
    ///        Must be non-empty; zero IDs are rejected (audit F-2).
    constructor(
        address _verifier,
        address initialOwner,
        bytes32 initialConfigHash,
        uint256[] memory initialProviderIds
    ) {
        if (_verifier == address(0) || initialOwner == address(0)) {
            revert ZeroAddress();
        }
        if (initialConfigHash == bytes32(0)) revert InvalidConfigHash(bytes32(0));

        verifier = ERC8262Verifier(_verifier);
        owner = initialOwner;
        _providerConfigHash = initialConfigHash;
        _attestationTTL = 24 hours;

        _configHistory.push(initialConfigHash);
        _registries.validConfigs[initialConfigHash] = true;
        _writeConfigExpansion(initialConfigHash, initialProviderIds);

        emit OwnershipTransferred(address(0), initialOwner);
        emit ProviderWeightsUpdated(initialConfigHash, block.timestamp, "");
        emit ProviderConfigExpansionRegistered(initialConfigHash, initialProviderIds);
    }

    // -------------------------------------------------------------------------
    // IERC8262Oracle -- Core
    // -------------------------------------------------------------------------

    /// @inheritdoc IERC8262Oracle
    function submitCompliance(
        uint8 jurisdictionId,
        uint8 proofType,
        bytes calldata proof,
        bytes calldata publicInputs,
        bytes32 providerSetHash
    ) external whenNotPaused returns (ComplianceAttestation memory attestation) {
        JurisdictionConfig.validateJurisdiction(jurisdictionId);
        attestation = _submitSingle(jurisdictionId, proofType, proof, publicInputs, providerSetHash);
    }

    /// @inheritdoc IERC8262Oracle
    function submitComplianceBatch(
        uint8 jurisdictionId,
        uint8[] calldata proofTypes,
        bytes[] calldata proofs,
        bytes[] calldata publicInputs,
        bytes32[] calldata providerSetHashes
    ) external whenNotPaused returns (ComplianceAttestation[] memory attestations) {
        uint256 length = proofTypes.length;
        if (length == 0) revert EmptyBatch();
        if (length > MAX_BATCH_SIZE) revert BatchTooLarge();
        if (length != proofs.length || length != publicInputs.length || length != providerSetHashes.length) {
            revert BatchLengthMismatch();
        }

        JurisdictionConfig.validateJurisdiction(jurisdictionId);

        attestations = new ComplianceAttestation[](length);

        for (uint256 i; i < length;) {
            attestations[i] =
                _submitSingle(jurisdictionId, proofTypes[i], proofs[i], publicInputs[i], providerSetHashes[i]);
            unchecked {
                ++i;
            }
        }
    }

    /// @inheritdoc IERC8262Oracle
    function checkCompliance(address subject, uint8 jurisdictionId)
        external
        view
        returns (bool valid, ComplianceAttestation memory attestation)
    {
        attestation = _attestations[subject][jurisdictionId];
        valid = _isLive(attestation);
    }

    /// @inheritdoc IERC8262Oracle
    function checkComplianceByType(address subject, uint8 jurisdictionId, uint8 proofType)
        external
        view
        returns (bool valid, ComplianceAttestation memory attestation)
    {
        attestation = _typedAttestations[subject][jurisdictionId][proofType];
        valid = _isLive(attestation);
    }

    /// @inheritdoc IERC8262Oracle
    function isAttestationValid(bytes32 proofHash) external view returns (bool valid) {
        return _isLive(_proofIndex[proofHash]);
    }

    /// @notice Permanently invalidate an issued attestation (e.g. compromised key, config or root).
    /// @dev Revoking a key, config or root blocks only new submissions. Revoked verifier
    ///      versions are handled automatically (`_isLive`).
    function invalidateAttestation(bytes32 proofHash) external onlyRole(GUARDIAN_ROLE) {
        ComplianceAttestation storage attestation = _proofIndex[proofHash];
        if (attestation.timestamp == 0) revert AttestationNotFound(proofHash);
        if (_invalidatedProofs[proofHash]) revert AttestationAlreadyInvalidated(proofHash);
        _invalidatedProofs[proofHash] = true;
        emit AttestationInvalidated(proofHash, attestation.subject);
    }

    /// @notice Whether `proofHash` was guardian-invalidated or verified by a revoked version.
    /// @dev Ignores expiry, for consumers with their own freshness window.
    function isAttestationRevoked(bytes32 proofHash) external view returns (bool) {
        return _isRevoked(_proofIndex[proofHash]);
    }

    /// @dev Current validity of a stored attestation.
    function _isLive(ComplianceAttestation memory attestation) internal view returns (bool) {
        return attestation.timestamp > 0 && attestation.meetsThreshold && block.timestamp <= attestation.expiresAt
            && !_isRevoked(attestation);
    }

    /// @dev Checks the router so a revoked verifier version invalidates everything it minted.
    function _isRevoked(ComplianceAttestation memory attestation) internal view returns (bool) {
        return _invalidatedProofs[attestation.proofHash]
            || verifier.isVerifierRevoked(attestation.proofType, attestation.verifierUsed);
    }

    /// @inheritdoc IERC8262Oracle
    function getHistoricalProof(bytes32 proofHash) external view returns (ComplianceAttestation memory attestation) {
        attestation = _proofIndex[proofHash];
        if (attestation.timestamp == 0) revert AttestationNotFound(proofHash);
    }

    /// @inheritdoc IERC8262Oracle
    function getProofType(bytes32 proofHash) external view returns (uint8) {
        if (_proofIndex[proofHash].timestamp == 0) revert AttestationNotFound(proofHash);
        return _proofTypes[proofHash];
    }

    /// @inheritdoc IERC8262Oracle
    /// @dev WARNING: Returns an unbounded array. Gas cost scales linearly with the
    ///      number of attestations for the given (subject, jurisdictionId) pair.
    ///      A subject could self-attest many times (each with a unique proof), growing
    ///      the array until this view exceeds block gas limits or RPC response size.
    ///      This does NOT affect other users (submitter pays their own gas), but can
    ///      make this view unusable for the affected subject.
    ///      For production integrations, use getAttestationHistoryPaginated() which
    ///      supports offset/limit pagination and is safe regardless of history size.
    function getAttestationHistory(address subject, uint8 jurisdictionId)
        external
        view
        returns (bytes32[] memory proofHashes)
    {
        return _attestationHistory[subject][jurisdictionId];
    }

    /// @notice Get a paginated slice of attestation history
    /// @param subject The address to query
    /// @param jurisdictionId The jurisdiction
    /// @param offset Starting index
    /// @param limit Maximum number of entries to return
    /// @return proofHashes The proof hashes in the requested range
    /// @return total Total number of attestations for pagination
    function getAttestationHistoryPaginated(address subject, uint8 jurisdictionId, uint256 offset, uint256 limit)
        external
        view
        returns (bytes32[] memory proofHashes, uint256 total)
    {
        bytes32[] storage history = _attestationHistory[subject][jurisdictionId];
        total = history.length;

        if (offset >= total) {
            return (new bytes32[](0), total);
        }

        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 count = end - offset;

        proofHashes = new bytes32[](count);
        for (uint256 i; i < count;) {
            proofHashes[i] = history[offset + i];
            unchecked {
                ++i;
            }
        }
    }

    /// @inheritdoc IERC8262Oracle
    function providerConfigHash() external view returns (bytes32 configHash) {
        return _providerConfigHash;
    }

    /// @inheritdoc IERC8262Oracle
    function attestationTTL() external view returns (uint256 ttl) {
        return _attestationTTL;
    }

    /// @notice EIP-712 domain separator for this oracle instance
    /// @dev Computed at call time using block.chainid (fork-safe, not cached)
    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return EIP712Attestation.buildDomainSeparator(address(this));
    }

    /// @notice Compute the proofHash that this Oracle will derive for a given (proof, proofType).
    /// @dev Pure helper exposing the hashing scheme: keccak256(proof, proofType, chainId, oracle).
    ///      Off-chain integrators and tests should use this to derive expected proofHash values
    ///      rather than recomputing the encoding manually -- this function is the source of truth.
    function computeProofHash(bytes calldata proof, uint8 proofType) external view returns (bytes32) {
        return keccak256(abi.encodePacked(proof, proofType, block.chainid, address(this)));
    }

    /// @notice EIP-712 struct hash of a ComplianceAttestation
    /// @param att The attestation to hash
    /// @return structHash The EIP-712 struct hash
    function hashAttestation(ComplianceAttestation memory att) external pure returns (bytes32) {
        return EIP712Attestation.hashAttestation(att);
    }

    // -------------------------------------------------------------------------
    // Admin
    // -------------------------------------------------------------------------

    /// @notice Update the provider weight configuration AND atomically register
    ///         its provider expansion (audit F-2 closure).
    /// @dev Registered or ever-revoked hashes are rejected (reuse merges provider expansions);
    ///      roll back with a fresh hash. Expansion is written atomically so `denyProvider`
    ///      always applies. A full history evicts its oldest (non-current) entry.
    /// @param newConfigHash The new configuration hash
    /// @param metadataURI URI pointing to the full config (IPFS, Arweave, etc.)
    /// @param providerIds Provider IDs whose weights are committed-to by
    ///        `newConfigHash`. Must be non-empty; zero IDs are rejected.
    function updateProviderConfig(bytes32 newConfigHash, string calldata metadataURI, uint256[] calldata providerIds)
        external
        onlyRole(CONFIG_ROLE)
    {
        if (newConfigHash == bytes32(0)) revert InvalidConfigHash(newConfigHash);
        if (newConfigHash == _providerConfigHash) revert ConfigAlreadyCurrent();
        if (_revokedConfigs[newConfigHash]) revert ConfigPermanentlyRevoked(newConfigHash);
        if (_registries.validConfigs[newConfigHash]) revert AlreadyRegistered();
        if (_configHistory.length >= MAX_CONFIG_HISTORY) _evictOldestConfig();
        _providerConfigHash = newConfigHash;
        _configHistory.push(newConfigHash);
        _registries.validConfigs[newConfigHash] = true;
        _writeConfigExpansion(newConfigHash, providerIds);
        emit ProviderWeightsUpdated(newConfigHash, block.timestamp, metadataURI);
        emit ProviderConfigExpansionRegistered(newConfigHash, providerIds);
    }

    /// @dev Evict `_configHistory[0]` (never current: current is last, full history holds >= 2).
    ///      Not marked revoked; expansion cleared and generation bumped (which retires every
    ///      provider-set binding of the config) so re-registration starts clean.
    function _evictOldestConfig() internal {
        bytes32 evicted = _configHistory[0];
        uint256 len = _configHistory.length;
        for (uint256 i = 1; i < len;) {
            _configHistory[i - 1] = _configHistory[i];
            unchecked {
                ++i;
            }
        }
        _configHistory.pop();
        _registries.validConfigs[evicted] = false;
        delete _registries.configProviders[evicted];
        unchecked {
            ++_registries.configGeneration[evicted];
        }
        emit ConfigEvicted(evicted);
    }

    /// @notice Update the attestation TTL
    /// @param newTTL The new TTL in seconds (minimum 1 hour, maximum 30 days)
    function updateAttestationTTL(uint256 newTTL) external onlyRole(CONFIG_ROLE) {
        if (newTTL < 1 hours || newTTL > 30 days) revert InvalidTTL();
        uint256 oldTTL = _attestationTTL;
        _attestationTTL = newTTL;
        emit AttestationTTLUpdated(oldTTL, newTTL);
    }

    /// @notice Get the number of historical provider config versions
    /// @return count Number of config versions
    function configHistoryLength() external view returns (uint256 count) {
        return _configHistory.length;
    }

    /// @notice Get a historical provider config hash by index
    /// @param index The version index (0 = initial)
    /// @return configHash The config hash at that version
    function configHistoryAt(uint256 index) external view returns (bytes32 configHash) {
        return _configHistory[index];
    }

    /// @notice Revoke a provider config hash so proofs using it are no longer accepted
    /// @dev Revocation is permanent. Once revoked, the same hash cannot be re-registered
    ///      via `updateProviderConfig`; this prevents silently un-revoking by reuse.
    /// @param configHash The config hash to revoke (cannot be the current active config)
    function revokeConfig(bytes32 configHash) external onlyRole(GUARDIAN_ROLE) {
        if (configHash == _providerConfigHash) revert CannotRevokeCurrentConfig();
        if (!_registries.validConfigs[configHash]) revert NotRegistered();
        _registries.validConfigs[configHash] = false;
        _revokedConfigs[configHash] = true;
        emit ConfigRevoked(configHash);
    }

    /// @notice Check if a config hash has been permanently revoked
    /// @param configHash The config hash to check
    /// @return revoked Whether the config hash is in the revoked set
    function isRevokedConfig(bytes32 configHash) external view returns (bool revoked) {
        return _revokedConfigs[configHash];
    }

    /// @notice Remove revoked entries from config history to free slots
    /// @dev Preserves ordering of remaining entries. Current config (last entry) is
    ///      never revoked (CannotRevokeCurrentConfig guard), so it always survives.
    ///      Gas cost scales with history length (up to ~2.5M at 256 entries).
    /// @return removed Number of entries removed
    function compactConfigHistory() external onlyRole(CONFIG_ROLE) returns (uint256 removed) {
        uint256 len = _configHistory.length;
        uint256 writeIdx;

        for (uint256 readIdx; readIdx < len;) {
            bytes32 cfg = _configHistory[readIdx];
            if (_registries.validConfigs[cfg]) {
                if (writeIdx != readIdx) {
                    _configHistory[writeIdx] = cfg;
                }
                unchecked {
                    ++writeIdx;
                }
            }
            unchecked {
                ++readIdx;
            }
        }

        removed = len - writeIdx;

        for (uint256 i; i < removed;) {
            _configHistory.pop();
            unchecked {
                ++i;
            }
        }

        if (removed > 0) {
            emit ConfigHistoryCompacted(removed, writeIdx);
        }
    }

    /// @notice Check if a config hash is valid (current or historical, not revoked)
    /// @param configHash The config hash to check
    /// @return valid Whether the config hash has been registered and not revoked
    function isValidConfig(bytes32 configHash) external view returns (bool valid) {
        return _registries.validConfigs[configHash];
    }

    // -------------------------------------------------------------------------
    // Per-provider denylist (compliance proofs)
    // -------------------------------------------------------------------------

    /// @dev Atomically write a provider expansion for `configHash`. Used by the
    ///      constructor and `updateProviderConfig`. Validates non-empty + no zero
    ///      IDs. The expansion is written via memory copy because the constructor
    ///      receives a memory array; calldata copies are implicitly converted.
    function _writeConfigExpansion(bytes32 configHash, uint256[] memory providerIds) internal {
        uint256 length = providerIds.length;
        if (length == 0) revert EmptyProviderExpansion();
        for (uint256 i; i < length;) {
            if (providerIds[i] == 0) revert InvalidProviderId();
            _registries.configProviders[configHash].push(providerIds[i]);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Mark a provider as denied. Compliance proofs whose config expansion includes
    ///         this provider are rejected at submission time.
    /// @dev Reversible via `undenyProvider`. Pair with `pauseProofType(COMPLIANCE)` for an
    ///      immediate freeze while owners coordinate the new config rotation.
    /// @param providerId The provider identifier (must be non-zero)
    function denyProvider(uint256 providerId) external onlyRole(GUARDIAN_ROLE) {
        if (providerId == 0) revert InvalidProviderId();
        if (_registries.deniedProviders[providerId]) revert AlreadyRegistered();
        _registries.deniedProviders[providerId] = true;
        emit ProviderDeniedEvent(providerId);
    }

    /// @notice Lift a previous denial. Mistaken denials should generally roll forward via a
    ///         config rotation rather than reuse, but this path exists for false-positive recovery.
    /// @param providerId The provider identifier
    function undenyProvider(uint256 providerId) external onlyRole(GUARDIAN_ROLE) {
        if (!_registries.deniedProviders[providerId]) revert NotRegistered();
        _registries.deniedProviders[providerId] = false;
        emit ProviderUndeniedEvent(providerId);
    }

    /// @notice Check whether a provider is currently denied.
    function isProviderDenied(uint256 providerId) external view returns (bool denied) {
        return _registries.deniedProviders[providerId];
    }

    /// @notice Get the registered provider expansion for a config hash.
    /// @return providerIds The provider IDs registered for this config (empty array if unset)
    function getProviderConfigExpansion(bytes32 configHash) external view returns (uint256[] memory providerIds) {
        return _registries.configProviders[configHash];
    }

    /// @dev Toggle a `bytes32 => bool` registry entry on. Reverts if already set --
    ///      every register* admin call funnels through here so the duplicate state +
    ///      revert pattern lives in one place.
    function _addBoolEntry(mapping(bytes32 => bool) storage set, bytes32 key) internal {
        if (set[key]) revert AlreadyRegistered();
        set[key] = true;
    }

    /// @dev Toggle a `bytes32 => bool` registry entry off. Reverts if not currently set.
    function _removeBoolEntry(mapping(bytes32 => bool) storage set, bytes32 key) internal {
        if (!set[key]) revert NotRegistered();
        set[key] = false;
    }

    /// @notice Register a merkle root as valid for one set-proof type
    /// @param proofType ProofTypes.MEMBERSHIP or ProofTypes.NON_MEMBERSHIP
    /// @param merkleRoot The merkle root to register
    function registerMerkleRoot(uint8 proofType, bytes32 merkleRoot) external onlyRole(REGISTRAR_ROLE) {
        _assertSetProofType(proofType);
        _addBoolEntry(_registries.validMerkleRoots[proofType], merkleRoot);
        emit MerkleRootRegistered(proofType, merkleRoot);
    }

    /// @notice Revoke a merkle root so proofs of that type using it are no longer accepted
    /// @param proofType ProofTypes.MEMBERSHIP or ProofTypes.NON_MEMBERSHIP
    /// @param merkleRoot The merkle root to revoke
    function revokeMerkleRoot(uint8 proofType, bytes32 merkleRoot) external onlyRole(REGISTRAR_ROLE) {
        _assertSetProofType(proofType);
        _removeBoolEntry(_registries.validMerkleRoots[proofType], merkleRoot);
        emit MerkleRootRevoked(proofType, merkleRoot);
    }

    /// @notice Check if a merkle root is valid for a set-proof type
    /// @param proofType ProofTypes.MEMBERSHIP or ProofTypes.NON_MEMBERSHIP
    /// @param merkleRoot The merkle root to check
    /// @return valid Whether the root is registered for that type and not revoked
    function isValidMerkleRoot(uint8 proofType, bytes32 merkleRoot) external view returns (bool valid) {
        return _registries.validMerkleRoots[proofType][merkleRoot];
    }

    /// @dev Reverts unless `proofType` uses the merkle-root registry.
    function _assertSetProofType(uint8 proofType) internal pure {
        if (proofType != ProofTypes.MEMBERSHIP && proofType != ProofTypes.NON_MEMBERSHIP) {
            revert InvalidMerkleRootProofType(proofType);
        }
    }

    // -------------------------------------------------------------------------
    // Per-provider credential roots (ATTESTATION proofs)
    // -------------------------------------------------------------------------

    /// @notice Authorize an EOA to publish credential roots for a provider.
    /// @dev Initial set or rotation. Set publisher = address(0) to disable a provider.
    /// @param providerId Provider identifier (must be non-zero)
    /// @param publisher Address authorized to call publishCredentialRoot for this providerId
    function setProviderPublisher(uint256 providerId, address publisher) external onlyRole(REGISTRAR_ROLE) {
        if (providerId == 0) revert InvalidProviderId();
        address previous = _providerPublisher[providerId];
        _providerPublisher[providerId] = publisher;
        emit ProviderPublisherSet(providerId, previous, publisher);
    }

    /// @notice Authorize a credential-root signing key for a provider (audit C-1).
    /// @dev The signing key (held in HSM/KMS, distinct from the publisher EOA) signs
    ///      `CredentialRootPublication` structs that the publisher EOA forwards via
    ///      `publishCredentialRoot`. Compromise of the publisher alone can no longer
    ///      mint credential roots; the publish tx reverts unless the EIP-712
    ///      signature verifies against this address. Set signer = address(0) to
    ///      disable credential-root publishing for the provider entirely (existing
    ///      roots remain provable until TTL or explicit revocation).
    /// @param providerId Provider identifier (must be non-zero)
    /// @param signer Address whose private key signs `CredentialRootPublication`
    function setCredentialSigner(uint256 providerId, address signer) external onlyRole(REGISTRAR_ROLE) {
        if (providerId == 0) revert InvalidProviderId();
        address previous = _credentialSigner[providerId];
        _credentialSigner[providerId] = signer;
        emit CredentialSignerSet(providerId, previous, signer);
    }

    /// @notice Get the credential-root signing key for a provider.
    function getCredentialSigner(uint256 providerId) external view returns (address) {
        return _credentialSigner[providerId];
    }

    /// @notice Publish a new credential tree root for a provider.
    /// @dev Called by the provider's authorized publisher EOA. The publisher must
    ///      additionally present an EIP-712 signature over a `CredentialRootPublication`
    ///      struct, signed by the address registered via `setCredentialSigner`. The
    ///      signature is verified on-chain via `ecrecover` (audit C-1 closure).
    ///
    ///      `notBefore` / `notAfter` bound replay of the signature itself; they are
    ///      independent of the on-chain `CREDENTIAL_ROOT_TTL` that bounds an
    ///      already-published root's lifetime for ATTESTATION proof acceptance.
    ///
    ///      `cidHash = keccak256(bytes(cid))` is committed in the signed struct so
    ///      a malicious publisher cannot bait-and-switch tree contents under a
    ///      signed root.
    /// @param providerId Provider identifier
    /// @param root New credential merkle root
    /// @param cid IPFS / Arweave CID for the full tree contents
    /// @param notBefore Unix timestamp; signature is invalid before this
    /// @param notAfter Unix timestamp; signature is invalid after this
    /// @param signature 65-byte ECDSA signature (r || s || v) over the EIP-712 digest
    function publishCredentialRoot(
        uint256 providerId,
        bytes32 root,
        string calldata cid,
        uint64 notBefore,
        uint64 notAfter,
        bytes calldata signature
    ) external {
        address publisher = _providerPublisher[providerId];
        if (publisher == address(0) || msg.sender != publisher) {
            revert NotProviderPublisher(providerId, msg.sender);
        }
        address signer = _credentialSigner[providerId];
        if (signer == address(0)) revert CredentialSignerNotSet(providerId);
        if (block.timestamp < notBefore || block.timestamp > notAfter) {
            revert CredentialSignatureOutOfWindow(notBefore, notAfter);
        }

        bytes32 digest = EIP712CredentialRoot.toTypedDataHash(
            EIP712CredentialRoot.buildDomainSeparator(address(this)),
            providerId,
            root,
            keccak256(bytes(cid)),
            notBefore,
            notAfter
        );
        address recovered = _recoverSigner(digest, signature);
        if (recovered != signer) revert InvalidCredentialSignature();

        if (_registries.credentialRoots[root].registeredAt != 0) revert CredentialRootAlreadyPublished(root);

        _registries.credentialRoots[root] =
            CredentialRootInfo({providerId: providerId, registeredAt: uint64(block.timestamp), revoked: false});
        emit CredentialRootPublished(providerId, root, cid, block.timestamp);
    }

    /// @dev Recover the signer of an EIP-712 digest from a 65-byte ECDSA signature
    ///      (`r || s || v`). Reverts on bad length. We accept both v=27/28 and the
    ///      legacy v=0/1 (some signers emit the latter); reject otherwise. Audit F-4:
    ///      enforce low-s to block signature malleability -- secp256k1 group order
    ///      n means (r, s) and (r, n-s) both recover to the same signer; rejecting
    ///      s > n/2 leaves exactly one canonical encoding per signer.
    /// @dev `secp256k1n / 2` (EIP-2 canonical low-s bound).
    bytes32 internal constant SECP256K1N_HALF = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    function _recoverSigner(bytes32 digest, bytes calldata signature) internal pure returns (address) {
        if (signature.length != 65) revert InvalidSignatureLength(signature.length);
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        if (uint256(s) > uint256(SECP256K1N_HALF)) revert InvalidCredentialSignature();
        uint8 v = uint8(signature[64]);
        if (v < 27) v += 27;
        if (v != 27 && v != 28) revert InvalidCredentialSignature();
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) revert InvalidCredentialSignature();
        return recovered;
    }

    /// @notice Revoke a credential root before its TTL elapses.
    /// @dev Either the contract owner or the provider's publisher may revoke.
    /// @param root The credential root to revoke
    function revokeCredentialRoot(bytes32 root) external {
        CredentialRootInfo storage info = _registries.credentialRoots[root];
        if (info.registeredAt == 0) revert CredentialRootNotFound(root);
        if (msg.sender != owner && msg.sender != _providerPublisher[info.providerId]) {
            revert NotProviderPublisher(info.providerId, msg.sender);
        }
        if (info.revoked) revert CredentialRootAlreadyRevoked(root);
        info.revoked = true;
        emit CredentialRootRevoked(root);
    }

    /// @notice Check whether a credential root is currently provable.
    /// @dev Valid iff registered, not revoked, and within the TTL window.
    function isValidCredentialRoot(bytes32 root) public view returns (bool) {
        return _isValidCredentialRoot(root);
    }

    /// @notice Get full metadata for a published credential root.
    function getCredentialRoot(bytes32 root) external view returns (CredentialRootInfo memory) {
        CredentialRootInfo memory info = _registries.credentialRoots[root];
        if (info.registeredAt == 0) revert CredentialRootNotFound(root);
        return info;
    }

    /// @notice Get the publisher EOA authorized to publish for a provider.
    function getProviderPublisher(uint256 providerId) external view returns (address) {
        return _providerPublisher[providerId];
    }

    function _isValidCredentialRoot(bytes32 root) internal view returns (bool) {
        CredentialRootInfo memory info = _registries.credentialRoots[root];
        if (info.registeredAt == 0) return false;
        if (info.revoked) return false;
        if (block.timestamp > uint256(info.registeredAt) + CREDENTIAL_ROOT_TTL) return false;
        return true;
    }

    // -------------------------------------------------------------------------
    // Signer pubkey hashes (COMPLIANCE_SIGNED / RISK_SCORE_SIGNED proofs)
    // -------------------------------------------------------------------------

    /// @notice Authorize a secp256k1 signer pubkey hash for signed-signals proofs.
    /// @dev `signerPubkeyHash` is the Pedersen commitment computed by
    ///      `erc8262_shared::sig::compute_signer_pubkey_hash` (circuits/shared/src/sig.nr).
    ///      Off-chain computation MUST use the same domain tag and field-splitting layout
    ///      to produce a registry-matching hash. Rotating a key: revoke the outgoing hash,
    ///      register the new one; in-flight proofs from the outgoing key are rejected the
    ///      moment its hash is revoked.
    /// @param signerPubkeyHash The signer's key commitment
    /// @param providerId The provider that operates this key (non-zero). A provider may hold
    ///        several keys; COMPLIANCE_MULTI_SIGNED counts providers, not keys.
    function registerSignerPubkeyHash(bytes32 signerPubkeyHash, uint256 providerId) external onlyRole(REGISTRAR_ROLE) {
        if (signerPubkeyHash == bytes32(0)) revert InvalidSignerPubkeyHash(signerPubkeyHash);
        if (providerId == 0) revert InvalidProviderId();
        if (_registries.signerProvider[signerPubkeyHash] != 0) revert AlreadyRegistered();
        _registries.signerProvider[signerPubkeyHash] = providerId;
        emit SignerPubkeyHashRegistered(signerPubkeyHash, providerId);
    }

    /// @notice Revoke a previously-authorized signer pubkey hash.
    function revokeSignerPubkeyHash(bytes32 signerPubkeyHash) external onlyRole(REGISTRAR_ROLE) {
        if (_registries.signerProvider[signerPubkeyHash] == 0) revert NotRegistered();
        delete _registries.signerProvider[signerPubkeyHash];
        emit SignerPubkeyHashRevoked(signerPubkeyHash);
    }

    /// @notice Whether a signer pubkey hash is currently authorized.
    function isValidSignerPubkeyHash(bytes32 signerPubkeyHash) external view returns (bool valid) {
        return _registries.signerProvider[signerPubkeyHash] != 0;
    }

    /// @notice Provider that operates an authorized signer key (0 if not authorized).
    function signerProvider(bytes32 signerPubkeyHash) external view returns (uint256 providerId) {
        return _registries.signerProvider[signerPubkeyHash];
    }

    // -------------------------------------------------------------------------
    // Provider sets (every type carrying provider_set_hash: 0x01, 0x02, 0x07, 0x08, 0x09)
    // -------------------------------------------------------------------------

    /// @notice Accept proofs that commit to `providerSetHash` under `configHash`.
    /// @dev `providerSetHash` is `H_provider_set(provider_ids, weights)` (Pedersen; see
    ///      `erc8262_shared::providers::compute_provider_set_hash`), which the Oracle cannot
    ///      recompute: the REGISTRAR attests that it describes providers in `configHash`'s
    ///      expansion under that config's weights. A config may carry several sets (for
    ///      example one per single-provider witness). `configHash` must be valid when the
    ///      binding is registered; a later config revocation needs no cleanup here, since
    ///      the config check refuses the proof first.
    /// @param configHash A registered, non-revoked provider config hash
    /// @param providerSetHash The provider-set commitment (non-zero)
    function registerProviderSetHash(bytes32 configHash, bytes32 providerSetHash) external onlyRole(REGISTRAR_ROLE) {
        if (providerSetHash == bytes32(0)) revert InvalidProviderSetHash(configHash, providerSetHash);
        if (!_registries.validConfigs[configHash]) revert InvalidConfigHash(configHash);
        uint256 state = _registries.providerSets[configHash][providerSetHash];
        if (state == PROVIDER_SET_REVOKED) revert ProviderSetPermanentlyRevoked(configHash, providerSetHash);
        uint256 current = _registries.configGeneration[configHash] + 1;
        if (state == current) revert AlreadyRegistered();
        _registries.providerSets[configHash][providerSetHash] = current;
        emit ProviderSetHashRegistered(configHash, providerSetHash);
    }

    /// @notice Permanently stop accepting proofs that commit to `providerSetHash` under `configHash`.
    /// @dev Blocks new submissions only: attestations already issued under the set stay live
    ///      until they expire or a GUARDIAN calls `invalidateAttestation` on each (their
    ///      `providerSetHash` field names the set). The binding is tombstoned, so it can never
    ///      be registered again; a mistaken revocation rolls forward with a new config.
    function revokeProviderSetHash(bytes32 configHash, bytes32 providerSetHash) external onlyRole(REGISTRAR_ROLE) {
        if (!OracleValidation._isProviderSetRegistered(_registries, configHash, providerSetHash)) {
            revert NotRegistered();
        }
        _registries.providerSets[configHash][providerSetHash] = PROVIDER_SET_REVOKED;
        emit ProviderSetHashRevoked(configHash, providerSetHash);
    }

    /// @notice Whether proofs committing to `providerSetHash` under `configHash` are accepted.
    function isValidProviderSetHash(bytes32 configHash, bytes32 providerSetHash) external view returns (bool valid) {
        return OracleValidation._isProviderSetRegistered(_registries, configHash, providerSetHash);
    }

    /// @notice Whether the (configHash, providerSetHash) binding was revoked (permanent).
    function isRevokedProviderSetHash(bytes32 configHash, bytes32 providerSetHash) external view returns (bool) {
        return _registries.providerSets[configHash][providerSetHash] == PROVIDER_SET_REVOKED;
    }

    /// @notice Register a reporting threshold for PATTERN (anti-structuring) proofs and make it
    ///         `jurisdictionId`'s threshold for split trades (`jurisdictionReportingThreshold`)
    /// @dev Idempotent for the shared set: several jurisdictions may use one value, and
    ///      re-registering a value only moves the jurisdiction to it. Not in the Timelock's LOW
    ///      tier: raising a jurisdiction's value weakens anti-structuring for its new trades,
    ///      so it takes the 24h default, like signer keys (binding only where the Timelock alone
    ///      holds REGISTRAR). Trades registered earlier keep the
    ///      value copied at registration.
    /// @param jurisdictionId The jurisdiction whose split trades use this threshold
    /// @param threshold The threshold value (as bytes32-encoded u64)
    function registerReportingThreshold(uint8 jurisdictionId, bytes32 threshold) external onlyRole(REGISTRAR_ROLE) {
        if (!_registries.validReportingThresholds[threshold]) {
            _registries.validReportingThresholds[threshold] = true;
            unchecked {
                ++resumeCount;
            }
            emit ReportingThresholdRegistered(threshold);
        }
        jurisdictionReportingThreshold[jurisdictionId] = threshold;
        emit JurisdictionReportingThresholdSet(jurisdictionId, threshold);
    }

    /// @notice Revoke a reporting threshold
    /// @dev Jurisdictions keep pointing at it: no new split trade registers there and the
    ///      Oracle rejects PATTERN proofs using it, so their open trades cannot finalize until
    ///      it is registered again.
    /// @param threshold The threshold to revoke
    function revokeReportingThreshold(bytes32 threshold) external onlyRole(REGISTRAR_ROLE) {
        _removeBoolEntry(_registries.validReportingThresholds, threshold);
        emit ReportingThresholdRevoked(threshold);
    }

    /// @notice Check if a reporting threshold is valid
    /// @param threshold The threshold to check
    /// @return valid Whether the threshold has been registered and not revoked
    function isValidReportingThreshold(bytes32 threshold) external view returns (bool valid) {
        return _registries.validReportingThresholds[threshold];
    }

    /// @notice Pause the contract, blocking all new submissions
    function pause() external override onlyRole(GUARDIAN_ROLE) {
        if (paused) revert ContractPaused();
        paused = true;
        emit Paused(msg.sender);
    }

    /// @notice Unpause the contract, resuming all submissions
    function unpause() external override onlyRole(GUARDIAN_ROLE) {
        if (!paused) revert ContractNotPaused();
        paused = false;
        unchecked {
            ++resumeCount;
        }
        emit Unpaused(msg.sender);
    }

    /// @notice Pause submissions for a single proof type (surgical response)
    /// @param proofType The proof type to pause (0x01-0x09)
    function pauseProofType(uint8 proofType) external onlyRole(GUARDIAN_ROLE) {
        if (!ProofTypes.isValidProofType(proofType)) revert ProofTypes.InvalidProofType(proofType);
        if (_proofTypePaused[proofType]) revert ProofTypePaused(proofType);
        _proofTypePaused[proofType] = true;
        emit ProofTypePausedEvent(proofType, msg.sender);
    }

    /// @notice Unpause submissions for a single proof type
    /// @param proofType The proof type to unpause (0x01-0x09)
    function unpauseProofType(uint8 proofType) external onlyRole(GUARDIAN_ROLE) {
        if (!ProofTypes.isValidProofType(proofType)) revert ProofTypes.InvalidProofType(proofType);
        if (!_proofTypePaused[proofType]) revert ProofTypeNotPaused(proofType);
        _proofTypePaused[proofType] = false;
        if (proofType == ProofTypes.PATTERN) {
            unchecked {
                ++resumeCount;
            }
        }
        emit ProofTypeUnpausedEvent(proofType, msg.sender);
    }

    /// @notice Check if a specific proof type is paused
    /// @param proofType The proof type to check
    /// @return Whether the proof type is paused
    function isProofTypePaused(uint8 proofType) external view returns (bool) {
        return _proofTypePaused[proofType];
    }

    event ProofTypePausedEvent(uint8 indexed proofType, address indexed account);
    event ProofTypeUnpausedEvent(uint8 indexed proofType, address indexed account);

    // -------------------------------------------------------------------------
    // Internal
    // -------------------------------------------------------------------------

    /// @dev Every accepted proof writes its per-type slot; only `_writesComplianceSlot`
    ///      types also write the `checkCompliance` slot.
    function _submitSingle(
        uint8 jurisdictionId,
        uint8 proofType,
        bytes calldata proof,
        bytes calldata inputs,
        bytes32 providerSetHash
    ) internal returns (ComplianceAttestation memory attestation) {
        if (_proofTypePaused[proofType]) revert ProofTypePaused(proofType);
        // Before any validator slices `inputs`, so a wrong-layout input reverts with data.
        // Unknown types skip it and revert InvalidProofType in `_validateAndExtractTimestamp`.
        if (ProofTypes.isValidProofType(proofType)) ProofTypes.validatePublicInputs(proofType, inputs);
        uint256 proofTimestamp =
            OracleValidation.validate(_registries, jurisdictionId, proofType, providerSetHash, inputs);
        bool writesComplianceSlot = _writesComplianceSlot(proofType);
        // Orders one (subject, jurisdiction, type) slot on the proof's own time. 0x04-0x06 and
        // 0x08 bind no jurisdiction, so the key is the caller's `jurisdictionId` and naming
        // another sidesteps it, bounded by MAX_PROOF_AGE; within one key it still stops the
        // slot moving to an earlier proof. RISK_SCORE and PATTERN skip it: their honest flows
        // submit out of order (threshold/range proofs share a slot, concurrent trades), and
        // MAX_PROOF_AGE alone bounds them (ERC-8262.md "Ratchet scope").
        if (proofType != ProofTypes.RISK_SCORE && proofType != ProofTypes.PATTERN) {
            _ratchetTyped(jurisdictionId, proofType, proofTimestamp);
        }
        if (writesComplianceSlot) _ratchet(jurisdictionId, proofTimestamp);

        (address verifierUsed, bytes32 proofHash) = _verifyAndRecordProof(proofType, proof, inputs);

        bytes32 effectiveProviderSetHash = (proofType == ProofTypes.COMPLIANCE
                || proofType == ProofTypes.COMPLIANCE_SIGNED || proofType == ProofTypes.COMPLIANCE_MULTI_SIGNED)
            ? providerSetHash
            : bytes32(0);
        attestation = _buildAttestation(
            jurisdictionId, proofType, proofHash, effectiveProviderSetHash, keccak256(inputs), verifierUsed
        );

        _storeAttestation(jurisdictionId, proofType, attestation, writesComplianceSlot);
    }

    /// @dev Split out of `_submitSingle` for stack depth.
    function _storeAttestation(
        uint8 jurisdictionId,
        uint8 proofType,
        ComplianceAttestation memory attestation,
        bool writesComplianceSlot
    ) internal {
        uint256 previousExpiresAt;
        if (writesComplianceSlot) {
            previousExpiresAt = _attestations[msg.sender][jurisdictionId].expiresAt;
            _attestations[msg.sender][jurisdictionId] = attestation;
        } else {
            previousExpiresAt = _typedAttestations[msg.sender][jurisdictionId][proofType].expiresAt;
        }
        _typedAttestations[msg.sender][jurisdictionId][proofType] = attestation;
        _proofIndex[attestation.proofHash] = attestation;
        _proofTypes[attestation.proofHash] = proofType;
        _attestationHistory[msg.sender][jurisdictionId].push(attestation.proofHash);

        emit ComplianceVerified(
            msg.sender, jurisdictionId, true, attestation.proofHash, attestation.expiresAt, previousExpiresAt, proofType
        );
    }

    /// @dev Whether `proofType` writes the `checkCompliance` slot: only the types that bind the
    ///      jurisdiction's risk threshold. Each already met the jurisdiction's multi-provider
    ///      floor: MULTI_SIGNED in its validator, COMPLIANCE / COMPLIANCE_SIGNED by reaching
    ///      here at all (`_validateAndExtractTimestamp` refuses them where the floor is above 1).
    function _writesComplianceSlot(uint8 proofType) internal pure returns (bool) {
        return proofType == ProofTypes.COMPLIANCE || proofType == ProofTypes.COMPLIANCE_SIGNED
            || proofType == ProofTypes.COMPLIANCE_MULTI_SIGNED;
    }

    /// @dev Verify the ZK proof and record replay protection. `_submitSingle` has already
    ///      checked the public-input length. Resolves the verifier once (no TOCTOU with
    ///      `verifierUsed`); `resolveVerifier` reverts while the router is paused.
    function _verifyAndRecordProof(uint8 proofType, bytes calldata proof, bytes calldata publicInputs)
        internal
        returns (address verifierUsed, bytes32 proofHash)
    {
        _requireCanonicalProof(proof);
        verifierUsed = verifier.resolveVerifier(proofType);
        // Reverts ProofTypes.NonCanonicalPublicInput on any input word >= r (ERC-8262#41).
        bytes32[] memory inputs = ProofTypes.decodePublicInputs(publicInputs);
        bool valid = IUltraVerifier(verifierUsed).verify(proof, inputs);
        if (!valid) revert ProofVerificationFailed();

        // Key on (proof, proofType, chainId, oracleAddress) so identical proof bytes for
        // different types, chains, or oracle deployments don't collide. The chainid +
        // address(this) binding prevents cross-chain replay (same proof bytes submitted on
        // Optimism, Base, Arbitrum, etc.) and cross-deployment replay (same proof submitted
        // to a forked or alternate Oracle on the same chain).
        proofHash = keccak256(abi.encodePacked(proof, proofType, block.chainid, address(this)));
        if (_usedProofs[proofHash]) revert ProofAlreadyUsed(proofHash);
        _usedProofs[proofHash] = true;
    }

    /// @dev BN254 scalar field modulus `r`; the generated verifiers' `MODULUS`.
    uint256 internal constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @dev The replay key hashes the proof bytes as submitted, but the UltraHonk verifiers
    ///      reduce every 32-byte proof word (scalars mod `r`, G1 coordinates mod `q`), so a
    ///      word plus a modulus is the same proof under a new `proofHash`. Refuse any full
    ///      word >= `r`. G1 coordinates live in the base field (`q > r`), so an honest
    ///      coordinate falls in `[r, q)` with probability (q - r) / q < 2^-126 per word.
    function _requireCanonicalProof(bytes calldata proof) internal pure {
        uint256 bad = type(uint256).max;
        assembly ("memory-safe") {
            let start := proof.offset
            let end := add(start, and(proof.length, not(31)))
            for { let p := start } lt(p, end) { p := add(p, 0x20) } {
                if iszero(lt(calldataload(p), SNARK_SCALAR_FIELD)) {
                    bad := shr(5, sub(p, start))
                    break
                }
            }
        }
        if (bad != type(uint256).max) revert NonCanonicalProof(bad);
    }

    /// @dev Build a ComplianceAttestation struct (extracted to reduce stack depth)
    function _buildAttestation(
        uint8 jurisdictionId,
        uint8 proofType,
        bytes32 proofHash,
        bytes32 providerSetHash,
        bytes32 publicInputsHash,
        address verifierUsed
    ) internal view returns (ComplianceAttestation memory attestation) {
        attestation = ComplianceAttestation({
            subject: msg.sender,
            jurisdictionId: jurisdictionId,
            proofType: proofType,
            meetsThreshold: true,
            timestamp: block.timestamp,
            expiresAt: block.timestamp + _attestationTTL,
            proofHash: proofHash,
            providerSetHash: providerSetHash,
            publicInputsHash: publicInputsHash,
            verifierUsed: verifierUsed
        });
    }

    /// @dev Non-decreasing (subject, jurisdiction) ratchet; blocks replaying an older
    ///      "passed" proof after state degrades. Equal timestamps allowed.
    function _ratchet(uint8 jurisdictionId, uint256 proofTimestamp) internal {
        uint256 last = _lastProofTimestamp[msg.sender][jurisdictionId];
        if (proofTimestamp < last) revert ProofTimestampNotMonotonic(proofTimestamp, last);
        if (proofTimestamp != last) {
            _lastProofTimestamp[msg.sender][jurisdictionId] = proofTimestamp;
        }
    }

    /// @dev Per-type ratchet on the proof's own (freshness-checked) public timestamp. Not
    ///      applied to RISK_SCORE or PATTERN.
    function _ratchetTyped(uint8 jurisdictionId, uint8 proofType, uint256 proofTimestamp) internal {
        uint256 last = _typedLastProofTimestamp[msg.sender][jurisdictionId][proofType];
        if (proofTimestamp < last) revert ProofTimestampNotMonotonic(proofTimestamp, last);
        if (proofTimestamp != last) {
            _typedLastProofTimestamp[msg.sender][jurisdictionId][proofType] = proofTimestamp;
        }
    }

    /// @notice Last ratcheted proof timestamp for a (subject, jurisdiction) pair.
    /// @dev Returns 0 when no proof has been recorded yet for the pair.
    function lastProofTimestamp(address subject, uint8 jurisdictionId) external view returns (uint256) {
        return _lastProofTimestamp[subject][jurisdictionId];
    }

    /// @notice Last ratcheted proof timestamp for a (subject, jurisdiction, proofType) slot.
    function lastProofTimestampByType(address subject, uint8 jurisdictionId, uint8 proofType)
        external
        view
        returns (uint256)
    {
        return _typedLastProofTimestamp[subject][jurisdictionId][proofType];
    }

    // -------------------------------------------------------------------------
    // IERC165
    // -------------------------------------------------------------------------

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IERC8262Oracle).interfaceId || interfaceId == type(IERC165).interfaceId;
    }
}
