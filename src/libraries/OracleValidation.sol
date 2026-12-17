// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {IERC8262OracleErrors} from "../interfaces/IERC8262OracleErrors.sol";
import {ProofTypes} from "./ProofTypes.sol";
import {JurisdictionConfig} from "./JurisdictionConfig.sol";

/// @title OracleValidation -- per-proof-type public-input validation for ERC8262Oracle
/// @notice External library: `validate` runs in the Oracle's context through DELEGATECALL, so
///         `msg.sender`, `address(this)` and storage are the Oracle's. Deployed once and linked
///         into the Oracle, like the generated verifiers' `RelationsLib`, to keep the Oracle
///         under EIP-170.
/// @dev Reverts with the Oracle's own errors (`IERC8262OracleErrors`, which the Oracle inherits), so selectors and the
///      Oracle's ABI are unchanged. Reads only the registries in `Registries`.
library OracleValidation {
    /// @notice Minimum time window for PATTERN (anti-structuring) proofs in seconds
    /// @dev A protocol floor, not product policy: xochi-sdk's builders refuse windows below its
    ///      own `PATTERN_TIME_WINDOW_MIN` (24 h, whitepaper I.12), which this floor admits.
    uint256 internal constant MIN_TIME_WINDOW = 1 hours;

    /// @notice Maximum time window for PATTERN proofs in seconds
    /// @dev `time_window` is prover-chosen and the circuit bounds each analyzed transaction to
    ///      `[timestamp - time_window, timestamp]`. This keeps an honest prover's analyzed set
    ///      within `MAX_TIME_WINDOW + MAX_PROOF_AGE` of submission. It is not a security control:
    ///      the transaction amounts and timestamps are private, unsigned witness data, so a
    ///      dishonest prover can relabel old transactions into the window. 90 days matches
    ///      xochi-sdk's `PATTERN_TIME_WINDOW_MAX` (whitepaper I.12).
    uint256 internal constant MAX_TIME_WINDOW = 90 days;

    /// @notice Maximum age of a proof timestamp relative to block.timestamp
    uint256 internal constant MAX_PROOF_AGE = 1 hours;

    /// @notice Maximum risk score in basis points (matches risk_score circuit semantics)
    uint256 internal constant MAX_RISK_SCORE_BPS = 10000;

    /// @notice Risk score proof_type identifiers (must match circuits/risk_score)
    uint8 internal constant RISK_PROOF_THRESHOLD = 0x01;
    uint8 internal constant RISK_PROOF_RANGE = 0x02;

    /// @notice Risk score direction identifiers (must match circuits/risk_score)
    uint8 internal constant RISK_DIRECTION_GT = 1;
    uint8 internal constant RISK_DIRECTION_LT = 2;

    /// @notice Pattern analysis identifiers (must match circuits/pattern)
    uint8 internal constant PATTERN_STRUCTURING = 1;
    uint8 internal constant PATTERN_VELOCITY = 2;
    uint8 internal constant PATTERN_ROUND_AMOUNT = 3;

    /// @notice Lifetime of a published credential root before it auto-expires
    /// @dev Providers are expected to publish new roots more frequently than this; the
    ///      window allows a grace period during which old paths against an outgoing root
    ///      remain provable. After expiry, users must obtain paths against a current root.
    uint256 internal constant CREDENTIAL_ROOT_TTL = 48 hours;

    /// @notice The Oracle registries the validators read. The Oracle holds one instance and
    ///         passes it to `validate` as a storage pointer; admin functions write it directly.
    struct Registries {
        /// @notice Set of all valid (current + historical) provider config hashes
        mapping(bytes32 configHash => bool valid) validConfigs;
        /// @notice Valid merkle roots, per proof type (MEMBERSHIP or NON_MEMBERSHIP).
        /// @dev Both circuits share a leaf format; a shared set would let a denylist root
        ///      accept a MEMBERSHIP proof that the subject IS on the denylist.
        mapping(uint8 proofType => mapping(bytes32 merkleRoot => bool valid)) validMerkleRoots;
        /// @notice Registered reporting thresholds for PATTERN proofs (anti-structuring)
        /// @dev Maps threshold value (as bytes32) to validity. Prevents jurisdiction spoofing
        ///      by ensuring the reporting_threshold in a PATTERN proof matches a registered value.
        mapping(bytes32 threshold => bool valid) validReportingThresholds;
        /// @notice Per-config provider expansion: which provider IDs are members of a config hash.
        /// @dev Written atomically alongside the config registration (constructor +
        ///      `updateProviderConfig`). Used by `denyProvider` to invalidate every
        ///      config containing a compromised provider without rotating the
        ///      underlying hash. The expansion is trust-on-publish: the Oracle cannot
        ///      recompute the Pedersen-based providerSetHash on-chain, so CONFIG is
        ///      responsible for ensuring the expansion matches the off-chain config.
        ///      Mismatches do not affect proof acceptance unless `denyProvider` is
        ///      invoked -- which only the GUARDIAN can do.
        mapping(bytes32 configHash => uint256[] providerIds) configProviders;
        /// @notice Provider IDs marked as compromised. Configs that include any denied provider
        ///         are rejected at compliance proof submission time.
        mapping(uint256 providerId => bool denied) deniedProviders;
        /// @notice Published credential roots with provenance + TTL window
        mapping(bytes32 root => IERC8262OracleErrors.CredentialRootInfo info) credentialRoots;
        /// @notice Provider operating each authorized signer key (0 = not authorized).
        /// @dev Keys are Pedersen commitments to a secp256k1 (x, y) pubkey, layout per
        ///      `erc8262_shared::sig::compute_signer_pubkey_hash` in the circuits crate.
        ///      The signed-variant circuits expose `signer_pubkey_hash` as a public input;
        ///      the Oracle validates it against this registry. Rotating a compromised key
        ///      is `revokeSignerPubkeyHash` followed by `registerSignerPubkeyHash` for the
        ///      replacement -- the registry intentionally has no reuse-after-revoke
        ///      protection because secp256k1 keys are externally generated and a re-issued
        ///      key is a fresh hash. M-of-N counts providers, not keys; `denyProvider` stops
        ///      the provider's keys.
        mapping(bytes32 signerPubkeyHash => uint256 providerId) signerProvider;
        /// @notice Provider-set commitments accepted under each config hash.
        /// @dev `provider_set_hash` is a Pedersen commitment to (provider_ids, weights) that the
        ///      Oracle cannot recompute, so like `configProviders` it is trust-on-publish: the
        ///      REGISTRAR registers the commitments a config's honest provers use. Every type that
        ///      carries `provider_set_hash` (0x01, 0x02, 0x07, 0x08, 0x09) must present a pair
        ///      registered here, so a proof over an unpublished provider set is refused even when
        ///      the caller's `providerSetHash` argument matches it.
        ///      Value: 0 unregistered; `configGeneration[configHash] + 1` registered (a binding
        ///      from an earlier generation is stale: `_evictOldestConfig` bumps the generation, so
        ///      re-registering an evicted config does not revive its old bindings);
        ///      `PROVIDER_SET_REVOKED` permanently revoked (tombstone, survives eviction).
        mapping(bytes32 configHash => mapping(bytes32 providerSetHash => uint256 state)) providerSets;
        /// @notice Bumped each time a config is evicted from history; scopes `providerSets`.
        mapping(bytes32 configHash => uint256 generation) configGeneration;
    }

    /// @notice Validate `publicInputs` for `proofType` and return the proof's own timestamp.
    /// @dev The Oracle's submission path; see `_validateAndExtractTimestamp`.
    function validate(
        Registries storage r,
        uint8 jurisdictionId,
        uint8 proofType,
        bytes32 providerSetHash,
        bytes calldata publicInputs
    ) external view returns (uint256 proofTimestamp) {
        return _validateAndExtractTimestamp(r, jurisdictionId, proofType, providerSetHash, publicInputs);
    }

    /// @dev Dispatch validation by proofType and return the proof's own timestamp.
    ///      Also enforces per-jurisdiction policy before any cryptographic work: where the
    ///      jurisdiction requires signed signals, the unsigned COMPLIANCE / RISK_SCORE variants
    ///      are rejected (`SignedSignalsRequired`); where its multi-provider floor is above 1,
    ///      the single-provider COMPLIANCE / COMPLIANCE_SIGNED are rejected
    ///      (`MultiProviderRequired`), so neither the `checkCompliance` slot nor the
    ///      `checkComplianceByType` slot of a strict jurisdiction ever holds one provider's word.
    function _validateAndExtractTimestamp(
        Registries storage r,
        uint8 jurisdictionId,
        uint8 proofType,
        bytes32 providerSetHash,
        bytes calldata publicInputs
    ) internal view returns (uint256 proofTimestamp) {
        if (JurisdictionConfig.requireSignedSignals(jurisdictionId) && ProofTypes.isUnsignedScreeningVariant(proofType))
        {
            revert IERC8262OracleErrors.SignedSignalsRequired(jurisdictionId, proofType);
        }
        if (ProofTypes.isSingleProviderComplianceVariant(proofType)) {
            uint8 floor = JurisdictionConfig.minMultiProviderThreshold(jurisdictionId);
            if (floor > 1) revert IERC8262OracleErrors.MultiProviderRequired(jurisdictionId, proofType, floor);
        }

        if (proofType == ProofTypes.COMPLIANCE) {
            return _validateComplianceInputs(r, jurisdictionId, providerSetHash, publicInputs);
        } else if (proofType == ProofTypes.RISK_SCORE) {
            return _validateRiskScoreInputs(r, publicInputs);
        } else if (proofType == ProofTypes.PATTERN) {
            return _validatePatternInputs(r, publicInputs);
        } else if (proofType == ProofTypes.ATTESTATION) {
            return _validateAttestationInputs(r, publicInputs);
        } else if (proofType == ProofTypes.MEMBERSHIP || proofType == ProofTypes.NON_MEMBERSHIP) {
            return _validateSetMembershipInputs(r, proofType, publicInputs);
        } else if (proofType == ProofTypes.COMPLIANCE_SIGNED) {
            return _validateComplianceSignedInputs(r, jurisdictionId, providerSetHash, publicInputs);
        } else if (proofType == ProofTypes.RISK_SCORE_SIGNED) {
            return _validateRiskScoreSignedInputs(r, publicInputs);
        } else if (proofType == ProofTypes.COMPLIANCE_MULTI_SIGNED) {
            return _validateComplianceMultiSignedInputs(r, jurisdictionId, providerSetHash, publicInputs);
        } else {
            revert ProofTypes.InvalidProofType(proofType);
        }
    }

    /// @dev Check that a proof timestamp is within MAX_PROOF_AGE in the past and
    ///      never in the future, with zero tolerance. Future-dated proofs serve no honest
    ///      use case -- accepting them lets a submitter ratchet `_lastProofTimestamp` ahead
    ///      of wall-clock and block their own subsequent older-timestamp submissions until
    ///      the chain catches up (audit M-1). The latest block trails wall-clock time, so
    ///      clients stamp proofs from the chain (`min(now, latest block timestamp)`) and
    ///      simulate at `latest`, which such a stamp never exceeds; `pending` can run behind
    ///      `latest` on OP-stack RPCs.
    function _validateProofTimestamp(uint256 proofTimestamp) internal view {
        if (proofTimestamp > block.timestamp) {
            revert IERC8262OracleErrors.ProofTimestampInFuture(proofTimestamp, block.timestamp);
        }
        unchecked {
            if (block.timestamp - proofTimestamp > MAX_PROOF_AGE) {
                revert IERC8262OracleErrors.ProofTimestampStale(proofTimestamp, block.timestamp);
            }
        }
    }

    /// @dev Assert that the encoded submitter equals msg.sender. Compares the full
    ///      word: the circuit's `submitter` is a Field, so a value with bits above 160
    ///      set is a different subject even though its low 160 bits match.
    function _assertSubmitter(bytes32 raw) internal view {
        if (raw != bytes32(uint256(uint160(msg.sender)))) revert IERC8262OracleErrors.SubmitterMismatch();
    }

    /// @dev Assert that the encoded boolean result is canonical true.
    function _assertResultPositive(bytes32 raw) internal pure {
        if (raw != bytes32(uint256(1))) revert IERC8262OracleErrors.ProofResultNegative();
    }

    /// @dev Assert that `configHash` is a registered (non-revoked) provider configuration.
    function _assertValidConfig(Registries storage r, bytes32 configHash) internal view {
        if (!r.validConfigs[configHash]) revert IERC8262OracleErrors.InvalidConfigHash(configHash);
    }

    /// @dev Assert that none of the providers expanded from `configHash` have been denied.
    ///      Shared by every validator that consumes a `config_hash` (0x01, 0x02, 0x07, 0x08, 0x09).
    function _assertConfigNotDenied(Registries storage r, bytes32 configHash) internal view {
        uint256 denied = _firstDeniedProviderInConfig(r, configHash);
        if (denied != 0) revert IERC8262OracleErrors.ProviderDenied(denied);
    }

    /// @dev Assert that the two 32-byte words at `publicInputs[offset:offset+64]` are
    ///      (chain_id, oracle_address) matching this deployment. Used by every signed
    ///      validator to enforce audit F-6 cross-chain / cross-Oracle replay protection.
    function _assertChainAndOracleBinding(bytes calldata publicInputs, uint256 offset) internal view {
        if (bytes32(publicInputs[offset:offset + 32]) != bytes32(block.chainid)) {
            revert IERC8262OracleErrors.PublicInputMismatch();
        }
        if (bytes32(publicInputs[offset + 32:offset + 64]) != bytes32(uint256(uint160(address(this))))) {
            revert IERC8262OracleErrors.PublicInputMismatch();
        }
    }

    /// @dev Validate RISK_SCORE / RISK_SCORE_SIGNED bound semantics. Rejects trivially-true
    ///      claims (`score > 0`, full-domain ranges, etc.) and ill-formed proof_type / direction.
    function _validateRiskBounds(uint256 proofType, uint256 direction, uint256 boundLower, uint256 boundUpper)
        internal
        pure
    {
        if (proofType == RISK_PROOF_THRESHOLD) {
            if (direction == RISK_DIRECTION_GT) {
                // "score > 0" is trivially true for any nonzero score; "score > 10000+" is impossible
                if (boundLower == 0 || boundLower >= MAX_RISK_SCORE_BPS) {
                    revert IERC8262OracleErrors.TrivialRiskBound(boundLower, boundUpper);
                }
            } else if (direction == RISK_DIRECTION_LT) {
                // "score < 0" impossible; "score < 10001+" trivially true
                if (boundLower == 0 || boundLower > MAX_RISK_SCORE_BPS) {
                    revert IERC8262OracleErrors.TrivialRiskBound(boundLower, boundUpper);
                }
            } else {
                revert IERC8262OracleErrors.InvalidRiskDirection(direction);
            }
        } else if (proofType == RISK_PROOF_RANGE) {
            if (boundLower >= boundUpper || boundUpper > MAX_RISK_SCORE_BPS) {
                revert IERC8262OracleErrors.InvalidRiskBound(boundLower, boundUpper);
            }
            // Reject the full-domain range [0, 10000] which any score satisfies
            if (boundLower == 0 && boundUpper == MAX_RISK_SCORE_BPS) {
                revert IERC8262OracleErrors.TrivialRiskBound(boundLower, boundUpper);
            }
        } else {
            revert IERC8262OracleErrors.InvalidRiskProofType(proofType);
        }
    }

    /// @dev Validate that caller-supplied jurisdiction and providerSetHash match
    ///      the corresponding fields in the COMPLIANCE proof's public inputs,
    ///      that the config_hash is a known (current or historical) config, and that
    ///      provider_set_hash is registered under it.
    function _validateComplianceInputs(
        Registries storage r,
        uint8 jurisdictionId,
        bytes32 providerSetHash,
        bytes calldata publicInputs
    ) internal view returns (uint256 proofTimestamp) {
        // COMPLIANCE public inputs layout (each 32 bytes):
        //   [0]: jurisdiction_id
        //   [1]: provider_set_hash
        //   [2]: config_hash
        //   [3]: timestamp
        //   [4]: meets_threshold
        //   [5]: submitter
        bytes32 proofJurisdiction = bytes32(publicInputs[0:32]);
        bytes32 proofProviderSet = bytes32(publicInputs[32:64]);
        bytes32 proofConfigHash = bytes32(publicInputs[64:96]);

        if (proofJurisdiction != bytes32(uint256(jurisdictionId))) revert IERC8262OracleErrors.PublicInputMismatch();
        if (proofProviderSet != providerSetHash) revert IERC8262OracleErrors.PublicInputMismatch();
        _assertValidConfig(r, proofConfigHash);
        _assertProviderSetRegistered(r, proofConfigHash, proofProviderSet);
        _assertResultPositive(bytes32(publicInputs[128:160]));
        _assertSubmitter(bytes32(publicInputs[160:192]));
        _assertConfigNotDenied(r, proofConfigHash);
        proofTimestamp = uint256(bytes32(publicInputs[96:128]));
        _validateProofTimestamp(proofTimestamp);
    }

    /// @dev Validate that the config_hash in RISK_SCORE public inputs is a known config
    ///      with provider_set_hash registered under it,
    ///      that semantic public inputs (proof_type, direction, bounds) are well-formed
    ///      and non-trivial, that the result field indicates a positive outcome, and that
    ///      the proof timestamp is within MAX_PROOF_AGE (same bound as RISK_SCORE_SIGNED).
    function _validateRiskScoreInputs(Registries storage r, bytes calldata publicInputs)
        internal
        view
        returns (uint256 proofTimestamp)
    {
        // RISK_SCORE public inputs layout (each 32 bytes); [0]-[7] match RISK_SCORE_SIGNED:
        //   [0]: proof_type
        //   [1]: direction
        //   [2]: bound_lower
        //   [3]: bound_upper
        //   [4]: result
        //   [5]: config_hash
        //   [6]: provider_set_hash
        //   [7]: timestamp
        //   [8]: submitter
        _assertSubmitter(bytes32(publicInputs[256:288]));
        proofTimestamp = _validateRiskScoreCore(r, publicInputs);
    }

    /// @dev Checks on words [0]-[7], whose layout RISK_SCORE and RISK_SCORE_SIGNED share:
    ///      positive result, registered and undenied config, registered provider set,
    ///      non-trivial bounds, fresh timestamp. Returns the proof timestamp.
    function _validateRiskScoreCore(Registries storage r, bytes calldata publicInputs)
        internal
        view
        returns (uint256 proofTimestamp)
    {
        _assertResultPositive(bytes32(publicInputs[128:160]));
        _assertValidConfig(r, bytes32(publicInputs[160:192]));
        _assertProviderSetRegistered(r, bytes32(publicInputs[160:192]), bytes32(publicInputs[192:224]));
        _assertConfigNotDenied(r, bytes32(publicInputs[160:192]));
        _validateRiskBounds(
            uint256(bytes32(publicInputs[0:32])),
            uint256(bytes32(publicInputs[32:64])),
            uint256(bytes32(publicInputs[64:96])),
            uint256(bytes32(publicInputs[96:128]))
        );
        proofTimestamp = uint256(bytes32(publicInputs[224:256]));
        _validateProofTimestamp(proofTimestamp);
    }

    /// @dev Validate PATTERN public inputs.
    ///      Ensures analysis_type is in the supported set, result is positive,
    ///      reporting_threshold is registered, tx_set_hash is non-zero,
    ///      MIN_TIME_WINDOW <= time_window <= MAX_TIME_WINDOW, submitter matches
    ///      msg.sender, and the proof timestamp is within MAX_PROOF_AGE.
    ///      NOTE: callers that require a specific analysis (e.g. anti-structuring) MUST
    ///      verify the analysis_type field themselves; this validator only enforces
    ///      that it is well-formed.
    ///      NOTE (audit H-1): `settlement_root` is treated as opaque here. Downstream
    ///      consumers (e.g. SettlementRegistry) recompute it from their own state and
    ///      assert equality; the Oracle has no opinion on its value.
    function _validatePatternInputs(Registries storage r, bytes calldata publicInputs)
        internal
        view
        returns (uint256 proofTimestamp)
    {
        // PATTERN public inputs layout (each 32 bytes):
        //   [0]: analysis_type
        //   [1]: result
        //   [2]: reporting_threshold
        //   [3]: time_window
        //   [4]: tx_set_hash
        //   [5]: submitter
        //   [6]: settlement_root        (audit H-1 -- opaque to Oracle)
        //   [7]: timestamp              (appended so settlement_root keeps its index)
        uint256 analysisType = uint256(bytes32(publicInputs[0:32]));
        if (
            analysisType != PATTERN_STRUCTURING && analysisType != PATTERN_VELOCITY
                && analysisType != PATTERN_ROUND_AMOUNT
        ) {
            revert IERC8262OracleErrors.InvalidAnalysisType(analysisType);
        }
        _assertResultPositive(bytes32(publicInputs[32:64]));
        bytes32 reportingThreshold = bytes32(publicInputs[64:96]);
        if (!r.validReportingThresholds[reportingThreshold]) {
            revert IERC8262OracleErrors.InvalidReportingThreshold(reportingThreshold);
        }
        uint256 timeWindow = uint256(bytes32(publicInputs[96:128]));
        if (timeWindow < MIN_TIME_WINDOW) revert IERC8262OracleErrors.TimeWindowTooSmall(timeWindow, MIN_TIME_WINDOW);
        if (timeWindow > MAX_TIME_WINDOW) revert IERC8262OracleErrors.TimeWindowTooLarge(timeWindow, MAX_TIME_WINDOW);
        if (bytes32(publicInputs[128:160]) == bytes32(0)) revert IERC8262OracleErrors.PublicInputMismatch();
        _assertSubmitter(bytes32(publicInputs[160:192]));
        // publicInputs[192:224] = settlement_root -- intentionally not validated here.
        proofTimestamp = uint256(bytes32(publicInputs[224:256]));
        _validateProofTimestamp(proofTimestamp);
    }

    /// @dev Validate ATTESTATION public inputs (post C-1 redesign).
    ///      Ensures provider_id is non-zero, is_valid is true, the proof's
    ///      credential_root is currently registered for that provider (not expired,
    ///      not revoked), the proof timestamp is fresh, and submitter == msg.sender.
    function _validateAttestationInputs(Registries storage r, bytes calldata publicInputs)
        internal
        view
        returns (uint256 proofTimestamp)
    {
        // ATTESTATION public inputs layout (each 32 bytes):
        //   [0]: provider_id
        //   [1]: credential_type
        //   [2]: is_valid
        //   [3]: credential_root
        //   [4]: current_timestamp
        //   [5]: submitter
        uint256 providerId = uint256(bytes32(publicInputs[0:32]));
        if (providerId == 0) revert IERC8262OracleErrors.InvalidProviderId();

        _assertResultPositive(bytes32(publicInputs[64:96]));

        bytes32 credentialRoot = bytes32(publicInputs[96:128]);
        IERC8262OracleErrors.CredentialRootInfo memory rootInfo = r.credentialRoots[credentialRoot];
        if (rootInfo.registeredAt == 0) revert IERC8262OracleErrors.CredentialRootNotFound(credentialRoot);
        if (rootInfo.revoked) revert IERC8262OracleErrors.RevokedCredentialRoot(credentialRoot);
        if (block.timestamp > uint256(rootInfo.registeredAt) + CREDENTIAL_ROOT_TTL) {
            revert IERC8262OracleErrors.CredentialRootExpired(credentialRoot, rootInfo.registeredAt);
        }
        if (rootInfo.providerId != providerId) {
            revert IERC8262OracleErrors.CredentialRootProviderMismatch(rootInfo.providerId, providerId);
        }

        proofTimestamp = uint256(bytes32(publicInputs[128:160]));
        _validateProofTimestamp(proofTimestamp);
        _assertSubmitter(bytes32(publicInputs[160:192]));
    }

    /// @dev Validate MEMBERSHIP / NON_MEMBERSHIP public inputs (one layout, `proofType` picks
    ///      the root registry). Ensures the merkle_root is registered for that type, the
    ///      timestamp is fresh, is_member / is_non_member is true, and submitter == msg.sender.
    function _validateSetMembershipInputs(Registries storage r, uint8 proofType, bytes calldata publicInputs)
        internal
        view
        returns (uint256 proofTimestamp)
    {
        // MEMBERSHIP / NON_MEMBERSHIP public inputs layout (each 32 bytes):
        //   [0]: merkle_root
        //   [1]: set_id
        //   [2]: timestamp
        //   [3]: is_member / is_non_member
        //   [4]: submitter
        bytes32 merkleRoot = bytes32(publicInputs[0:32]);
        if (!r.validMerkleRoots[proofType][merkleRoot]) revert IERC8262OracleErrors.InvalidMerkleRoot(merkleRoot);
        proofTimestamp = uint256(bytes32(publicInputs[64:96]));
        _validateProofTimestamp(proofTimestamp);
        _assertResultPositive(bytes32(publicInputs[96:128]));
        _assertSubmitter(bytes32(publicInputs[128:160]));
    }

    /// @dev Validate COMPLIANCE_SIGNED public inputs (audit I-1 + F-6).
    ///      Identical to _validateComplianceInputs plus `signer_pubkey_hash`,
    ///      `chain_id`, and `oracle_address` -- the latter two bind the signed
    ///      digest to a specific deployment so a provider signature cannot be
    ///      replayed cross-chain or against an alternate Oracle.
    function _validateComplianceSignedInputs(
        Registries storage r,
        uint8 jurisdictionId,
        bytes32 providerSetHash,
        bytes calldata publicInputs
    ) internal view returns (uint256 proofTimestamp) {
        // COMPLIANCE_SIGNED public inputs layout (each 32 bytes):
        //   [0]: jurisdiction_id
        //   [1]: provider_set_hash
        //   [2]: config_hash
        //   [3]: timestamp
        //   [4]: meets_threshold
        //   [5]: signer_pubkey_hash
        //   [6]: chain_id            (audit F-6)
        //   [7]: oracle_address      (audit F-6)
        //   [8]: submitter
        bytes32 proofJurisdiction = bytes32(publicInputs[0:32]);
        bytes32 proofProviderSet = bytes32(publicInputs[32:64]);
        bytes32 proofConfigHash = bytes32(publicInputs[64:96]);
        bytes32 proofSignerPubkeyHash = bytes32(publicInputs[160:192]);

        if (proofJurisdiction != bytes32(uint256(jurisdictionId))) revert IERC8262OracleErrors.PublicInputMismatch();
        if (proofProviderSet != providerSetHash) revert IERC8262OracleErrors.PublicInputMismatch();
        _assertValidConfig(r, proofConfigHash);
        _assertProviderSetRegistered(r, proofConfigHash, proofProviderSet);
        _assertResultPositive(bytes32(publicInputs[128:160]));
        uint256 signerProviderId = _assertSignerAuthorized(r, proofSignerPubkeyHash);
        _assertProviderInConfig(r, signerProviderId, proofConfigHash);
        _assertChainAndOracleBinding(publicInputs, 192);
        _assertSubmitter(bytes32(publicInputs[256:288]));
        _assertConfigNotDenied(r, proofConfigHash);
        proofTimestamp = uint256(bytes32(publicInputs[96:128]));
        _validateProofTimestamp(proofTimestamp);
    }

    /// @dev Validate COMPLIANCE_MULTI_SIGNED public inputs.
    ///      Checks the shared provider_set_hash against `configHash`'s registered sets,
    ///      and that at least `threshold_m` of the (up to 5) provided
    ///      `signer_pubkey_hash` slots are registered and distinct, and that
    ///      `threshold_m` meets the jurisdiction-specific multi-provider floor.
    ///      The Noir circuit has already verified that each active slot's
    ///      signature is valid and that each active slot's score is below the
    ///      jurisdiction high-risk threshold; the on-chain validator handles
    ///      registry authorization, jurisdiction policy, and deployment binding.
    function _validateComplianceMultiSignedInputs(
        Registries storage r,
        uint8 jurisdictionId,
        bytes32 providerSetHash,
        bytes calldata publicInputs
    ) internal view returns (uint256 proofTimestamp) {
        // COMPLIANCE_MULTI_SIGNED public inputs layout (each 32 bytes):
        //   [0]:  jurisdiction_id
        //   [1]:  provider_set_hash
        //   [2]:  config_hash
        //   [3]:  timestamp
        //   [4]:  meets_threshold
        //   [5]:  threshold_m
        //   [6..11): signer_pubkey_hash_0..4
        //   [11]: chain_id            (audit F-6)
        //   [12]: oracle_address      (audit F-6)
        //   [13]: submitter
        bytes32 proofConfigHash = bytes32(publicInputs[64:96]);
        // Scoped: with `r` on the stack the signer loop below needs these slots.
        {
            bytes32 proofJurisdiction = bytes32(publicInputs[0:32]);
            bytes32 proofProviderSet = bytes32(publicInputs[32:64]);

            if (proofJurisdiction != bytes32(uint256(jurisdictionId))) {
                revert IERC8262OracleErrors.PublicInputMismatch();
            }
            if (proofProviderSet != providerSetHash) revert IERC8262OracleErrors.PublicInputMismatch();
            _assertValidConfig(r, proofConfigHash);
            _assertProviderSetRegistered(r, proofConfigHash, proofProviderSet);
        }
        _assertResultPositive(bytes32(publicInputs[128:160]));

        uint8 thresholdM;
        {
            uint256 thresholdMRaw = uint256(bytes32(publicInputs[160:192]));
            if (thresholdMRaw == 0 || thresholdMRaw > 5) {
                revert IERC8262OracleErrors.InvalidThresholdM(uint8(thresholdMRaw));
            }
            thresholdM = uint8(thresholdMRaw);
        }

        // Authorize each non-zero signer slot and assert distinctness.
        bytes32[5] memory signerHashes = [
            bytes32(publicInputs[192:224]),
            bytes32(publicInputs[224:256]),
            bytes32(publicInputs[256:288]),
            bytes32(publicInputs[288:320]),
            bytes32(publicInputs[320:352])
        ];
        // M-of-N counts providers: active slots must be distinct providers.
        uint256[5] memory slotProviders;
        uint8 activeCount;
        for (uint256 i; i < 5; ++i) {
            bytes32 h = signerHashes[i];
            if (h == bytes32(0)) continue;
            uint256 providerId = _assertSignerAuthorized(r, h);
            _assertProviderInConfig(r, providerId, proofConfigHash);
            for (uint256 j; j < i; ++j) {
                if (signerHashes[j] == h) revert IERC8262OracleErrors.DuplicateSigner(h);
                if (slotProviders[j] == providerId) revert IERC8262OracleErrors.DuplicateSignerProvider(providerId);
            }
            slotProviders[i] = providerId;
            unchecked {
                ++activeCount;
            }
        }
        if (activeCount < thresholdM) revert IERC8262OracleErrors.InsufficientSigners(activeCount, thresholdM);
        uint8 floor = JurisdictionConfig.minMultiProviderThreshold(jurisdictionId);
        if (thresholdM < floor) {
            revert IERC8262OracleErrors.BelowJurisdictionMinProviders(jurisdictionId, thresholdM, floor);
        }

        _assertChainAndOracleBinding(publicInputs, 352);
        _assertSubmitter(bytes32(publicInputs[416:448]));
        _assertConfigNotDenied(r, proofConfigHash);
        proofTimestamp = uint256(bytes32(publicInputs[96:128]));
        _validateProofTimestamp(proofTimestamp);
    }

    /// @dev Validate RISK_SCORE_SIGNED public inputs (audit I-1).
    ///      Identical semantic checks to _validateRiskScoreInputs (provider-set binding
    ///      included) but with an additional
    ///      `signer_pubkey_hash` slot validated against the on-chain registry, and the
    ///      signed `timestamp` enforced within MAX_PROOF_AGE exactly as for
    ///      COMPLIANCE_SIGNED. The circuit commits the timestamp to the provider's
    ///      signature, so this bounds how long a signature can mint attestations.
    function _validateRiskScoreSignedInputs(Registries storage r, bytes calldata publicInputs)
        internal
        view
        returns (uint256 proofTimestamp)
    {
        // RISK_SCORE_SIGNED public inputs layout (each 32 bytes):
        //   [0]:  proof_type
        //   [1]:  direction
        //   [2]:  bound_lower
        //   [3]:  bound_upper
        //   [4]:  result
        //   [5]:  config_hash
        //   [6]:  provider_set_hash
        //   [7]:  timestamp           (signed by the provider)
        //   [8]:  signer_pubkey_hash
        //   [9]:  chain_id            (audit F-6)
        //   [10]: oracle_address      (audit F-6)
        //   [11]: submitter
        bytes32 proofSignerPubkeyHash = bytes32(publicInputs[256:288]);

        proofTimestamp = _validateRiskScoreCore(r, publicInputs);
        uint256 signerProviderId = _assertSignerAuthorized(r, proofSignerPubkeyHash);
        _assertProviderInConfig(r, signerProviderId, bytes32(publicInputs[160:192]));
        _assertChainAndOracleBinding(publicInputs, 288);
        _assertSubmitter(bytes32(publicInputs[352:384]));
    }

    /// @dev First denied provider in `configHash`'s expansion, or 0 if none (provider IDs are
    ///      non-zero, audit F-2). Every valid config has a non-empty expansion: the
    ///      constructor and `updateProviderConfig` both write it atomically.
    function _firstDeniedProviderInConfig(Registries storage r, bytes32 configHash) internal view returns (uint256) {
        uint256[] storage providers = r.configProviders[configHash];
        uint256 length = providers.length;
        for (uint256 i; i < length;) {
            if (r.deniedProviders[providers[i]]) return providers[i];
            unchecked {
                ++i;
            }
        }
        return 0;
    }

    /// @dev Reverts unless `providerId` is in `configHash`'s on-chain expansion. Binds a signed
    ///      proof's signer to the providers its config (and so its provider set) names.
    function _assertProviderInConfig(Registries storage r, uint256 providerId, bytes32 configHash) internal view {
        uint256[] storage providers = r.configProviders[configHash];
        uint256 length = providers.length;
        for (uint256 i; i < length;) {
            if (providers[i] == providerId) return;
            unchecked {
                ++i;
            }
        }
        revert IERC8262OracleErrors.SignerProviderNotInConfig(providerId, configHash);
    }

    /// @dev Resolve an authorized signer to its provider, or revert. Denial is enforced by the
    ///      caller: every signed validator also requires the provider to be in the config
    ///      (`_assertProviderInConfig`) and the config to hold no denied provider
    ///      (`_assertConfigNotDenied`), so a denied provider's keys are refused there.
    function _assertSignerAuthorized(Registries storage r, bytes32 signerPubkeyHash)
        internal
        view
        returns (uint256 providerId)
    {
        providerId = r.signerProvider[signerPubkeyHash];
        if (providerId == 0) revert IERC8262OracleErrors.InvalidSignerPubkeyHash(signerPubkeyHash);
    }

    function _isProviderSetRegistered(Registries storage r, bytes32 configHash, bytes32 providerSetHash)
        internal
        view
        returns (bool)
    {
        return r.providerSets[configHash][providerSetHash] == r.configGeneration[configHash] + 1;
    }

    /// @dev Reverts unless the proof's (config_hash, provider_set_hash) pair is registered.
    function _assertProviderSetRegistered(Registries storage r, bytes32 configHash, bytes32 providerSetHash)
        internal
        view
    {
        if (!_isProviderSetRegistered(r, configHash, providerSetHash)) {
            revert IERC8262OracleErrors.InvalidProviderSetHash(configHash, providerSetHash);
        }
    }
}
