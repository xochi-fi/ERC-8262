// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {ISettlementRegistry} from "./interfaces/ISettlementRegistry.sol";
import {IERC8262Oracle} from "./interfaces/IERC8262Oracle.sol";
import {ERC8262Oracle} from "./ERC8262Oracle.sol";
import {ProofTypes} from "./libraries/ProofTypes.sol";

/// @dev Mirror of ERC8262Oracle.PATTERN_STRUCTURING constant. Must match circuits/pattern.
uint256 constant PATTERN_STRUCTURING = 1;

/// @title SettlementRegistry -- Links sub-settlement compliance proofs to a trade identifier
/// @notice Immutable contract (no owner, no pause) that tracks multi-leg trade settlements.
///         Each sub-trade must reference a verified compliance attestation in the ERC-8262 Oracle.
///         Anti-structuring: finalization requires a pattern detection proof for the subject.
/// @dev Depends on the reference `ERC8262Oracle`, not only `IERC8262Oracle`: it also calls
///      `isAttestationRevoked` and `jurisdictionReportingThreshold`, which the ERC interface
///      does not define.
contract SettlementRegistry is ISettlementRegistry {
    error ZeroAddress();

    /// @notice The oracle contract used for attestation lookups
    ERC8262Oracle internal immutable _oracle;

    /// @notice Trade expiry duration (7 days from registration)
    uint256 internal constant TRADE_TTL = 7 days;

    /// @notice Minimum number of sub-trades per settlement
    uint8 internal constant MIN_SUB_TRADES = 2;

    /// @notice Maximum number of sub-trades per settlement: the PATTERN circuit's capacity
    ///         (`amounts[16]`). One pattern proof cannot analyse more legs than it has slots,
    ///         so a larger trade could be finalized with legs the analysis never saw.
    uint8 internal constant MAX_SUB_TRADES = 16;

    /// @notice `TradeAbandonedUnprovable` / `TradeUnprovable` causes (XIP-1 L7): a recorded leg
    ///         is revoked; the copied threshold is no longer registered; the Oracle refuses
    ///         PATTERN proofs.
    uint8 internal constant CAUSE_REVOKED_LEG = 1;
    uint8 internal constant CAUSE_THRESHOLD_REVOKED = 2;
    uint8 internal constant CAUSE_PATTERN_REFUSED = 3;

    /// @notice A cause 2 or 3 block counts only if `markBlocked` first saw it at least this long
    ///         before `expiresAt` (re-review B-2), so a short block straddling the deadline never
    ///         opens the abandon. `markBlocked` keeps `expiresAt` at least this long after the
    ///         observation (re-review C-1), so it binds only at `MAX_TRADE_LIFETIME`.
    uint256 internal constant MIN_BLOCK_BEFORE_DEADLINE = 1 days;

    /// @notice Hard ceiling on `expiresAt - createdAt`: the Oracle's `MAX_TIME_WINDOW`, so the
    ///         pattern proof's window can always reach back to registration.
    uint256 internal constant MAX_TRADE_LIFETIME = 90 days;

    /// @notice Largest `reporting_threshold` the v1 pattern circuit accepts
    ///         (`MAX_REPORTING_THRESHOLD`, circuits/pattern/src/main.nr). No PATTERN proof exists
    ///         above it, so a trade copying a larger value could never finalize (XIP-1 O3).
    uint256 internal constant PATTERN_MAX_REPORTING_THRESHOLD = 204962515653461695;

    /// @notice Settlement storage by tradeId
    mapping(bytes32 tradeId => Settlement settlement) internal _settlements;

    /// @notice Sub-settlement storage by tradeId and index
    /// @dev tradeId => index => SubSettlement
    mapping(bytes32 tradeId => mapping(uint8 index => SubSettlement subSettlement)) internal _subSettlements;

    /// @notice Audit H-1: marks each pattern proof hash as consumed when used to
    ///         finalize a trade. Prevents a single PATTERN attestation from
    ///         finalizing more than one settlement.
    mapping(bytes32 patternProofHash => bool used) internal _usedPatternProofs;

    /// @notice A governance block `markBlocked` observed on a trade (XIP-1 L7 causes 2, 3).
    /// @param since First observation of the block; 0 = never marked
    /// @param epoch `_resumeEpoch()` at `since`. While it is unchanged, nothing that can lift a
    ///        cause 2 or 3 has happened, so the block has held without a break since `since`.
    /// @param sealedCause Non-zero once `markBlocked` after `expiresAt` saw the abandon open
    ///        (re-review B-1): the cause then holding. That block provably ran past the deadline,
    ///        and the trade cannot record or finalize after it, so the abandon stays open
    ///        whatever resumes later.
    struct BlockedMark {
        uint64 since;
        uint184 epoch;
        uint8 sealedCause;
    }

    mapping(bytes32 tradeId => BlockedMark mark) internal _blockedMarks;

    /// @notice Trade each compliance proof hash backs a leg of. Global, not per trade: one
    ///         attestation evidences one payment, so it backs at most one leg of one trade.
    mapping(bytes32 proofHash => bytes32 tradeId) public legProofTrade;

    /// @dev Revocation epoch (`_revocationEpoch`) at which every recorded leg of the trade was
    ///      last seen unrevoked; 0 before the first scan.
    mapping(bytes32 tradeId => uint256 epoch) internal _scannedEpoch;

    /// @notice BN254 scalar field modulus. Settlement_root public input is a Field
    ///         element; the keccak commitment must be reduced mod this so the
    ///         Solidity check matches the in-circuit representation.
    uint256 internal constant BN254_FR_MODULUS =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @param oracle_ The ERC8262Oracle contract address
    constructor(address oracle_) {
        if (oracle_ == address(0)) revert ZeroAddress();
        _oracle = ERC8262Oracle(oracle_);
        // Reverts against an Oracle or router without `resumeCount`, `invalidationCount` or
        // `revocationCount` (anything older than this commit, e.g. the v4 testnet pair):
        // `markBlocked`, `abandonTrade` and the record-time leg cache depend on them.
        _resumeEpoch();
        _revocationEpoch();
    }

    // -------------------------------------------------------------------------
    // Core
    // -------------------------------------------------------------------------

    /// @inheritdoc ISettlementRegistry
    function registerTrade(bytes32 tradeRef, uint8 jurisdictionId, uint8 subTradeCount)
        external
        returns (bytes32 tradeId)
    {
        tradeId = computeTradeId(msg.sender, tradeRef);
        if (_settlements[tradeId].createdAt != 0) revert TradeAlreadyExists(tradeId);
        if (subTradeCount < MIN_SUB_TRADES || subTradeCount > MAX_SUB_TRADES) {
            revert InvalidSubTradeCount(subTradeCount);
        }
        // The value must still be registered (a revoked one would fail every PATTERN proof)
        // and be provable by the pattern circuit (`<= MAX_REPORTING_THRESHOLD`, within u64).
        bytes32 threshold = _oracle.jurisdictionReportingThreshold(jurisdictionId);
        if (
            threshold == bytes32(0) || uint256(threshold) > PATTERN_MAX_REPORTING_THRESHOLD
                || !_oracle.isValidReportingThreshold(threshold)
        ) {
            revert UnsupportedJurisdiction(jurisdictionId);
        }

        _settlements[tradeId] = Settlement({
            tradeId: tradeId,
            subject: msg.sender,
            jurisdictionId: jurisdictionId,
            subTradeCount: subTradeCount,
            settledCount: 0,
            createdAt: block.timestamp,
            expiresAt: block.timestamp + TRADE_TTL,
            finalized: false,
            expired: false,
            lastSettledAt: 0,
            reportingThreshold: uint64(uint256(threshold)),
            abandoned: false
        });

        emit TradeRegistered(tradeId, msg.sender, jurisdictionId, subTradeCount);
    }

    /// @inheritdoc ISettlementRegistry
    function computeTradeId(address subject, bytes32 tradeRef) public pure returns (bytes32 tradeId) {
        return keccak256(abi.encode(subject, tradeRef));
    }

    /// @inheritdoc ISettlementRegistry
    function recordSubSettlement(bytes32 tradeId, uint8 index, bytes32 proofHash) external {
        Settlement storage settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);
        if (msg.sender != settlement.subject) revert NotTradeSubject(msg.sender, settlement.subject);
        if (settlement.finalized) revert TradeAlreadyFinalized(tradeId);
        if (settlement.abandoned) revert TradeAlreadyAbandoned(tradeId);
        if (block.timestamp > settlement.expiresAt) revert TradeExpiredError(tradeId);
        if (index >= settlement.subTradeCount) revert SubTradeIndexOutOfBounds(index, settlement.subTradeCount);
        if (_subSettlements[tradeId][index].settledAt != 0) revert SubTradeAlreadySettled(tradeId, index);

        // Verify the attestation exists in the oracle
        IERC8262Oracle.ComplianceAttestation memory attestation = _fetchAttestation(proofHash);

        // Reject any proof that is not a compliance variant. The interface
        // advertises "verified compliance attestation" semantics; MEMBERSHIP,
        // NON_MEMBERSHIP, RISK_SCORE(_SIGNED), PATTERN, and ATTESTATION proofs
        // for the same (subject, jurisdiction) would otherwise satisfy the
        // subject/jurisdiction checks below and silently substitute a non-AML
        // guarantee for the AML guarantee callers depend on.
        if (
            attestation.proofType != ProofTypes.COMPLIANCE && attestation.proofType != ProofTypes.COMPLIANCE_SIGNED
                && attestation.proofType != ProofTypes.COMPLIANCE_MULTI_SIGNED
        ) {
            revert NonComplianceProofType(proofHash, attestation.proofType);
        }

        // Verify attestation binds to the same subject and jurisdiction
        if (attestation.subject != settlement.subject) {
            revert SubjectMismatch(settlement.subject, attestation.subject);
        }
        if (attestation.jurisdictionId != settlement.jurisdictionId) {
            revert JurisdictionMismatch(settlement.jurisdictionId, attestation.jurisdictionId);
        }

        // Historical lookups never expire: require live now (`expiresAt`
        // inclusive) and recorded no earlier than registration. Legs are checked on the
        // Oracle submission time: the registry never sees leg public inputs, so unlike the
        // PATTERN proof in `finalizeTrade` a leg proven before `registerTrade` and submitted
        // after it passes.
        if (block.timestamp > attestation.expiresAt) revert AttestationExpired(proofHash, attestation.expiresAt);
        if (_oracle.isAttestationRevoked(proofHash)) revert AttestationRevoked(proofHash);
        if (attestation.timestamp < settlement.createdAt) {
            revert AttestationPredatesTrade(proofHash, attestation.timestamp, settlement.createdAt);
        }
        bytes32 holder = legProofTrade[proofHash];
        if (holder != bytes32(0)) revert DuplicateSubSettlementProof(holder, proofHash);
        // Once governance blocks closing (XIP-1 L7) the trade can be abandoned without a
        // PATTERN proof, so no further leg may be paid into it unanalysed. Revocation only ever
        // turns on, so the earlier legs are rescanned only after the revocation epoch moves
        // (the new leg is checked above).
        uint8 settled = settlement.settledCount;
        if (settled != 0) {
            uint256 cached = _scannedEpoch[tradeId];
            // The cache is written only if a later record can reuse it, and read only if set.
            bool reuse = settled + 1 < settlement.subTradeCount;
            uint256 epoch = cached != 0 || reuse ? _revocationEpoch() : 0;
            if (epoch == 0 || cached != epoch) {
                if (_anyLegRevoked(tradeId, settled)) revert TradeUnprovable(tradeId, CAUSE_REVOKED_LEG);
                if (reuse) _scannedEpoch[tradeId] = epoch;
            }
        }
        uint8 cause = _transientCause(settlement);
        if (cause != 0) revert TradeUnprovable(tradeId, cause);

        legProofTrade[proofHash] = tradeId;

        _subSettlements[tradeId][index] =
            SubSettlement({index: index, proofHash: proofHash, settledAt: block.timestamp});

        settlement.settledCount++;
        settlement.lastSettledAt = uint64(block.timestamp);

        emit SubSettlementRecorded(tradeId, index, proofHash);
    }

    /// @inheritdoc ISettlementRegistry
    function finalizeTrade(bytes32 tradeId, bytes32 patternProofHash, bytes calldata patternPublicInputs) external {
        Settlement storage settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);
        if (msg.sender != settlement.subject) revert NotTradeSubject(msg.sender, settlement.subject);
        if (settlement.finalized) revert TradeAlreadyFinalized(tradeId);
        if (settlement.abandoned) revert TradeAlreadyAbandoned(tradeId);
        if (block.timestamp > settlement.expiresAt) revert TradeExpiredError(tradeId);
        if (settlement.settledCount != settlement.subTradeCount) {
            revert TradeNotComplete(tradeId, settlement.settledCount, settlement.subTradeCount);
        }

        // Every recorded leg must still be unrevoked: a leg invalidated (or minted by a verifier
        // version revoked) after it was recorded no longer evidences a compliant payment. Bounded
        // by MAX_SUB_TRADES external calls; checked last, with the settlement root, so the leg
        // hashes are read from storage once. Such a trade is closed with `abandonTrade`.
        //
        // Anti-structuring: verify a pattern detection proof (0x03) exists for the subject.
        // Checks:
        //   1. patternProofHash is not zero
        //   2. The proof type is PATTERN (0x03) via oracle.getProofType()
        //   3. The attestation exists, subject matches, and it is unexpired and unrevoked
        //   4. The pattern proof's own `timestamp` public input (word 7) is >= the time the
        //      last leg was recorded (`lastSettledAt`, itself >= createdAt). The Oracle
        //      rejects future-dated proofs, so the PATTERN attestation was submitted after
        //      every leg was on-chain, and the circuit's analysed range
        //      `[timestamp - time_window, timestamp]` reaches the last leg. It does not prove
        //      the analysed amounts are the legs' amounts: those are private witness data.
        //   5. Caller-supplied patternPublicInputs hashes to the stored publicInputsHash
        //      (checked before reading any field, including the timestamp in check 4)
        //   6. analysis_type == STRUCTURING (1) -- VELOCITY / ROUND_AMOUNT proofs do NOT
        //      satisfy the anti-structuring guarantee that this registry depends on
        //   7. The pattern proof's `settlement_root` public input matches the keccak
        //      commitment over this trade's recorded sub-settlement proof hashes
        //      (audit H-1; binds the pattern attestation to THIS specific settlement)
        //   8. The pattern proof has not been used to finalize a different trade
        //      (audit H-1 reuse-prevention; one PATTERN attestation per trade)
        //   9. reporting_threshold equals the threshold copied onto the trade at registration
        //      (the Oracle's `jurisdictionReportingThreshold` then); the Oracle only checks it
        //      is one of the globally registered values, so another jurisdiction's (higher)
        //      threshold would otherwise pass.
        if (patternProofHash == bytes32(0)) revert PatternProofRequired(tradeId);
        if (_usedPatternProofs[patternProofHash]) revert PatternProofAlreadyUsed(patternProofHash);
        uint8 proofType = _oracle.getProofType(patternProofHash);
        if (proofType != ProofTypes.PATTERN) revert PatternProofRequired(tradeId);
        IERC8262Oracle.ComplianceAttestation memory patternAttestation = _fetchAttestation(patternProofHash);
        if (patternAttestation.subject != settlement.subject) {
            revert SubjectMismatch(settlement.subject, patternAttestation.subject);
        }
        if (block.timestamp > patternAttestation.expiresAt) {
            revert AttestationExpired(patternProofHash, patternAttestation.expiresAt);
        }
        if (_oracle.isAttestationRevoked(patternProofHash)) {
            revert AttestationRevoked(patternProofHash);
        }

        bytes32 inputsHash = keccak256(patternPublicInputs);
        if (inputsHash != patternAttestation.publicInputsHash) {
            revert PatternPublicInputsMismatch(patternAttestation.publicInputsHash, inputsHash);
        }
        // PATTERN public inputs layout (32 bytes each, 8 fields total):
        //   [0]=analysis_type, [1]=result, [2]=reporting_threshold, [3]=time_window,
        //   [4]=tx_set_hash, [5]=submitter, [6]=settlement_root, [7]=timestamp
        // Length is enforced by the Oracle on submission.
        {
            uint256 proofTimestamp = uint256(bytes32(patternPublicInputs[224:256]));
            if (proofTimestamp < settlement.lastSettledAt) {
                revert PatternProofPredatesLastLeg(patternProofHash, proofTimestamp, settlement.lastSettledAt);
            }
            // The circuit analyses transactions in `[timestamp - time_window, timestamp]`; that
            // range must reach back to registration so it spans every leg. Legs are recorded
            // at or after `createdAt` (AttestationPredatesTrade), and the Oracle caps
            // time_window at MAX_TIME_WINDOW (90 days) > TRADE_TTL, so an honest prover can
            // always comply.
            uint256 timeWindow = uint256(bytes32(patternPublicInputs[96:128]));
            if (timeWindow < proofTimestamp - settlement.createdAt) {
                revert PatternWindowTooShort(patternProofHash, timeWindow, proofTimestamp - settlement.createdAt);
            }
        }
        {
            uint256 analysisType = uint256(bytes32(patternPublicInputs[0:32]));
            if (analysisType != PATTERN_STRUCTURING) {
                revert PatternAnalysisTypeMismatch(PATTERN_STRUCTURING, analysisType);
            }
        }
        {
            uint256 expectedThreshold = settlement.reportingThreshold;
            uint256 patternThreshold = uint256(bytes32(patternPublicInputs[64:96]));
            if (patternThreshold != expectedThreshold) {
                revert ReportingThresholdMismatch(expectedThreshold, patternThreshold);
            }
        }
        {
            uint8 legCount = settlement.subTradeCount;
            bytes32[] memory legs = _legProofHashes(tradeId, legCount);
            for (uint256 i; i < legCount; ++i) {
                if (_oracle.isAttestationRevoked(legs[i])) revert AttestationRevoked(legs[i]);
            }
            bytes32 expectedSettlementRoot = _settlementRoot(legCount, legs);
            bytes32 patternSettlementRoot = bytes32(patternPublicInputs[192:224]);
            if (patternSettlementRoot != expectedSettlementRoot) {
                revert SettlementRootMismatch(expectedSettlementRoot, patternSettlementRoot);
            }
        }

        _usedPatternProofs[patternProofHash] = true;
        settlement.finalized = true;

        emit TradeFinalized(tradeId, block.timestamp);
    }

    /// @inheritdoc ISettlementRegistry
    function abandonTrade(bytes32 tradeId, bytes32, bytes calldata) external {
        Settlement storage settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);
        if (msg.sender != settlement.subject) revert NotTradeSubject(msg.sender, settlement.subject);
        if (settlement.finalized) revert TradeAlreadyFinalized(tradeId);
        if (settlement.abandoned) revert TradeAlreadyAbandoned(tradeId);
        // `expired` is no bar: expireTrade is permissionless, and an expired trade with legs
        // stays unresolved until abandoned (XIP-1 L2, L4).

        // XIP-1 L7: governance blocks closing, so the subject closes the trade without a proof.
        uint8 cause = _abandonCause(tradeId, settlement);
        if (cause == 0) revert ClosingNotBlocked(tradeId);
        if (!_causeCloses(tradeId, settlement, cause)) revert ClosingBlockedTransiently(tradeId, cause);

        settlement.abandoned = true;

        emit TradeAbandonedUnprovable(tradeId, settlement.settledCount, cause);
    }

    /// @inheritdoc ISettlementRegistry
    function markBlocked(bytes32 tradeId) external {
        Settlement storage settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);
        if (settlement.finalized) revert TradeAlreadyFinalized(tradeId);
        if (settlement.abandoned) revert TradeAlreadyAbandoned(tradeId);
        BlockedMark storage mark = _blockedMarks[tradeId];
        uint8 cause;
        if (block.timestamp > settlement.expiresAt) {
            // Past the deadline only a seal (re-review B-1), and exactly when `canAbandon` is
            // open (C-2): a later resume anywhere can then no longer close the abandon. The
            // trade cannot record or finalize any more, so keeping it open only helps.
            cause = _abandonCause(tradeId, settlement);
            if (cause == 0 || !_causeCloses(tradeId, settlement, cause)) revert TradeExpiredError(tradeId);
            if (mark.sealedCause == 0) mark.sealedCause = cause;
        } else {
            cause = _unprovableCause(tradeId, settlement);
            if (cause == 0) revert ClosingNotBlocked(tradeId);
            // Keep the earlier observation while nothing that can lift a cause has happened
            // since: the block has held throughout. Otherwise this is a new block.
            uint256 epoch = _resumeEpoch();
            if (mark.since == 0 || mark.epoch != epoch) {
                mark.since = uint64(block.timestamp);
                mark.epoch = uint184(epoch);
            }

            // The trade keeps one TTL after its latest observed block, so it can record and
            // finalize once the cause lifts; at most createdAt + 2 TTL. A block early in the
            // trade extends nothing. A block first seen in the last day before that cap still
            // gets the day `_markCloses` asks for (re-review C-1): only a governance resume
            // moves `since`, so this adds at most a day per resume, and never passes
            // MAX_TRADE_LIFETIME.
            uint256 extended = block.timestamp + TRADE_TTL;
            uint256 cap = settlement.createdAt + 2 * TRADE_TTL;
            if (extended > cap) extended = cap;
            uint256 heldDay = mark.since + MIN_BLOCK_BEFORE_DEADLINE;
            if (extended < heldDay) extended = heldDay;
            cap = settlement.createdAt + MAX_TRADE_LIFETIME;
            if (extended > cap) extended = cap;
            if (extended > settlement.expiresAt) settlement.expiresAt = extended;
        }

        emit TradeMarkedBlocked(tradeId, cause, mark.since, settlement.expiresAt);
    }

    /// @inheritdoc ISettlementRegistry
    function canAbandon(bytes32 tradeId) external view returns (bool open, uint8 cause) {
        Settlement storage settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);
        if (settlement.finalized || settlement.abandoned) return (false, 0);
        cause = _abandonCause(tradeId, settlement);
        open = cause != 0 && _causeCloses(tradeId, settlement, cause);
    }

    /// @dev The cause `abandonTrade` reports: the live one, else the sealed one (0 if neither).
    function _abandonCause(bytes32 tradeId, Settlement storage settlement) internal view returns (uint8 cause) {
        cause = _unprovableCause(tradeId, settlement);
        if (cause == 0) cause = _blockedMarks[tradeId].sealedCause;
    }

    /// @dev Whether `cause` (non-zero) lets the subject abandon without a proof (XIP-1 L7).
    ///      A revoked leg is permanent. So is a revoked copied threshold once the jurisdiction
    ///      has moved to another registered value (a completed rotation). Causes 2 and 3 can
    ///      otherwise lift (a one-block pause, a revoke-first rotation), so they count only once
    ///      the trade is past `expiresAt` and the block `markBlocked` last recorded, first seen
    ///      at least `MIN_BLOCK_BEFORE_DEADLINE` before it, has held without a break (no
    ///      `resumeCount` change at the Oracle or router): one block has run past the deadline,
    ///      extension included, and the trade could not have closed in it. Two separate blocks
    ///      never combine (re-review A-1). A seal keeps this true after a later resume (B-1).
    function _causeCloses(bytes32 tradeId, Settlement storage settlement, uint8 cause) internal view returns (bool) {
        if (cause == CAUSE_REVOKED_LEG) return true;
        if (cause == CAUSE_THRESHOLD_REVOKED) {
            bytes32 current = _oracle.jurisdictionReportingThreshold(settlement.jurisdictionId);
            if (uint256(current) != settlement.reportingThreshold && _oracle.isValidReportingThreshold(current)) {
                return true;
            }
        }
        return _markCloses(_blockedMarks[tradeId], settlement);
    }

    /// @dev Whether the recorded block opens the abandon for causes 2 and 3 (see `_causeCloses`).
    function _markCloses(BlockedMark storage mark, Settlement storage settlement) internal view returns (bool) {
        if (mark.sealedCause != 0) return true;
        return mark.since != 0 && block.timestamp > settlement.expiresAt
            && mark.since + MIN_BLOCK_BEFORE_DEADLINE <= settlement.expiresAt && mark.epoch == _resumeEpoch();
    }

    /// @dev Sum of the Oracle's and the router's `resumeCount`: it moves whenever a cause 2 or 3
    ///      may have lifted. The router is the Oracle's immutable `verifier`.
    function _resumeEpoch() internal view returns (uint256) {
        return _oracle.resumeCount() + _oracle.verifier().resumeCount();
    }

    /// @inheritdoc ISettlementRegistry
    function unprovableCause(bytes32 tradeId) external view returns (uint8 cause) {
        Settlement storage settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);
        return _unprovableCause(tradeId, settlement);
    }

    /// @dev First XIP-1 L7 cause that holds, or 0. Cause 3 mirrors the Oracle's submission
    ///      path: its own global and PATTERN pause, then `resolveVerifier` (router pause,
    ///      PATTERN pause, verifier unset). The router never revokes its current verifier.
    function _unprovableCause(bytes32 tradeId, Settlement storage settlement) internal view returns (uint8) {
        if (_anyLegRevoked(tradeId, settlement.settledCount)) return CAUSE_REVOKED_LEG;
        return _transientCause(settlement);
    }

    /// @dev Whether any of the trade's `settled` recorded legs is revoked. Stops once every
    ///      recorded leg is seen, so unrecorded tail slots are not read.
    function _anyLegRevoked(bytes32 tradeId, uint8 settled) internal view returns (bool) {
        uint8 remaining = settled;
        for (uint8 i; remaining != 0; ++i) {
            bytes32 leg = _subSettlements[tradeId][i].proofHash;
            if (leg == bytes32(0)) continue;
            if (_oracle.isAttestationRevoked(leg)) return true;
            --remaining;
        }
        return false;
    }

    /// @dev Changes whenever any attestation's `isAttestationRevoked` turns true: Oracle
    ///      invalidations and router version revocations are never undone, and the Oracle's
    ///      router is immutable. Offset by one so it is never the unset 0.
    function _revocationEpoch() internal view returns (uint256) {
        return _oracle.invalidationCount() + _oracle.verifier().revocationCount() + 1;
    }

    /// @dev L7 causes 2 and 3, which can lift.
    function _transientCause(Settlement storage settlement) internal view returns (uint8) {
        if (!_oracle.isValidReportingThreshold(bytes32(uint256(settlement.reportingThreshold)))) {
            return CAUSE_THRESHOLD_REVOKED;
        }
        if (_oracle.paused() || _oracle.isProofTypePaused(ProofTypes.PATTERN)) return CAUSE_PATTERN_REFUSED;
        try _oracle.verifier().resolveVerifier(ProofTypes.PATTERN) returns (address resolved) {
            return resolved == address(0) ? CAUSE_PATTERN_REFUSED : 0;
        } catch {
            return CAUSE_PATTERN_REFUSED;
        }
    }

    /// @notice Compute the `settlement_root` public input that a PATTERN proof
    ///         must commit to in order to bind to `tradeId`.
    /// @dev `bytes32(uint256(keccak256(abi.encode(subTradeCount, proofHashes))) % BN254_FR_MODULUS)`,
    ///      where `proofHashes[i] = _subSettlements[tradeId][i].proofHash` for
    ///      `i` in `[0, subTradeCount)`. The mod reduces the keccak digest into
    ///      the BN254 scalar field so the value matches the in-circuit `Field`
    ///      representation when interpreted as a public input. Provers MUST call
    ///      this view function (or replicate `abi.encode(uint8, bytes32[])` +
    ///      keccak256 + field reduction off-chain bit-for-bit) before generating
    ///      their pattern proof. Off-chain replication note: `abi.encode` of
    ///      `(uint8, bytes32[])` produces 32 (subTradeCount, padded) + 32 (array
    ///      offset = 0x40) + 32 (array length = subTradeCount) + 32 * N (elements)
    ///      = 96 + 32*N bytes -- NOT a simple `||` concatenation.
    ///      Audit H-1: this binding is declarative -- the circuit does not verify
    ///      that the analyzed transactions correspond to the sub-settlements'
    ///      underlying transactions. The compliance circuits do not expose
    ///      transaction-amount commitments; a fully cryptographic binding would
    ///      require a v2 compliance circuit. This declarative binding is strictly
    ///      better than the previous (no binding) state: a single pattern proof
    ///      can no longer finalize multiple trades, and the pattern proof has to
    ///      be generated with knowledge of the specific sub-settlement set.
    /// @param tradeId The trade whose settlement root to compute
    /// @return root The expected settlement_root value
    function computeSettlementRoot(bytes32 tradeId) external view returns (bytes32 root) {
        Settlement storage settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);
        return _settlementRoot(settlement.subTradeCount, _legProofHashes(tradeId, settlement.subTradeCount));
    }

    /// @notice Whether a pattern proof has already been consumed to finalize a trade.
    function isPatternProofUsed(bytes32 patternProofHash) external view returns (bool used) {
        return _usedPatternProofs[patternProofHash];
    }

    /// @dev Recorded leg proof hashes in index order (zero for an unrecorded index).
    function _legProofHashes(bytes32 tradeId, uint8 subTradeCount) internal view returns (bytes32[] memory hashes) {
        hashes = new bytes32[](subTradeCount);
        for (uint8 i; i < subTradeCount;) {
            hashes[i] = _subSettlements[tradeId][i].proofHash;
            unchecked {
                ++i;
            }
        }
    }

    function _settlementRoot(uint8 subTradeCount, bytes32[] memory hashes) internal pure returns (bytes32 root) {
        return bytes32(uint256(keccak256(abi.encode(subTradeCount, hashes))) % BN254_FR_MODULUS);
    }

    /// @inheritdoc ISettlementRegistry
    function expireTrade(bytes32 tradeId) external {
        Settlement storage settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);
        if (settlement.finalized) revert TradeAlreadyFinalized(tradeId);
        if (settlement.abandoned) revert TradeAlreadyAbandoned(tradeId);
        if (settlement.expired) revert TradeExpiredError(tradeId);
        if (block.timestamp <= settlement.expiresAt) revert TradeNotExpired(tradeId);

        // Record/finalize are already closed by the `block.timestamp > expiresAt` guard.
        settlement.expired = true;

        emit TradeExpired(tradeId, block.timestamp);
    }

    // -------------------------------------------------------------------------
    // Views
    // -------------------------------------------------------------------------

    /// @inheritdoc ISettlementRegistry
    function getSettlement(bytes32 tradeId) external view returns (Settlement memory settlement) {
        settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);
    }

    /// @inheritdoc ISettlementRegistry
    function getSubSettlements(bytes32 tradeId) external view returns (SubSettlement[] memory subSettlements) {
        Settlement storage settlement = _settlements[tradeId];
        if (settlement.createdAt == 0) revert TradeNotFound(tradeId);

        // Count recorded sub-settlements
        uint256 count;
        for (uint8 i; i < settlement.subTradeCount;) {
            if (_subSettlements[tradeId][i].settledAt != 0) {
                unchecked {
                    ++count;
                }
            }
            unchecked {
                ++i;
            }
        }

        // Build result array
        subSettlements = new SubSettlement[](count);
        uint256 idx;
        for (uint8 i; i < settlement.subTradeCount;) {
            if (_subSettlements[tradeId][i].settledAt != 0) {
                subSettlements[idx] = _subSettlements[tradeId][i];
                unchecked {
                    ++idx;
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    /// @inheritdoc ISettlementRegistry
    function oracle() external view returns (IERC8262Oracle) {
        return _oracle;
    }

    // -------------------------------------------------------------------------
    // Internal
    // -------------------------------------------------------------------------

    /// @dev Fetch an attestation from the oracle, reverting if not found
    function _fetchAttestation(bytes32 proofHash)
        internal
        view
        returns (IERC8262Oracle.ComplianceAttestation memory attestation)
    {
        try _oracle.getHistoricalProof(proofHash) returns (IERC8262Oracle.ComplianceAttestation memory att) {
            attestation = att;
        } catch {
            revert AttestationNotFound(proofHash);
        }
    }
}
