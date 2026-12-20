// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {IERC8262Oracle} from "./IERC8262Oracle.sol";

/// @title ISettlementRegistry -- Interface for linking sub-settlement compliance proofs to a trade
/// @notice Tracks multi-leg trade settlements where each sub-trade must have a verified compliance
///         attestation in the ERC-8262 Oracle before the trade can be finalized
interface ISettlementRegistry {
    /// @notice A registered trade awaiting sub-settlement completion
    /// @dev pending -> finalized (`finalizeTrade`), pending -> expired (`expireTrade`) or
    ///      pending or expired -> abandoned (`abandonTrade`); `finalized` excludes the others, and
    ///      an expired trade may still be abandoned (`expired` and `abandoned` both set). Fields
    ///      added for XIP-1 are appended so the ABI tuple keeps its earlier prefix (and they pack
    ///      into the flags' slot).
    struct Settlement {
        bytes32 tradeId; // computeTradeId(subject, tradeRef)
        address subject; // address that registered the trade
        uint8 jurisdictionId;
        uint8 subTradeCount; // total sub-trades expected
        uint8 settledCount; // sub-trades settled so far
        uint256 createdAt;
        uint256 expiresAt; // createdAt + 7 days; `markBlocked` moves it later (see there)
        bool finalized; // true only after a successful finalizeTrade
        bool expired; // true only after expireTrade closed the trade unfinalized
        uint64 lastSettledAt; // block.timestamp of the latest recordSubSettlement (0 before any)
        uint64 reportingThreshold; // the Oracle's jurisdiction threshold, copied at registration
        bool abandoned; // true only after abandonTrade closed the trade unfinalized
    }

    /// @notice A single sub-settlement linked to a compliance proof
    struct SubSettlement {
        uint8 index; // sub-trade index within the trade
        bytes32 proofHash; // proof hash from the oracle
        uint256 settledAt; // block.timestamp when recorded
    }

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    /// @notice Emitted when a new trade is registered
    /// @param tradeId `computeTradeId(subject, tradeRef)`
    event TradeRegistered(
        bytes32 indexed tradeId, address indexed subject, uint8 indexed jurisdictionId, uint8 subTradeCount
    );

    /// @notice Emitted when a sub-settlement is recorded against a trade
    event SubSettlementRecorded(bytes32 indexed tradeId, uint8 indexed index, bytes32 indexed proofHash);

    /// @notice Emitted when all sub-settlements are complete and the trade is finalized
    event TradeFinalized(bytes32 indexed tradeId, uint256 timestamp);

    /// @notice Emitted when a trade expires without finalization
    event TradeExpired(bytes32 indexed tradeId, uint256 timestamp);

    /// @notice Emitted when the subject closes a trade without a PATTERN proof because
    ///         governance blocks closing it (XIP-1 L7)
    /// @param settledCount Legs recorded when the trade was abandoned
    /// @param cause 1: a recorded leg is revoked (`isAttestationRevoked`); 2: the trade's copied
    ///        `reportingThreshold` is no longer registered (`isValidReportingThreshold`); 3: the
    ///        Oracle refuses PATTERN proofs (Oracle or router paused, PATTERN paused at either, or
    ///        no PATTERN verifier)
    event TradeAbandonedUnprovable(bytes32 indexed tradeId, uint8 settledCount, uint8 cause);

    /// @notice Emitted when `markBlocked` records that governance blocks closing a trade
    /// @param cause The cause that held (see `TradeAbandonedUnprovable`)
    /// @param blockedSince First observation of the current unbroken block
    /// @param expiresAt The trade's deadline after the call (possibly extended; never by a seal,
    ///        which is a call with `block.timestamp > expiresAt`)
    event TradeMarkedBlocked(bytes32 indexed tradeId, uint8 cause, uint256 blockedSince, uint256 expiresAt);

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error TradeAlreadyExists(bytes32 tradeId);
    error TradeNotFound(bytes32 tradeId);
    error SubTradeIndexOutOfBounds(uint8 index, uint8 subTradeCount);
    error SubTradeAlreadySettled(bytes32 tradeId, uint8 index);
    error NotTradeSubject(address caller, address subject);
    error TradeAlreadyFinalized(bytes32 tradeId);
    error TradeNotComplete(bytes32 tradeId, uint8 settledCount, uint8 subTradeCount);
    error AttestationNotFound(bytes32 proofHash);
    error SubjectMismatch(address expected, address actual);
    error JurisdictionMismatch(uint8 expected, uint8 actual);
    error TradeExpiredError(bytes32 tradeId);
    error TradeNotExpired(bytes32 tradeId);
    error PatternProofRequired(bytes32 tradeId);
    error InvalidSubTradeCount(uint8 count);
    error PatternPublicInputsMismatch(bytes32 expected, bytes32 actual);
    error PatternAnalysisTypeMismatch(uint256 expected, uint256 actual);
    /// @notice The Oracle has no usable reporting threshold for this jurisdiction
    ///         (`jurisdictionReportingThreshold` unset, revoked, or wider than u64).
    error UnsupportedJurisdiction(uint8 jurisdictionId);
    /// @notice The PATTERN proof's `reporting_threshold` is not the one copied onto the trade.
    error ReportingThresholdMismatch(uint256 expected, uint256 actual);
    /// @notice Raised when the pattern proof's `settlement_root` public input does
    ///         not match the keccak commitment over this trade's recorded
    ///         sub-settlement proof hashes (audit H-1).
    error SettlementRootMismatch(bytes32 expected, bytes32 actual);
    /// @notice Raised when the same pattern proof is presented to finalize more
    ///         than one trade (audit H-1 reuse-prevention).
    error PatternProofAlreadyUsed(bytes32 patternProofHash);
    /// @notice Raised when a sub-settlement proof is not one of the compliance
    ///         variants (COMPLIANCE / COMPLIANCE_SIGNED / COMPLIANCE_MULTI_SIGNED).
    /// @dev The registry advertises "verified compliance attestation" semantics; a
    ///      MEMBERSHIP/RISK_SCORE/PATTERN/etc. proof for the same subject and
    ///      jurisdiction would otherwise satisfy `recordSubSettlement` and silently
    ///      substitute a non-AML guarantee.
    error NonComplianceProofType(bytes32 proofHash, uint8 proofType);
    /// @notice Leg or PATTERN attestation is past its oracle `expiresAt`.
    error AttestationExpired(bytes32 proofHash, uint256 expiresAt);
    /// @notice A leg or PATTERN attestation was invalidated or its verifier version revoked
    ///         (`ERC8262Oracle.isAttestationRevoked`), at record or at finalize time.
    error AttestationRevoked(bytes32 proofHash);
    /// @notice Leg attestation was recorded (Oracle submission time) before the trade was registered.
    error AttestationPredatesTrade(bytes32 proofHash, uint256 attestedAt, uint256 tradeCreatedAt);
    /// @notice The PATTERN proof's own `timestamp` public input predates the last recorded leg.
    /// @dev `proofTimestamp` is public input 7, not the Oracle attestation time, which may be later.
    error PatternProofPredatesLastLeg(bytes32 proofHash, uint256 proofTimestamp, uint256 lastSettledAt);
    /// @notice The PATTERN proof's `time_window` does not reach back from its `timestamp` to
    ///         trade registration, so the analysed range misses legs.
    error PatternWindowTooShort(bytes32 proofHash, uint256 timeWindow, uint256 requiredWindow);
    /// @notice Proof hash already backs a leg of `tradeId` (this trade or another one).
    error DuplicateSubSettlementProof(bytes32 tradeId, bytes32 proofHash);
    /// @notice The trade was closed by `abandonTrade`.
    error TradeAlreadyAbandoned(bytes32 tradeId);
    /// @notice `abandonTrade` without a proof needs an XIP-1 L7 cause (`unprovableCause` != 0).
    error ClosingNotBlocked(bytes32 tradeId);
    /// @notice No leg may be recorded while an XIP-1 L7 cause holds: the trade can then be
    ///         abandoned without a PATTERN proof, so the leg would never be analysed.
    error TradeUnprovable(bytes32 tradeId, uint8 cause);
    /// @notice Cause 2 or 3 holds, but has not been shown to block the trade past `expiresAt`
    ///         without a break (see `abandonTrade`, `canAbandon`).
    error ClosingBlockedTransiently(bytes32 tradeId, uint8 cause);

    // -------------------------------------------------------------------------
    // Functions
    // -------------------------------------------------------------------------

    /// @notice Register a new multi-leg trade for settlement tracking
    /// @dev The trade is keyed by `computeTradeId(msg.sender, tradeRef)`, so no other caller
    ///      can register, and thereby occupy, the caller's id. Copies the Oracle's
    ///      `jurisdictionReportingThreshold(jurisdictionId)` onto the trade; reverts
    ///      `UnsupportedJurisdiction` if it is unset or no longer registered.
    /// @param tradeRef Caller-chosen reference, unique per caller
    /// @param jurisdictionId Jurisdiction for compliance verification
    /// @param subTradeCount Number of sub-trades (must be in [2, 16], the PATTERN circuit's capacity)
    /// @return tradeId The registry key for every later call on this trade
    function registerTrade(bytes32 tradeRef, uint8 jurisdictionId, uint8 subTradeCount)
        external
        returns (bytes32 tradeId);

    /// @notice Registry key of the trade `subject` registers under `tradeRef`
    /// @return tradeId `keccak256(abi.encode(subject, tradeRef))`
    function computeTradeId(address subject, bytes32 tradeRef) external pure returns (bytes32 tradeId);

    /// @notice Record a sub-settlement by linking it to a verified compliance proof
    /// @dev Attestation: compliance variant for the trade's subject and jurisdiction,
    ///      `block.timestamp <= expiresAt`, `timestamp >= createdAt`, never used by any trade.
    ///      Reverts `TradeUnprovable` while `unprovableCause(tradeId)` is non-zero.
    /// @param tradeId The trade to record against
    /// @param index The sub-trade index (0-based, must be < subTradeCount)
    /// @param proofHash The proof hash from a prior oracle submission
    function recordSubSettlement(bytes32 tradeId, uint8 index, bytes32 proofHash) external;

    /// @notice Finalize a trade after all sub-settlements are recorded
    /// @dev Every recorded leg must still be unrevoked (`AttestationRevoked`); expiry is not
    ///      re-checked, since legs may be recorded days apart. Requires an unexpired pattern
    ///      detection proof of analysis_type=STRUCTURING for the subject (`AttestationExpired`).
    ///      The caller supplies the original public inputs so the registry can verify
    ///      keccak256(patternPublicInputs) matches the attestation's stored publicInputsHash,
    ///      then enforces analysis_type==1 (anti-structuring). VELOCITY/ROUND-AMOUNT proofs
    ///      are rejected. The proof's `timestamp` public input must be >= the last leg's
    ///      record time (`PatternProofPredatesLastLeg`); the attestation's submission time is not enough.
    ///      `time_window >= timestamp - createdAt` (`PatternWindowTooShort`) and
    ///      `reporting_threshold == reportingThreshold` of the trade (`ReportingThresholdMismatch`).
    /// @param tradeId The trade to finalize
    /// @param patternProofHash Proof hash of a pattern detection proof for the subject
    /// @param patternPublicInputs Original public inputs used to generate the pattern proof
    function finalizeTrade(bytes32 tradeId, bytes32 patternProofHash, bytes calldata patternPublicInputs) external;

    /// @notice Expire a trade that has passed its expiry window without finalization
    /// @dev Permissionless after expiry. Sets `expired`, never `finalized`.
    /// @param tradeId The trade to expire
    function expireTrade(bytes32 tradeId) external;

    /// @notice Close a trade that governance blocks from finalizing (XIP-1 L7)
    /// @dev Subject-only, while the trade is not finalized or abandoned. Requires
    ///      `unprovableCause(tradeId)` != 0, else `ClosingNotBlocked`. Cause 1 counts at any time,
    ///      including after `expiresAt` and `expireTrade`; so does cause 2 once the jurisdiction's
    ///      `jurisdictionReportingThreshold` is another registered value. Otherwise causes 2 and 3
    ///      can lift, so they count only after `expiresAt`, and only if the block `markBlocked`
    ///      last recorded (at least 1 day before `expiresAt`) has held since
    ///      without a break or was sealed, else `ClosingBlockedTransiently`. A sealed trade stays
    ///      open even once no cause holds, and reports the sealed cause. `canAbandon` evaluates this.
    ///      The proof arguments are ignored, as XIP-1 L2 specifies
    ///      under L7. Sets `abandoned`, never `finalized`, and emits `TradeAbandonedUnprovable`
    ///      with the cause. Abandoning with a closing PATTERN proof when no cause holds
    ///      (XIP-1 L2) is ERC-8262 #39 and reverts `ClosingNotBlocked` here.
    /// @param tradeId The trade to abandon
    /// @param patternProofHash Ignored (XIP-1 L2 closing proof, #39)
    /// @param patternPublicInputs Ignored (XIP-1 L2 closing proof, #39)
    function abandonTrade(bytes32 tradeId, bytes32 patternProofHash, bytes calldata patternPublicInputs) external;

    /// @notice Record that governance blocks closing `tradeId`, and extend it (or, past
    ///         `expiresAt`, seal the abandon)
    /// @dev Permissionless and repeatable, while the trade is neither finalized nor abandoned.
    ///      Up to `expiresAt` it requires `unprovableCause(tradeId)` != 0 (`ClosingNotBlocked`).
    ///      Starts a new observation unless the Oracle's and router's `resumeCount` are unchanged
    ///      since the last one (then the block has held throughout and the earlier start stays).
    ///      Sets `expiresAt` to at least `now + 7 days`, capped at `createdAt + 14 days`, and to
    ///      at least a day after the observation, capped at `createdAt + 90 days`, so a trade can
    ///      record and finalize after the cause lifts. Past the 14-day cap each mark leaves the
    ///      block exactly its day, so the abandon opens once a resume-free day passes after a
    ///      mark; a block that sees a governance resume at least every 24 hours (each one
    ///      re-marked) from about day 13 to day 89 reaches the 90-day ceiling with less than
    ///      a day and cannot be abandoned. A cause 2 or 3 that then holds
    ///      without a break past `expiresAt` opens `abandonTrade`. Wallets and keepers MUST call
    ///      it whenever they see a cause (`TradeUnprovable`, `unprovableCause` != 0) and again
    ///      after any unpause: an unmarked trade blocked over its deadline cannot be abandoned.
    ///      Past `expiresAt` it only seals: it succeeds iff `canAbandon` is open, extends nothing,
    ///      and keeps the abandon open whatever resumes later; otherwise `TradeExpiredError`.
    ///      Keepers MUST seal (or the subject abandon) as soon as `canAbandon` opens: any
    ///      resume, at the Oracle or router and for any jurisdiction, before that closes it for
    ///      good. Emits `TradeMarkedBlocked`.
    function markBlocked(bytes32 tradeId) external;

    /// @notice Whether `abandonTrade` would close `tradeId` now, and the cause it would report
    /// @return open True if the subject's `abandonTrade` succeeds now
    /// @return cause `unprovableCause(tradeId)` (the sealed cause if none holds), or 0 if the
    ///         trade is finalized or abandoned
    function canAbandon(bytes32 tradeId) external view returns (bool open, uint8 cause);

    /// @notice XIP-1 L7 cause that currently blocks closing `tradeId`, or 0
    /// @return cause 1 revoked leg, 2 copied threshold revoked, 3 Oracle refuses PATTERN proofs
    ///         (see `TradeAbandonedUnprovable`); the lowest that holds. Non-zero does not by
    ///         itself open `abandonTrade` (see `canAbandon`).
    function unprovableCause(bytes32 tradeId) external view returns (uint8 cause);

    /// @notice Trade whose leg `proofHash` backs, or zero (XIP-1 G1)
    function legProofTrade(bytes32 proofHash) external view returns (bytes32 tradeId);

    /// @notice Get a settlement record
    /// @param tradeId The trade to query
    /// @return settlement The settlement data
    function getSettlement(bytes32 tradeId) external view returns (Settlement memory settlement);

    /// @notice Get all recorded sub-settlements for a trade
    /// @param tradeId The trade to query
    /// @return subSettlements Array of recorded sub-settlements (excludes unset entries)
    function getSubSettlements(bytes32 tradeId) external view returns (SubSettlement[] memory subSettlements);

    /// @notice The oracle contract used for attestation lookups
    /// @return The oracle address
    function oracle() external view returns (IERC8262Oracle);
}
