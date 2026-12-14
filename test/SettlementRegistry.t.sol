// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SettlementRegistry} from "../src/SettlementRegistry.sol";
import {ISettlementRegistry} from "../src/interfaces/ISettlementRegistry.sol";
import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";
import {ERC8262Verifier} from "../src/ERC8262Verifier.sol";
import {IERC8262Oracle} from "../src/interfaces/IERC8262Oracle.sol";
import {IUltraVerifier} from "../src/interfaces/IUltraVerifier.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";

contract AlwaysPassVerifier is IUltraVerifier {
    function verify(bytes calldata, bytes32[] calldata) external pure returns (bool) {
        return true;
    }
}

contract SettlementRegistryTest is Test {
    SettlementRegistry internal registry;
    ERC8262Oracle internal oracle;
    ERC8262Verifier internal verifier;
    AlwaysPassVerifier internal stubVerifier;

    address internal owner = makeAddr("owner");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    /// @dev Public inputs must be canonical BN254 scalars (< r) to submit.
    uint256 internal constant FR_MODULUS =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    bytes32 internal constant INITIAL_CONFIG = bytes32(uint256(keccak256("initial-config")) % FR_MODULUS);
    bytes32 internal constant DEFAULT_PROVIDER_SET_HASH = bytes32(uint256(0xaabb));

    function _defaultProviders() internal pure returns (uint256[] memory ps) {
        ps = new uint256[](1);
        ps[0] = 1;
    }

    /// @dev Reporting threshold 10000 for every jurisdiction (0-4: EU, US, UK, SG, UAE).
    uint64 internal constant THRESHOLD = 10000;
    uint8 internal constant JURISDICTION_COUNT = 5;

    function _setJurisdictionThreshold(uint8 jurisdictionId, uint256 threshold) internal {
        vm.prank(owner);
        oracle.registerReportingThreshold(jurisdictionId, bytes32(threshold));
    }

    function setUp() public {
        verifier = new ERC8262Verifier(owner);
        oracle = new ERC8262Oracle(address(verifier), owner, INITIAL_CONFIG, _defaultProviders());

        stubVerifier = new AlwaysPassVerifier();
        vm.startPrank(owner);
        for (uint8 i = ProofTypes.COMPLIANCE; i <= ProofTypes.NON_MEMBERSHIP; i++) {
            verifier.setVerifierInitial(i, address(stubVerifier));
        }
        oracle.registerProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);
        for (uint8 j; j < JURISDICTION_COUNT; j++) {
            oracle.registerReportingThreshold(j, bytes32(uint256(THRESHOLD)));
        }
        vm.stopPrank();

        registry = new SettlementRegistry(address(oracle));
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    function test_constructor_setsOracle() public view {
        assertEq(address(registry.oracle()), address(oracle));
    }

    function test_constructor_revert_zeroAddress() public {
        vm.expectRevert(SettlementRegistry.ZeroAddress.selector);
        new SettlementRegistry(address(0));
    }

    /// @notice No threshold was ever set for jurisdiction 5.
    function test_registerTrade_revert_unsupportedJurisdiction() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.UnsupportedJurisdiction.selector, 5));
        registry.registerTrade(keccak256("trade-1"), 5, 2);
    }

    /// @notice A revoked threshold would fail every PATTERN proof, so no trade registers on it.
    function test_registerTrade_revert_revokedJurisdictionThreshold() public {
        vm.prank(owner);
        oracle.revokeReportingThreshold(bytes32(uint256(THRESHOLD)));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.UnsupportedJurisdiction.selector, 0));
        registry.registerTrade(keccak256("trade-1"), 0, 2);
    }

    /// @notice A threshold wider than the pattern circuit's u64 could never be proven against.
    function test_registerTrade_revert_thresholdAboveU64() public {
        _setJurisdictionThreshold(0, uint256(type(uint64).max) + 1);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.UnsupportedJurisdiction.selector, 0));
        registry.registerTrade(keccak256("trade-1"), 0, 2);
    }

    /// @notice XIP-1 O3 (review M-3): the v1 pattern circuit asserts
    ///         `reporting_threshold <= MAX_REPORTING_THRESHOLD`, below u64 max, so a trade on a
    ///         value between the two could pay legs but never finalize.
    function test_registerTrade_revert_thresholdAboveCircuitMax() public {
        uint256 circuitMax = 204962515653461695;
        _setJurisdictionThreshold(2, circuitMax + 1);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.UnsupportedJurisdiction.selector, 2));
        registry.registerTrade(keccak256("trade-1"), 2, 2);

        _setJurisdictionThreshold(2, circuitMax);
        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-1"), 2, 2);
        assertEq(registry.getSettlement(tradeId).reportingThreshold, circuitMax);
    }

    /// @notice The trade keeps the threshold in force at registration; a later Oracle change
    ///         applies only to trades registered after it.
    function test_registerTrade_copiesJurisdictionThreshold() public {
        vm.prank(alice);
        bytes32 before = registry.registerTrade(keccak256("trade-before"), 0, 2);

        _setJurisdictionThreshold(0, 20000);
        vm.prank(alice);
        bytes32 later = registry.registerTrade(keccak256("trade-after"), 0, 2);

        assertEq(registry.getSettlement(before).reportingThreshold, THRESHOLD);
        assertEq(registry.getSettlement(later).reportingThreshold, 20000);
    }

    // -------------------------------------------------------------------------
    // registerTrade
    // -------------------------------------------------------------------------

    function test_registerTrade_createsSettlement() public {
        bytes32 tradeId = keccak256("trade-1");

        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 3);

        ISettlementRegistry.Settlement memory s = registry.getSettlement(tradeId);
        assertEq(s.tradeId, tradeId);
        assertEq(s.subject, alice);
        assertEq(s.jurisdictionId, 0);
        assertEq(s.subTradeCount, 3);
        assertEq(s.settledCount, 0);
        assertEq(s.createdAt, block.timestamp);
        assertEq(s.expiresAt, block.timestamp + 7 days);
        assertFalse(s.finalized);
        assertEq(s.lastSettledAt, 0);
        assertEq(s.reportingThreshold, THRESHOLD);
    }

    function test_registerTrade_emitsEvent() public {
        bytes32 tradeRef = keccak256("trade-1");
        bytes32 tradeId = registry.computeTradeId(alice, tradeRef);

        vm.prank(alice);
        vm.expectEmit(true, true, true, true);
        emit ISettlementRegistry.TradeRegistered(tradeId, alice, 0, 3);
        registry.registerTrade(tradeRef, 0, 3);
    }

    function test_registerTrade_revert_duplicate() public {
        bytes32 tradeRef = keccak256("trade-1");

        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(tradeRef, 0, 3);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyExists.selector, tradeId));
        registry.registerTrade(tradeRef, 0, 3);
    }

    /// @notice A tradeRef is scoped to its caller: registering someone else's ref first
    ///         neither blocks them nor gives the front-runner their trade.
    function test_registerTrade_sameRefDifferentCallers() public {
        bytes32 tradeRef = keccak256("trade-1");

        vm.prank(bob);
        bytes32 bobTrade = registry.registerTrade(tradeRef, 0, 2);
        vm.prank(alice);
        bytes32 aliceTrade = registry.registerTrade(tradeRef, 0, 2);

        assertTrue(aliceTrade != bobTrade);
        assertEq(aliceTrade, registry.computeTradeId(alice, tradeRef));
        assertEq(registry.getSettlement(aliceTrade).subject, alice);
        assertEq(registry.getSettlement(bobTrade).subject, bob);
    }

    function test_registerTrade_revert_subTradeCountTooLow() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.InvalidSubTradeCount.selector, 1));
        registry.registerTrade(keccak256("trade-1"), 0, 1);
    }

    function test_registerTrade_revert_subTradeCountZero() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.InvalidSubTradeCount.selector, 0));
        registry.registerTrade(keccak256("trade-1"), 0, 0);
    }

    /// @notice More legs than the PATTERN circuit's 16 slots cannot be analysed by one proof.
    function test_registerTrade_revert_subTradeCountTooHigh() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.InvalidSubTradeCount.selector, 17));
        registry.registerTrade(keccak256("trade-1"), 0, 17);
    }

    function test_registerTrade_boundsAccepted() public {
        vm.startPrank(alice);
        bytes32 minTrade = registry.registerTrade(keccak256("trade-min"), 0, 2);
        bytes32 maxTrade = registry.registerTrade(keccak256("trade-max"), 0, 16);
        vm.stopPrank();

        assertEq(registry.getSettlement(minTrade).subTradeCount, 2);
        assertEq(registry.getSettlement(maxTrade).subTradeCount, 16);
    }

    // -------------------------------------------------------------------------
    // recordSubSettlement
    // -------------------------------------------------------------------------

    function test_recordSubSettlement_storesAndIncrements() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 3);

        bytes32 proofHash = _submitComplianceForAlice(0);

        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 0, proofHash);

        ISettlementRegistry.Settlement memory s = registry.getSettlement(tradeId);
        assertEq(s.settledCount, 1);

        ISettlementRegistry.SubSettlement[] memory subs = registry.getSubSettlements(tradeId);
        assertEq(subs.length, 1);
        assertEq(subs[0].index, 0);
        assertEq(subs[0].proofHash, proofHash);
        assertEq(subs[0].settledAt, block.timestamp);
    }

    function test_recordSubSettlement_emitsEvent() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash = _submitComplianceForAlice(0);

        vm.prank(alice);
        vm.expectEmit(true, true, true, true);
        emit ISettlementRegistry.SubSettlementRecorded(tradeId, 0, proofHash);
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    function test_recordSubSettlement_revert_notSubject() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash = _submitComplianceForAlice(0);

        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.NotTradeSubject.selector, bob, alice));
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    function test_recordSubSettlement_revert_indexOutOfBounds() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash = _submitComplianceForAlice(0);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.SubTradeIndexOutOfBounds.selector, 2, 2));
        registry.recordSubSettlement(tradeId, 2, proofHash);
    }

    function test_recordSubSettlement_revert_alreadySettled() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash1 = _submitComplianceForAlice(0);
        bytes32 proofHash2 = _submitComplianceForAlice(0);

        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proofHash1);

        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.SubTradeAlreadySettled.selector, tradeId, 0));
        registry.recordSubSettlement(tradeId, 0, proofHash2);
        vm.stopPrank();
    }

    function test_recordSubSettlement_revert_attestationNotFound() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 fakeProofHash = bytes32(uint256(0xdead));

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.AttestationNotFound.selector, fakeProofHash));
        registry.recordSubSettlement(tradeId, 0, fakeProofHash);
    }

    function test_recordSubSettlement_revert_subjectMismatch() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        // Bob submits a proof to the oracle (proof belongs to bob, not alice)
        bytes32 proofHash = _submitComplianceFor(bob, 0);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.SubjectMismatch.selector, alice, bob));
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    function test_recordSubSettlement_revert_jurisdictionMismatch() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2); // jurisdiction 0 (EU)

        // Alice submits a proof for jurisdiction 2 (UK). UK is permissive (does not
        // require signed signals), preserving the test's focus on jurisdiction-mismatch
        // detection at the SettlementRegistry boundary.
        bytes32 proofHash = _submitComplianceForAlice(2);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.JurisdictionMismatch.selector, 0, 2));
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    function test_recordSubSettlement_revert_tradeExpired() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash = _submitComplianceForAlice(0);

        vm.warp(block.timestamp + 7 days + 1);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeExpiredError.selector, tradeId));
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    function test_recordSubSettlement_revert_tradeNotFound() public {
        bytes32 tradeId = keccak256("nonexistent");
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotFound.selector, tradeId));
        registry.recordSubSettlement(tradeId, 0, bytes32(uint256(1)));
    }

    function test_recordSubSettlement_revert_tradeAlreadyFinalized() public {
        bytes32 tradeId = _setupAndFinalizeTradeForAlice();

        bytes32 proofHash = _submitComplianceForAlice(0);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyFinalized.selector, tradeId));
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    /// @notice A compliance attestation past its oracle `expiresAt` must not back a leg.
    function test_recordSubSettlement_revert_expiredAttestation() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash = _submitComplianceForAlice(0);
        uint256 attExpiresAt = oracle.getHistoricalProof(proofHash).expiresAt;

        // Still inside the 7-day trade window, one second past the attestation TTL.
        vm.warp(attExpiresAt + 1);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(ISettlementRegistry.AttestationExpired.selector, proofHash, attExpiresAt)
        );
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    /// @notice A leg backed by an attestation a guardian has since invalidated is rejected.
    function test_recordSubSettlement_revert_revokedAttestation() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash = _submitComplianceForAlice(0);
        vm.prank(owner);
        oracle.invalidateAttestation(proofHash);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.AttestationRevoked.selector, proofHash));
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    /// @notice Finalization rejects a PATTERN proof whose attestation has been invalidated.
    function test_finalizeTrade_revert_revokedPatternAttestation() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);
        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);
        vm.prank(owner);
        oracle.invalidateAttestation(patternProof);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.AttestationRevoked.selector, patternProof));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    /// @notice `expiresAt` is inclusive: an attestation is usable at exactly its expiry second.
    function test_recordSubSettlement_acceptsAttestationAtExactExpiry() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash = _submitComplianceForAlice(0);
        vm.warp(oracle.getHistoricalProof(proofHash).expiresAt);

        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 0, proofHash);
        assertEq(registry.getSettlement(tradeId).settledCount, 1);
    }

    /// @notice An unexpired attestation recorded before trade registration must not back a leg.
    function test_recordSubSettlement_revert_attestationPredatesTrade() public {
        bytes32 proofHash = _submitComplianceForAlice(0);
        uint256 attestedAt = block.timestamp;

        vm.warp(block.timestamp + 1);
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                ISettlementRegistry.AttestationPredatesTrade.selector, proofHash, attestedAt, block.timestamp
            )
        );
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    /// @notice One compliance attestation must not fill more than one leg of a trade.
    function test_recordSubSettlement_revert_sameProofOnTwoLegs() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash = _submitComplianceForAlice(0);

        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proofHash);
        vm.expectRevert(
            abi.encodeWithSelector(ISettlementRegistry.DuplicateSubSettlementProof.selector, tradeId, proofHash)
        );
        registry.recordSubSettlement(tradeId, 1, proofHash);
        vm.stopPrank();
    }

    /// @notice One compliance attestation must not back legs of two trades.
    function test_recordSubSettlement_revert_sameProofOnTwoTrades() public {
        bytes32 tradeA = keccak256("trade-a");
        bytes32 tradeB = keccak256("trade-b");
        vm.startPrank(alice);
        tradeA = registry.registerTrade(tradeA, 0, 2);
        tradeB = registry.registerTrade(tradeB, 0, 2);
        vm.stopPrank();

        bytes32 proofHash = _submitComplianceForAlice(0);

        vm.startPrank(alice);
        registry.recordSubSettlement(tradeA, 0, proofHash);
        vm.expectRevert(
            abi.encodeWithSelector(ISettlementRegistry.DuplicateSubSettlementProof.selector, tradeA, proofHash)
        );
        registry.recordSubSettlement(tradeB, 0, proofHash);
        vm.stopPrank();
    }

    /// @notice Sub-settlements MUST be one of the compliance variants.
    /// @dev Without the proof-type guard, a MEMBERSHIP proof (subject in some
    ///      registered set) satisfies `subject` + `jurisdictionId` matching and
    ///      silently substitutes for an AML compliance attestation. The registry
    ///      advertises "verified compliance attestation" semantics, so any other
    ///      proof type must be rejected at record time.
    function test_recordSubSettlement_revert_membershipProofRejected() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proofHash = _submitMembershipForAlice(0);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                ISettlementRegistry.NonComplianceProofType.selector, proofHash, ProofTypes.MEMBERSHIP
            )
        );
        registry.recordSubSettlement(tradeId, 0, proofHash);
    }

    /// @dev A PATTERN proof (anti-structuring), although issued by the same
    ///      subject/jurisdiction, attests to transaction-pattern cleanliness, not
    ///      to risk-score compliance, and is reserved for `finalizeTrade`.
    function test_recordSubSettlement_revert_patternProofRejected() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        (bytes32 patternProofHash,) = _submitPatternForAlice();

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                ISettlementRegistry.NonComplianceProofType.selector, patternProofHash, ProofTypes.PATTERN
            )
        );
        registry.recordSubSettlement(tradeId, 0, patternProofHash);
    }

    // -------------------------------------------------------------------------
    // finalizeTrade
    // -------------------------------------------------------------------------

    function test_finalizeTrade_succeeds() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        // Record two sub-settlements
        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        // Submit pattern proof bound to this trade (audit H-1)
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);

        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit ISettlementRegistry.TradeFinalized(tradeId, block.timestamp);
        registry.finalizeTrade(tradeId, patternProof, patternInputs);

        ISettlementRegistry.Settlement memory s = registry.getSettlement(tradeId);
        assertTrue(s.finalized);
    }

    function test_finalizeTrade_revert_notComplete() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        // Only record one sub-settlement
        bytes32 proof1 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternForAlice();

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotComplete.selector, tradeId, 1, 2));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    function test_finalizeTrade_revert_alreadyFinalized() public {
        bytes32 tradeId = _setupAndFinalizeTradeForAlice();

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternForAlice();

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyFinalized.selector, tradeId));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    function test_finalizeTrade_revert_patternProofZero() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.PatternProofRequired.selector, tradeId));
        registry.finalizeTrade(tradeId, bytes32(0), "");
    }

    function test_finalizeTrade_revert_patternProofNotFound() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        bytes32 fakeProof = bytes32(uint256(0xdead));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.AttestationNotFound.selector, fakeProof));
        registry.finalizeTrade(tradeId, fakeProof, "");
    }

    function test_finalizeTrade_revert_patternProofSubjectMismatch() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        // Bob submits pattern proof (wrong subject)
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternFor(bob, 1);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.SubjectMismatch.selector, alice, bob));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    function test_finalizeTrade_revert_patternProofTooOld() public {
        // Generate + submit pattern proof BEFORE registering the trade
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternForAlice();
        uint256 proofTs = block.timestamp;

        vm.warp(block.timestamp + 1); // advance time so createdAt > pattern timestamp

        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                ISettlementRegistry.PatternProofPredatesLastLeg.selector, patternProof, proofTs, block.timestamp
            )
        );
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    /// @notice Regression: a PATTERN proof dated BEFORE `registerTrade` but
    ///         submitted to the Oracle afterwards (still within MAX_PROOF_AGE)
    ///         must not finalize the trade. The Oracle attestation timestamp is
    ///         the submission block time, so only the proof's own timestamp
    ///         (public input [7]) shows it predates the trade.
    function test_finalizeTrade_revert_patternProofTimestampPredatesTrade() public {
        vm.warp(1_000_000);
        uint256 createdAt = block.timestamp;
        bytes32 tradeId = keccak256("trade-predates");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 p1 = _submitComplianceForAlice(0);
        bytes32 p2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);
        registry.recordSubSettlement(tradeId, 1, p2);
        vm.stopPrank();

        // Submitted after registration; proof generated one second before it.
        vm.warp(createdAt + 60);
        (bytes32 patternProof, bytes memory patternInputs) =
            _submitPatternFor(alice, 1, registry.computeSettlementRoot(tradeId), createdAt - 1);
        assertGe(oracle.getHistoricalProof(patternProof).timestamp, createdAt, "submitted after registration");

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                ISettlementRegistry.PatternProofPredatesLastLeg.selector, patternProof, createdAt - 1, createdAt
            )
        );
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    /// @notice Boundary: a PATTERN proof timestamp equal to the last leg's record time
    ///         (here also `createdAt`) is accepted.
    function test_finalizeTrade_patternProofTimestampAtCreatedAt() public {
        vm.warp(1_000_000);
        uint256 createdAt = block.timestamp;
        bytes32 tradeId = keccak256("trade-boundary");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 p1 = _submitComplianceForAlice(0);
        bytes32 p2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);
        registry.recordSubSettlement(tradeId, 1, p2);
        vm.stopPrank();

        vm.warp(createdAt + 60);
        (bytes32 patternProof, bytes memory patternInputs) =
            _submitPatternFor(alice, 1, registry.computeSettlementRoot(tradeId), createdAt);

        vm.prank(alice);
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
        assertTrue(registry.getSettlement(tradeId).finalized);
    }

    /// @notice A PATTERN proof dated after registration but before the last leg was
    ///         recorded must not finalize the trade, even though its settlement_root
    ///         (computable off-chain from the leg proof hashes) matches.
    function test_finalizeTrade_revert_patternProofPredatesLastLeg() public {
        vm.warp(1_000_000);
        bytes32 tradeId = keccak256("trade-early-pattern");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 p1 = _submitComplianceForAlice(0);
        bytes32 p2 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);

        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = p1;
        hashes[1] = p2;
        bytes32 root = bytes32(
            uint256(keccak256(abi.encode(uint8(2), hashes)))
                % 21888242871839275222246405745257275088548364400416034343698204186575808495617
        );
        vm.warp(block.timestamp + 10 minutes);
        uint256 patternTs = block.timestamp;
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternFor(alice, 1, root, patternTs);

        vm.warp(block.timestamp + 10 minutes);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 1, p2);
        assertEq(registry.computeSettlementRoot(tradeId), root);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                ISettlementRegistry.PatternProofPredatesLastLeg.selector, patternProof, patternTs, block.timestamp
            )
        );
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    /// @notice The PATTERN time_window must reach back to registration: a one-day window
    ///         over legs spread across two days leaves the first leg unanalysed.
    function test_finalizeTrade_revert_patternWindowTooShort() public {
        uint256 createdAt = block.timestamp;
        bytes32 tradeId = keccak256("trade-short-window");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 p1 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);
        vm.warp(block.timestamp + 2 days);
        bytes32 p2 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 1, p2);

        // _submitPatternFor uses time_window = 1 day.
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                ISettlementRegistry.PatternWindowTooShort.selector, patternProof, 1 days, block.timestamp - createdAt
            )
        );
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    /// @notice A PATTERN proof against a threshold the Oracle accepts but that is not the
    ///         one copied onto the trade must not finalize it, even after the Oracle's
    ///         jurisdiction threshold moves to the proof's value.
    function test_finalizeTrade_revert_reportingThresholdMismatch() public {
        _setJurisdictionThreshold(0, 20000);

        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-threshold"), 0, 2);
        bytes32 p1 = _submitComplianceForAlice(0);
        bytes32 p2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);
        registry.recordSubSettlement(tradeId, 1, p2);
        vm.stopPrank();
        _setJurisdictionThreshold(0, THRESHOLD);

        // _submitPatternFor uses reporting_threshold = 10000 (registered in the Oracle).
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ReportingThresholdMismatch.selector, 20000, 10000));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    /// @notice A leg invalidated after it was recorded no longer counts: finalize re-checks
    ///         every recorded leg.
    function test_finalizeTrade_revert_legInvalidatedAfterRecord() public {
        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-invalidated-leg"), 0, 2);
        bytes32 p1 = _submitComplianceForAlice(0);
        bytes32 p2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);
        registry.recordSubSettlement(tradeId, 1, p2);
        vm.stopPrank();

        vm.prank(owner);
        oracle.invalidateAttestation(p2);
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.AttestationRevoked.selector, p2));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    /// @notice Revoking the verifier version that verified the legs after they were
    ///         recorded blocks finalization. The COMPLIANCE replacement is proposed first so
    ///         its 24h timelock elapses within the pattern proof's one-day window.
    function test_finalizeTrade_revert_legVerifierVersionRevoked() public {
        AlwaysPassVerifier replacement = new AlwaysPassVerifier();
        vm.prank(owner);
        verifier.proposeVerifier(ProofTypes.COMPLIANCE, address(replacement), address(replacement).codehash);
        (, uint256 readyAt,) = verifier.getPendingVerifier(ProofTypes.COMPLIANCE);
        vm.warp(readyAt - 10 minutes);

        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-revoked-version"), 0, 2);
        bytes32 p1 = _submitComplianceForAlice(0);
        bytes32 p2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);
        registry.recordSubSettlement(tradeId, 1, p2);
        vm.stopPrank();

        vm.warp(readyAt);
        vm.startPrank(owner);
        verifier.executeVerifierUpdate(ProofTypes.COMPLIANCE);
        verifier.revokeVerifierVersion(ProofTypes.COMPLIANCE, 1);
        vm.stopPrank();
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.AttestationRevoked.selector, p1));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    function test_finalizeTrade_revert_wrongProofType() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        // Try to use a COMPLIANCE proof (not PATTERN) as the pattern proof
        bytes32 complianceProof = _submitComplianceForAlice(0);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.PatternProofRequired.selector, tradeId));
        registry.finalizeTrade(tradeId, complianceProof, "");
    }

    function test_finalizeTrade_revert_notSubject() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternForAlice();

        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.NotTradeSubject.selector, bob, alice));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    function test_finalizeTrade_revert_tradeExpired() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        vm.warp(block.timestamp + 7 days + 1);

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternForAlice();

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeExpiredError.selector, tradeId));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    // -------------------------------------------------------------------------
    // H-2: PATTERN analysis_type binding
    // -------------------------------------------------------------------------

    function test_finalizeTrade_revert_velocityAnalysisRejected() public {
        bytes32 tradeId = keccak256("trade-velocity");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        // Submit a VELOCITY (analysis_type=2) pattern proof, not STRUCTURING.
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternFor(alice, 2);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.PatternAnalysisTypeMismatch.selector, 1, 2));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    function test_finalizeTrade_revert_roundAmountAnalysisRejected() public {
        bytes32 tradeId = keccak256("trade-round");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternFor(alice, 3);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.PatternAnalysisTypeMismatch.selector, 1, 3));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    function test_finalizeTrade_revert_publicInputsMismatch() public {
        bytes32 tradeId = keccak256("trade-mismatch");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        (bytes32 patternProof,) = _submitPatternBoundTo(tradeId);

        // Tampered inputs: keep all other fields equal but change tx_set_hash
        bytes memory tamperedInputs = abi.encodePacked(
            bytes32(uint256(1)), // analysis_type
            bytes32(uint256(1)), // result
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(uint256(86400)), // time_window
            bytes32(uint256(0xbeef)), // tx_set_hash (different from original 0xabcd)
            bytes32(uint256(uint160(alice))),
            registry.computeSettlementRoot(tradeId), // settlement_root
            bytes32(block.timestamp) // timestamp
        );

        vm.prank(alice);
        vm.expectRevert(); // PatternPublicInputsMismatch with hash data
        registry.finalizeTrade(tradeId, patternProof, tamperedInputs);
    }

    // -------------------------------------------------------------------------
    // H-1: PATTERN proof must bind to the trade's sub-settlement set
    // -------------------------------------------------------------------------

    /// @notice A PATTERN proof generated against a DIFFERENT settlement set's
    ///         proofHashes cannot be used to finalize this trade.
    function test_finalizeTrade_revert_settlementRootMismatch() public {
        // Trade A: alice's bound trade
        bytes32 tradeIdA = keccak256("trade-A");
        vm.prank(alice);
        tradeIdA = registry.registerTrade(tradeIdA, 0, 2);
        bytes32 a1 = _submitComplianceForAlice(0);
        bytes32 a2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeIdA, 0, a1);
        registry.recordSubSettlement(tradeIdA, 1, a2);
        vm.stopPrank();

        // Trade B: alice's second trade with different sub-settlements
        bytes32 tradeIdB = keccak256("trade-B");
        vm.prank(alice);
        tradeIdB = registry.registerTrade(tradeIdB, 0, 2);
        bytes32 b1 = _submitComplianceForAlice(0);
        bytes32 b2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeIdB, 0, b1);
        registry.recordSubSettlement(tradeIdB, 1, b2);
        vm.stopPrank();

        // Pattern proof bound to TRADE B's settlement root
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeIdB);

        // Attempt to finalize TRADE A with TRADE B's pattern proof
        bytes32 expectedRootA = registry.computeSettlementRoot(tradeIdA);
        bytes32 actualRootB = bytes32(_slice(patternInputs, 192, 32));
        assertTrue(expectedRootA != actualRootB, "test setup: roots should differ");

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(ISettlementRegistry.SettlementRootMismatch.selector, expectedRootA, actualRootB)
        );
        registry.finalizeTrade(tradeIdA, patternProof, patternInputs);
    }

    /// @notice A standalone (unbound, settlement_root = 0) PATTERN proof cannot
    ///         be used to finalize any trade that has at least one sub-settlement.
    function test_finalizeTrade_revert_unboundPatternProofRejected() public {
        bytes32 tradeId = keccak256("trade-unbound");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);
        bytes32 p1 = _submitComplianceForAlice(0);
        bytes32 p2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);
        registry.recordSubSettlement(tradeId, 1, p2);
        vm.stopPrank();

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternForAlice(); // unbound (root = 0)
        bytes32 expectedRoot = registry.computeSettlementRoot(tradeId);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(ISettlementRegistry.SettlementRootMismatch.selector, expectedRoot, bytes32(0))
        );
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }

    /// @notice A single PATTERN proof cannot finalize two distinct trades.
    /// @dev Leg proof hashes are globally unique, so two trades never share a
    ///      `settlement_root`; the reuse flag is checked first and fires on the
    ///      second finalize regardless.
    function test_finalizeTrade_revert_patternProofReuse() public {
        bytes32 tradeA = keccak256("reuse-A");
        bytes32 tradeB = keccak256("reuse-B");
        vm.prank(alice);
        tradeA = registry.registerTrade(tradeA, 0, 2);
        vm.prank(alice);
        tradeB = registry.registerTrade(tradeB, 0, 2);

        bytes32 p1 = _submitComplianceForAlice(0);
        bytes32 p2 = _submitComplianceForAlice(0);
        bytes32 p3 = _submitComplianceForAlice(0);
        bytes32 p4 = _submitComplianceForAlice(0);

        vm.startPrank(alice);
        registry.recordSubSettlement(tradeA, 0, p1);
        registry.recordSubSettlement(tradeA, 1, p2);
        registry.recordSubSettlement(tradeB, 0, p3);
        registry.recordSubSettlement(tradeB, 1, p4);
        vm.stopPrank();

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeA);

        // Finalize tradeA first -- pattern proof is consumed.
        vm.prank(alice);
        registry.finalizeTrade(tradeA, patternProof, patternInputs);
        assertTrue(registry.isPatternProofUsed(patternProof));

        // Attempting to reuse the same pattern proof for tradeB must revert.
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.PatternProofAlreadyUsed.selector, patternProof));
        registry.finalizeTrade(tradeB, patternProof, patternInputs);
    }

    /// @dev Slice helper for byte-array indexing in tests
    function _slice(bytes memory data, uint256 start, uint256 length) internal pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length; i++) {
            out[i] = data[start + i];
        }
    }

    function test_submitCompliance_revert_pattern_invalidAnalysisType() public {
        // Oracle should reject analysis_type==99
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(99)), // analysis_type (invalid)
            bytes32(uint256(1)), // result
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(uint256(86400)), // time_window
            bytes32(uint256(0xabcd)), // tx_set_hash
            bytes32(uint256(uint160(alice))),
            bytes32(0), // settlement_root
            bytes32(block.timestamp) // timestamp
        );
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ERC8262Oracle.InvalidAnalysisType.selector, 99));
        oracle.submitCompliance(0, ProofTypes.PATTERN, proof, publicInputs, bytes32(0));
    }

    // -------------------------------------------------------------------------
    // expireTrade
    // -------------------------------------------------------------------------

    function test_expireTrade_afterExpiry() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        vm.warp(block.timestamp + 7 days + 1);

        vm.expectEmit(true, false, false, true);
        emit ISettlementRegistry.TradeExpired(tradeId, block.timestamp);
        registry.expireTrade(tradeId);

        ISettlementRegistry.Settlement memory s = registry.getSettlement(tradeId);
        assertFalse(s.finalized, "expired trade must not report finalized");
        assertTrue(s.expired);
    }

    function test_expireTrade_permissionless() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        vm.warp(block.timestamp + 7 days + 1);

        // Bob (not the subject) can expire it
        vm.prank(bob);
        registry.expireTrade(tradeId);

        ISettlementRegistry.Settlement memory s = registry.getSettlement(tradeId);
        assertFalse(s.finalized);
        assertTrue(s.expired);
    }

    /// @notice An expired trade is terminal: no further legs, finalization, or re-expiry.
    function test_expireTrade_blocksFurtherTransitions() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        vm.warp(block.timestamp + 7 days + 1);
        registry.expireTrade(tradeId);

        bytes32 proofHash = _submitComplianceForAlice(0);
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternForAlice();

        vm.startPrank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeExpiredError.selector, tradeId));
        registry.recordSubSettlement(tradeId, 0, proofHash);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeExpiredError.selector, tradeId));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
        vm.stopPrank();

        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeExpiredError.selector, tradeId));
        registry.expireTrade(tradeId);
    }

    function test_expireTrade_revert_beforeExpiry() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotExpired.selector, tradeId));
        registry.expireTrade(tradeId);
    }

    function test_expireTrade_revert_atExactExpiry() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        vm.warp(block.timestamp + 7 days); // exactly at expiry, not past

        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotExpired.selector, tradeId));
        registry.expireTrade(tradeId);
    }

    function test_expireTrade_revert_alreadyFinalized() public {
        bytes32 tradeId = _setupAndFinalizeTradeForAlice();

        vm.warp(block.timestamp + 7 days + 1);

        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyFinalized.selector, tradeId));
        registry.expireTrade(tradeId);
    }

    function test_expireTrade_revert_tradeNotFound() public {
        bytes32 tradeId = keccak256("nonexistent");
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotFound.selector, tradeId));
        registry.expireTrade(tradeId);
    }

    // -------------------------------------------------------------------------
    // abandonTrade (XIP-1 L7)
    // -------------------------------------------------------------------------

    /// @dev Registers a 2-leg trade for alice and records both legs.
    function _registerTwoLegTrade(bytes32 tradeRef) internal returns (bytes32 tradeId, bytes32 p1, bytes32 p2) {
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeRef, 0, 2);
        p1 = _submitComplianceForAlice(0);
        p2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);
        registry.recordSubSettlement(tradeId, 1, p2);
        vm.stopPrank();
    }

    /// @notice A revoked leg blocks finalize; the subject abandons without a proof, and the
    ///         trade is resolved: abandoned, never finalized, and never marked lapsed.
    function test_abandonTrade_revokedLeg_closesUnflagged() public {
        (bytes32 tradeId,, bytes32 p2) = _registerTwoLegTrade(keccak256("trade-abandon-revoked"));
        vm.prank(owner);
        oracle.invalidateAttestation(p2);

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.AttestationRevoked.selector, p2));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);

        vm.expectEmit(true, false, false, true);
        emit ISettlementRegistry.TradeAbandonedUnprovable(tradeId, 2, 1);
        vm.prank(alice);
        registry.abandonTrade(tradeId, bytes32(0), "");

        ISettlementRegistry.Settlement memory s = registry.getSettlement(tradeId);
        assertTrue(s.abandoned);
        assertFalse(s.finalized, "abandoned trade must not report finalized");
        assertFalse(s.expired);
        assertFalse(registry.isPatternProofUsed(patternProof), "proof-less abandon consumes no proof");

        // Terminal: nothing can later mark it lapsed, finalize it or re-abandon it.
        vm.warp(block.timestamp + 7 days + 1);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyAbandoned.selector, tradeId));
        registry.expireTrade(tradeId);
        vm.startPrank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyAbandoned.selector, tradeId));
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyAbandoned.selector, tradeId));
        registry.abandonTrade(tradeId, bytes32(0), "");
        vm.stopPrank();
        assertFalse(registry.getSettlement(tradeId).expired);
    }

    /// @notice A part-paid trade whose only recorded leg is revoked can be abandoned after
    ///         `expiresAt`; the proof arguments are ignored.
    function test_abandonTrade_partialTrade_afterExpiry() public {
        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-abandon-partial"), 0, 3);
        bytes32 p1 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 1, p1);

        vm.prank(owner);
        oracle.invalidateAttestation(p1);
        vm.warp(block.timestamp + 7 days + 1);

        vm.expectEmit(true, false, false, true);
        emit ISettlementRegistry.TradeAbandonedUnprovable(tradeId, 1, 1);
        vm.prank(alice);
        registry.abandonTrade(tradeId, keccak256("ignored"), hex"01");
        assertTrue(registry.getSettlement(tradeId).abandoned);
    }

    function test_recordSubSettlement_revert_tradeAbandoned() public {
        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-abandon-record"), 0, 3);
        bytes32 p1 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 0, p1);
        vm.prank(owner);
        oracle.invalidateAttestation(p1);
        vm.prank(alice);
        registry.abandonTrade(tradeId, bytes32(0), "");

        bytes32 p2 = _submitComplianceForAlice(0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyAbandoned.selector, tradeId));
        registry.recordSubSettlement(tradeId, 1, p2);
    }

    /// @notice Without an L7 cause there is nothing to recover from: abandon is refused,
    ///         with or without recorded legs and whatever proof arguments are passed.
    function test_abandonTrade_revert_closingNotBlocked() public {
        (bytes32 tradeId,,) = _registerTwoLegTrade(keccak256("trade-abandon-clean"));
        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);
        assertEq(registry.unprovableCause(tradeId), 0);

        vm.startPrank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingNotBlocked.selector, tradeId));
        registry.abandonTrade(tradeId, bytes32(0), "");
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingNotBlocked.selector, tradeId));
        registry.abandonTrade(tradeId, patternProof, patternInputs);

        bytes32 emptyTrade = registry.registerTrade(keccak256("trade-abandon-empty"), 0, 2);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingNotBlocked.selector, emptyTrade));
        registry.abandonTrade(emptyTrade, bytes32(0), "");
        vm.stopPrank();

        assertFalse(registry.getSettlement(tradeId).abandoned);
    }

    /// @notice Review M-1: once a revoked leg opens the proof-less abandon, the subject cannot
    ///         keep paying legs that no PATTERN analysis will ever see.
    function test_recordSubSettlement_revert_afterRevokedLeg() public {
        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-revoked-then-legs"), 0, 16);
        bytes32 p0 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 0, p0);
        vm.prank(owner);
        oracle.invalidateAttestation(p0);

        vm.warp(block.timestamp + 1 hours);
        bytes32 p1 = _submitComplianceForAlice(0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeUnprovable.selector, tradeId, 1));
        registry.recordSubSettlement(tradeId, 1, p1);

        // The refused leg stays free for another trade, and the abandon reports one unanalysed leg.
        assertEq(registry.legProofTrade(p1), bytes32(0));
        vm.expectEmit(true, false, false, true);
        emit ISettlementRegistry.TradeAbandonedUnprovable(tradeId, 1, 1);
        vm.prank(alice);
        registry.abandonTrade(tradeId, bytes32(0), "");
    }

    /// @notice The leg scan skips unrecorded slots: a revoked leg recorded at the last index,
    ///         after empty ones, still blocks further legs.
    function test_recordSubSettlement_revert_revokedLegAfterGap() public {
        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-gap"), 0, 4);
        bytes32 p3 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 3, p3);
        bytes32 p1 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 1, p1);
        vm.prank(owner);
        oracle.invalidateAttestation(p3);

        bytes32 p0 = _submitComplianceForAlice(0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeUnprovable.selector, tradeId, 1));
        registry.recordSubSettlement(tradeId, 0, p0);
    }

    /// @notice Review M-2, L7 cause 2: governance revokes the threshold copied onto an open
    ///         trade, so every closing PATTERN proof fails Oracle validation; the trade abandons
    ///         without a proof and takes no more legs.
    function test_abandonTrade_thresholdRevokedMidTrade() public {
        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-threshold-revoked"), 0, 3);
        bytes32 p0 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 0, p0);

        vm.prank(owner);
        oracle.revokeReportingThreshold(bytes32(uint256(THRESHOLD)));
        assertEq(registry.unprovableCause(tradeId), 2);

        bytes32 p1 = _submitComplianceForAlice(0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeUnprovable.selector, tradeId, 2));
        registry.recordSubSettlement(tradeId, 1, p1);

        // Cause 2 can lift (re-registration), so it opens the abandon only once the trade is
        // marked blocked and its original deadline has passed.
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingBlockedTransiently.selector, tradeId, 2));
        registry.abandonTrade(tradeId, bytes32(0), "");
        _markAndPassDeadline(tradeId, 2);

        vm.expectEmit(true, false, false, true);
        emit ISettlementRegistry.TradeAbandonedUnprovable(tradeId, 1, 2);
        vm.prank(alice);
        registry.abandonTrade(tradeId, bytes32(0), "");
        assertTrue(registry.getSettlement(tradeId).abandoned);
    }

    /// @dev `markBlocked` (by a third party) while a cause holds, then warp just past the
    ///      original deadline.
    function _markAndPassDeadline(bytes32 tradeId, uint8 cause) internal {
        ISettlementRegistry.Settlement memory s = registry.getSettlement(tradeId);
        vm.expectEmit(true, false, false, true);
        emit ISettlementRegistry.TradeMarkedBlocked(tradeId, cause, s.expiresAt + 7 days);
        vm.prank(bob);
        registry.markBlocked(tradeId);
        assertEq(registry.getSettlement(tradeId).expiresAt, s.createdAt + 14 days);
        vm.warp(s.createdAt + 7 days + 1);
    }

    /// @notice Re-registering the revoked threshold lifts cause 2: abandon is refused again.
    function test_abandonTrade_thresholdRestored_closingNotBlocked() public {
        (bytes32 tradeId,,) = _registerTwoLegTrade(keccak256("trade-threshold-restored"));
        vm.startPrank(owner);
        oracle.revokeReportingThreshold(bytes32(uint256(THRESHOLD)));
        oracle.registerReportingThreshold(0, bytes32(uint256(THRESHOLD)));
        vm.stopPrank();

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingNotBlocked.selector, tradeId));
        registry.abandonTrade(tradeId, bytes32(0), "");
    }

    /// @notice Review M-2, L7 cause 3: each way the Oracle refuses PATTERN submissions opens
    ///         the proof-less abandon, and lifting it closes it again.
    function test_unprovableCause_patternRefused() public {
        (bytes32 tradeId,,) = _registerTwoLegTrade(keccak256("trade-pattern-refused"));
        vm.startPrank(owner);

        oracle.pauseProofType(ProofTypes.PATTERN);
        assertEq(registry.unprovableCause(tradeId), 3, "Oracle PATTERN pause");
        oracle.unpauseProofType(ProofTypes.PATTERN);

        oracle.pause();
        assertEq(registry.unprovableCause(tradeId), 3, "Oracle global pause");
        oracle.unpause();

        verifier.pauseProofType(ProofTypes.PATTERN);
        assertEq(registry.unprovableCause(tradeId), 3, "router PATTERN pause");
        verifier.unpauseProofType(ProofTypes.PATTERN);

        verifier.pause();
        assertEq(registry.unprovableCause(tradeId), 3, "router global pause");
        verifier.unpause();

        vm.stopPrank();
        assertEq(registry.unprovableCause(tradeId), 0);
    }

    /// @notice L7 cause 3 with no PATTERN verifier ever set on the router.
    function test_unprovableCause_noPatternVerifier() public {
        ERC8262Verifier bare = new ERC8262Verifier(owner);
        ERC8262Oracle bareOracle = new ERC8262Oracle(address(bare), owner, INITIAL_CONFIG, _defaultProviders());
        vm.prank(owner);
        bareOracle.registerReportingThreshold(0, bytes32(uint256(THRESHOLD)));
        SettlementRegistry bareRegistry = new SettlementRegistry(address(bareOracle));

        vm.prank(alice);
        bytes32 tradeId = bareRegistry.registerTrade(keccak256("trade-no-verifier"), 0, 2);
        assertEq(bareRegistry.unprovableCause(tradeId), 3);
    }

    function test_abandonTrade_patternPaused_blocksLegsAndAbandons() public {
        vm.prank(alice);
        bytes32 tradeId = registry.registerTrade(keccak256("trade-pattern-paused"), 0, 2);
        bytes32 p0 = _submitComplianceForAlice(0);
        vm.prank(alice);
        registry.recordSubSettlement(tradeId, 0, p0);

        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.PATTERN);
        bytes32 p1 = _submitComplianceForAlice(0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeUnprovable.selector, tradeId, 3));
        registry.recordSubSettlement(tradeId, 1, p1);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingBlockedTransiently.selector, tradeId, 3));
        registry.abandonTrade(tradeId, bytes32(0), "");
        _markAndPassDeadline(tradeId, 3);

        vm.expectEmit(true, false, false, true);
        emit ISettlementRegistry.TradeAbandonedUnprovable(tradeId, 1, 3);
        vm.prank(alice);
        registry.abandonTrade(tradeId, bytes32(0), "");
    }

    /// @notice Re-review N-1: a one-block PATTERN pause must not let the subject abandon a fully
    ///         recorded trade that can still be finalized. After the unpause it finalizes.
    function test_abandonTrade_transientPause_refused() public {
        (bytes32 tradeId,,) = _registerTwoLegTrade(keccak256("trade-transient-pause"));
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.PATTERN);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingBlockedTransiently.selector, tradeId, 3));
        registry.abandonTrade(tradeId, bytes32(0), "");
        vm.prank(owner);
        oracle.unpauseProofType(ProofTypes.PATTERN);

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);
        vm.prank(alice);
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
        assertTrue(registry.getSettlement(tradeId).finalized);
    }

    /// @notice Re-review N-1: a revoke-first threshold rotation (revoke, then re-register the
    ///         same value) gives no abandon, even when marked, before the original deadline.
    function test_abandonTrade_rotationWindow_refused() public {
        (bytes32 tradeId,,) = _registerTwoLegTrade(keccak256("trade-rotation-window"));
        vm.prank(owner);
        oracle.revokeReportingThreshold(bytes32(uint256(THRESHOLD)));
        vm.prank(alice);
        registry.markBlocked(tradeId);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingBlockedTransiently.selector, tradeId, 2));
        registry.abandonTrade(tradeId, bytes32(0), "");
        vm.prank(owner);
        oracle.registerReportingThreshold(0, bytes32(uint256(THRESHOLD)));
        vm.warp(block.timestamp + 7 days + 1);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingNotBlocked.selector, tradeId));
        registry.abandonTrade(tradeId, bytes32(0), "");
    }

    /// @notice Causes 2 and 3 open the abandon only up to the extended `expiresAt`.
    function test_abandonTrade_transientCause_closesAtExtendedExpiry() public {
        (bytes32 tradeId,,) = _registerTwoLegTrade(keccak256("trade-extension-ends"));
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.PATTERN);
        _markAndPassDeadline(tradeId, 3);
        vm.warp(registry.getSettlement(tradeId).expiresAt + 1);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingBlockedTransiently.selector, tradeId, 3));
        registry.abandonTrade(tradeId, bytes32(0), "");
        registry.expireTrade(tradeId);
    }

    /// @notice A pause no one marked gives no abandon after the deadline either.
    function test_abandonTrade_transientCause_unmarked_refused() public {
        (bytes32 tradeId,,) = _registerTwoLegTrade(keccak256("trade-unmarked"));
        vm.warp(block.timestamp + 7 days + 1);
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.PATTERN);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingBlockedTransiently.selector, tradeId, 3));
        registry.abandonTrade(tradeId, bytes32(0), "");
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeExpiredError.selector, tradeId));
        registry.markBlocked(tradeId);
    }

    function test_markBlocked_reverts() public {
        (bytes32 tradeId,,) = _registerTwoLegTrade(keccak256("trade-mark"));
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.ClosingNotBlocked.selector, tradeId));
        registry.markBlocked(tradeId);
        bytes32 missing = keccak256("nonexistent");
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotFound.selector, missing));
        registry.markBlocked(missing);

        vm.prank(owner);
        oracle.pause();
        registry.markBlocked(tradeId);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyMarked.selector, tradeId));
        registry.markBlocked(tradeId);

        bytes32 done = _setupAndFinalizeTradeForAlice2();
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyFinalized.selector, done));
        registry.markBlocked(done);
    }

    function _setupAndFinalizeTradeForAlice2() internal returns (bytes32 tradeId) {
        vm.prank(owner);
        oracle.unpause();
        tradeId = _setupAndFinalizeTradeForAlice();
        vm.prank(owner);
        oracle.pause();
    }

    /// @notice The `resolveVerifier` try/catch cannot be starved into a false cause 3: no caller
    ///         gas limit lets `markBlocked` extend (and arm) a trade nothing blocks.
    function test_markBlocked_tryCatchGasGrief() public {
        (bytes32 tradeId,,) = _registerTwoLegTrade(keccak256("trade-mark-gas"));
        uint256 expiresAt = registry.getSettlement(tradeId).expiresAt;
        for (uint256 g = 8_000; g < 120_000; g += 97) {
            (bool ok,) = address(registry).call{gas: g}(abi.encodeCall(registry.markBlocked, (tradeId)));
            assertFalse(ok);
        }
        assertEq(registry.getSettlement(tradeId).expiresAt, expiresAt);
    }

    function test_markBlocked_revert_abandoned() public {
        (bytes32 tradeId, bytes32 p1,) = _registerTwoLegTrade(keccak256("trade-mark-abandoned"));
        vm.prank(owner);
        oracle.invalidateAttestation(p1);
        vm.prank(alice);
        registry.abandonTrade(tradeId, bytes32(0), "");
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyAbandoned.selector, tradeId));
        registry.markBlocked(tradeId);
    }

    /// @notice The lowest cause that holds is reported.
    function test_unprovableCause_lowestWins() public {
        (bytes32 tradeId, bytes32 p1,) = _registerTwoLegTrade(keccak256("trade-causes"));
        vm.startPrank(owner);
        oracle.pauseProofType(ProofTypes.PATTERN);
        oracle.revokeReportingThreshold(bytes32(uint256(THRESHOLD)));
        assertEq(registry.unprovableCause(tradeId), 2);
        oracle.invalidateAttestation(p1);
        assertEq(registry.unprovableCause(tradeId), 1);
        vm.stopPrank();
    }

    function test_unprovableCause_revert_tradeNotFound() public {
        bytes32 tradeId = keccak256("nonexistent");
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotFound.selector, tradeId));
        registry.unprovableCause(tradeId);
    }

    /// @notice XIP-1 G1: the leg-reuse map is readable, so clients can pre-check a proof.
    function test_legProofTrade_view() public {
        (bytes32 tradeId, bytes32 p1, bytes32 p2) = _registerTwoLegTrade(keccak256("trade-leg-view"));
        assertEq(registry.legProofTrade(p1), tradeId);
        assertEq(registry.legProofTrade(p2), tradeId);
        assertEq(registry.legProofTrade(keccak256("unused")), bytes32(0));
    }

    function test_abandonTrade_revert_notSubject() public {
        (bytes32 tradeId,, bytes32 p2) = _registerTwoLegTrade(keccak256("trade-abandon-bob"));
        vm.prank(owner);
        oracle.invalidateAttestation(p2);

        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.NotTradeSubject.selector, bob, alice));
        registry.abandonTrade(tradeId, bytes32(0), "");
    }

    function test_abandonTrade_revert_tradeNotFound() public {
        bytes32 tradeId = keccak256("nonexistent");
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotFound.selector, tradeId));
        registry.abandonTrade(tradeId, bytes32(0), "");
    }

    /// @notice A finalized trade stays finalized even if a leg is revoked afterwards.
    function test_abandonTrade_revert_alreadyFinalized() public {
        bytes32 tradeId = _setupAndFinalizeTradeForAlice();
        bytes32 leg = registry.getSubSettlements(tradeId)[0].proofHash;
        vm.prank(owner);
        oracle.invalidateAttestation(leg);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyFinalized.selector, tradeId));
        registry.abandonTrade(tradeId, bytes32(0), "");
    }

    /// @notice Review H-1: `expireTrade` is permissionless, so a third party calling it first
    ///         must not take the proof-less abandon away from the subject (XIP-1 L2, L4).
    function test_abandonTrade_afterExpireTrade_byThirdParty() public {
        (bytes32 tradeId,, bytes32 p2) = _registerTwoLegTrade(keccak256("trade-abandon-expired"));
        vm.prank(owner);
        oracle.invalidateAttestation(p2);
        vm.warp(block.timestamp + 7 days + 1);
        vm.prank(bob);
        registry.expireTrade(tradeId);

        vm.expectEmit(true, false, false, true);
        emit ISettlementRegistry.TradeAbandonedUnprovable(tradeId, 2, 1);
        vm.prank(alice);
        registry.abandonTrade(tradeId, bytes32(0), "");

        ISettlementRegistry.Settlement memory s = registry.getSettlement(tradeId);
        assertTrue(s.expired);
        assertTrue(s.abandoned);
        assertFalse(s.finalized);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeAlreadyAbandoned.selector, tradeId));
        registry.abandonTrade(tradeId, bytes32(0), "");
    }

    // -------------------------------------------------------------------------
    // getSettlement
    // -------------------------------------------------------------------------

    function test_getSettlement_returnsCorrectData() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 1, 5);

        ISettlementRegistry.Settlement memory s = registry.getSettlement(tradeId);
        assertEq(s.tradeId, tradeId);
        assertEq(s.subject, alice);
        assertEq(s.jurisdictionId, 1);
        assertEq(s.subTradeCount, 5);
        assertEq(s.settledCount, 0);
    }

    function test_getSettlement_revert_notFound() public {
        bytes32 tradeId = keccak256("nonexistent");
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotFound.selector, tradeId));
        registry.getSettlement(tradeId);
    }

    // -------------------------------------------------------------------------
    // getSubSettlements
    // -------------------------------------------------------------------------

    function test_getSubSettlements_returnsAllRecorded() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 3);

        bytes32 proof0 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);

        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof0);
        registry.recordSubSettlement(tradeId, 2, proof2);
        vm.stopPrank();

        ISettlementRegistry.SubSettlement[] memory subs = registry.getSubSettlements(tradeId);
        assertEq(subs.length, 2);
        assertEq(subs[0].index, 0);
        assertEq(subs[0].proofHash, proof0);
        assertEq(subs[1].index, 2);
        assertEq(subs[1].proofHash, proof2);
    }

    function test_getSubSettlements_emptyWhenNoneRecorded() public {
        bytes32 tradeId = keccak256("trade-1");
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        ISettlementRegistry.SubSettlement[] memory subs = registry.getSubSettlements(tradeId);
        assertEq(subs.length, 0);
    }

    function test_getSubSettlements_revert_notFound() public {
        bytes32 tradeId = keccak256("nonexistent");
        vm.expectRevert(abi.encodeWithSelector(ISettlementRegistry.TradeNotFound.selector, tradeId));
        registry.getSubSettlements(tradeId);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    uint256 internal _proofNonce;

    function _uniqueProof() internal returns (bytes memory) {
        _proofNonce++;
        bytes memory proof = new bytes(2144);
        bytes32 nonceBytes = bytes32(_proofNonce);
        for (uint256 i; i < 32; i++) {
            proof[i] = nonceBytes[i];
        }
        return proof;
    }

    /// @dev Submit a compliance proof to the oracle as alice, return the proofHash
    function _submitComplianceForAlice(uint8 jurisdictionId) internal returns (bytes32 proofHash) {
        return _submitComplianceFor(alice, jurisdictionId);
    }

    /// @dev Submit a compliance proof to the oracle as `who`, return the proofHash
    function _submitComplianceFor(address who, uint8 jurisdictionId) internal returns (bytes32 proofHash) {
        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = abi.encodePacked(
            bytes32(uint256(jurisdictionId)),
            DEFAULT_PROVIDER_SET_HASH,
            INITIAL_CONFIG,
            bytes32(block.timestamp),
            bytes32(uint256(1)),
            bytes32(uint256(uint160(who)))
        );
        vm.prank(who);
        oracle.submitCompliance(jurisdictionId, ProofTypes.COMPLIANCE, proof, publicInputs, DEFAULT_PROVIDER_SET_HASH);
        proofHash = oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);
    }

    /// @dev Submit a STRUCTURING pattern proof to the oracle as alice with
    ///      settlement_root = 0 (no downstream binding). Suitable for tests that
    ///      check reverts firing before the binding check.
    function _submitPatternForAlice() internal returns (bytes32 proofHash, bytes memory publicInputs) {
        return _submitPatternFor(alice, 1, bytes32(0));
    }

    /// @dev Submit a MEMBERSHIP proof to the oracle as alice under `jurisdictionId`.
    ///      Used by the proof-type-guard regression tests to confirm `recordSubSettlement`
    ///      rejects non-compliance variants even when subject + jurisdiction match.
    function _submitMembershipForAlice(uint8 jurisdictionId) internal returns (bytes32 proofHash) {
        bytes32 merkleRoot =
            bytes32(uint256(keccak256(abi.encodePacked("test-merkle-root-", _proofNonce))) % FR_MODULUS);
        vm.prank(owner);
        oracle.registerMerkleRoot(ProofTypes.MEMBERSHIP, merkleRoot);

        bytes memory proof = _uniqueProof();
        bytes memory publicInputs = abi.encodePacked(
            merkleRoot, // merkle_root
            bytes32(uint256(0xabcd)), // set_id
            bytes32(block.timestamp), // timestamp
            bytes32(uint256(1)), // is_member
            bytes32(uint256(uint160(alice))) // submitter
        );
        vm.prank(alice);
        oracle.submitCompliance(jurisdictionId, ProofTypes.MEMBERSHIP, proof, publicInputs, bytes32(0));
        proofHash = oracle.computeProofHash(proof, ProofTypes.MEMBERSHIP);
    }

    /// @dev Submit a pattern proof to the oracle as `who` with `settlement_root = 0`.
    function _submitPatternFor(address who, uint256 analysisType)
        internal
        returns (bytes32 proofHash, bytes memory publicInputs)
    {
        return _submitPatternFor(who, analysisType, bytes32(0));
    }

    /// @dev Submit a pattern proof to the oracle as `who`, return the proofHash + inputs.
    ///      `analysisType` controls the pattern analysis (1=structuring, 2=velocity, 3=round-amounts).
    ///      `settlementRoot` is the audit H-1 binding -- pass `registry.computeSettlementRoot(tradeId)`
    ///      to bind, or `bytes32(0)` for unbound / negative tests. Proof timestamp = block.timestamp.
    function _submitPatternFor(address who, uint256 analysisType, bytes32 settlementRoot)
        internal
        returns (bytes32 proofHash, bytes memory publicInputs)
    {
        return _submitPatternFor(who, analysisType, settlementRoot, block.timestamp);
    }

    /// @dev As above, with an explicit `proofTs` for public input [7] (timestamp).
    ///      Must satisfy the Oracle's freshness bound (<= now, >= now - MAX_PROOF_AGE).
    function _submitPatternFor(address who, uint256 analysisType, bytes32 settlementRoot, uint256 proofTs)
        internal
        returns (bytes32 proofHash, bytes memory publicInputs)
    {
        bytes memory proof = _uniqueProof();
        publicInputs = abi.encodePacked(
            bytes32(analysisType), // analysis_type
            bytes32(uint256(1)), // result
            bytes32(uint256(10000)), // reporting_threshold
            bytes32(uint256(86400)), // time_window
            bytes32(uint256(0xabcd)), // tx_set_hash
            bytes32(uint256(uint160(who))), // submitter
            settlementRoot, // audit H-1 binding (0 for standalone)
            bytes32(proofTs) // timestamp
        );
        vm.prank(who);
        oracle.submitCompliance(0, ProofTypes.PATTERN, proof, publicInputs, bytes32(0));
        proofHash = oracle.computeProofHash(proof, ProofTypes.PATTERN);
    }

    /// @dev Submit a STRUCTURING pattern proof bound to `tradeId`'s sub-settlements.
    ///      The trade must already have all sub-settlements recorded.
    function _submitPatternBoundTo(bytes32 tradeId) internal returns (bytes32 proofHash, bytes memory publicInputs) {
        return _submitPatternFor(alice, 1, registry.computeSettlementRoot(tradeId));
    }

    /// @dev Full helper: register trade with 2 sub-trades, settle both, finalize
    function _setupAndFinalizeTradeForAlice() internal returns (bytes32 tradeId) {
        tradeId = keccak256(abi.encodePacked("finalized-trade-", _proofNonce));
        vm.prank(alice);
        tradeId = registry.registerTrade(tradeId, 0, 2);

        bytes32 proof1 = _submitComplianceForAlice(0);
        bytes32 proof2 = _submitComplianceForAlice(0);
        vm.startPrank(alice);
        registry.recordSubSettlement(tradeId, 0, proof1);
        registry.recordSubSettlement(tradeId, 1, proof2);
        vm.stopPrank();

        (bytes32 patternProof, bytes memory patternInputs) = _submitPatternBoundTo(tradeId);

        vm.prank(alice);
        registry.finalizeTrade(tradeId, patternProof, patternInputs);
    }
}
