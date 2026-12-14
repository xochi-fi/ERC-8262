// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SettlementRegistry} from "../../src/SettlementRegistry.sol";
import {ISettlementRegistry} from "../../src/interfaces/ISettlementRegistry.sol";
import {ERC8262Oracle} from "../../src/ERC8262Oracle.sol";
import {ERC8262Verifier} from "../../src/ERC8262Verifier.sol";
import {IUltraVerifier} from "../../src/interfaces/IUltraVerifier.sol";
import {ProofTypes} from "../../src/libraries/ProofTypes.sol";

contract ResearchPassVerifier is IUltraVerifier {
    function verify(bytes calldata, bytes32[] calldata) external pure returns (bool) {
        return true;
    }
}

/// @title Anti-structuring research harness (XIP-1 remediation)
/// @notice Each `test_attack_*` passes only when the attack is REFUSED: the attacker
///         does not reach the state they want. Each `test_honest_*` is a legitimate
///         flow that MUST keep working; any honest failure zeroes the metric
///         (scripts/research/attack-metric.sh).
/// @dev Rules for experiments:
///      - The attack goal and its success condition are fixed. Call shapes, setup and
///        helpers MAY change when a design changes the API (for example a jurisdiction
///        threshold registration step, or per-sender trade keys).
///      - Honest flows MAY gain steps the design requires (for example registering a
///        commitment up front), but MUST still end finalized.
///      - Jurisdiction 0's reporting threshold is 10000. 999999 is jurisdiction 1's:
///        registered in the Oracle, but not jurisdiction 0's.
///      - Each attack asserts the revert selector, so a broken setup cannot read as
///        "refused".
///      - Only attacks the merged design refuses live here, since every test runs in CI.
///        Lifecycle attacks join with ERC-8262#39: abandonAndRepeat,
///        abandonWithoutExpireCall and abandonPartialAndRepeat (research/registry-hardening).
contract StructuringAttacks is Test {
    SettlementRegistry internal registry;
    ERC8262Oracle internal oracle;
    ERC8262Verifier internal verifier;

    address internal owner = makeAddr("owner");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    /// @dev Public inputs must be canonical BN254 scalars (< r) to submit.
    bytes32 internal constant INITIAL_CONFIG = bytes32(
        uint256(keccak256("initial-config"))
            % 21888242871839275222246405745257275088548364400416034343698204186575808495617
    );
    bytes32 internal constant DEFAULT_PROVIDER_SET_HASH = bytes32(uint256(0xaabb));
    uint256 internal constant J0_THRESHOLD = 10000;
    uint256 internal constant FOREIGN_THRESHOLD = 999999;
    uint256 internal constant STRUCTURING = 1;
    uint256 internal constant VELOCITY = 2;

    uint256 internal _nonce;

    function setUp() public {
        verifier = new ERC8262Verifier(owner);
        uint256[] memory providers = new uint256[](1);
        providers[0] = 1;
        oracle = new ERC8262Oracle(address(verifier), owner, INITIAL_CONFIG, providers);
        ResearchPassVerifier stub = new ResearchPassVerifier();
        vm.startPrank(owner);
        for (uint8 i = ProofTypes.COMPLIANCE; i <= ProofTypes.NON_MEMBERSHIP; i++) {
            verifier.setVerifierInitial(i, address(stub));
        }
        oracle.registerProviderSetHash(INITIAL_CONFIG, DEFAULT_PROVIDER_SET_HASH);
        oracle.registerReportingThreshold(0, bytes32(J0_THRESHOLD));
        oracle.registerReportingThreshold(1, bytes32(FOREIGN_THRESHOLD));
        vm.stopPrank();
        registry = new SettlementRegistry(address(oracle));
        vm.warp(1_800_000_000);
    }

    // ---------------------------------------------------------------------
    // Honest flows (must keep working)
    // ---------------------------------------------------------------------

    function test_honest_twoLegs() public {
        bytes32 t = _tradeId("honest-2");
        t = _register(alice, t, 2);
        _recordLegs(alice, t, 2, 0);
        _finalize(alice, t, J0_THRESHOLD, 1 days, block.timestamp);
        assertTrue(_finalized(t));
    }

    function test_honest_sixteenLegs() public {
        bytes32 t = _tradeId("honest-16");
        t = _register(alice, t, 16);
        _recordLegs(alice, t, 16, 0);
        _finalize(alice, t, J0_THRESHOLD, 1 days, block.timestamp);
        assertTrue(_finalized(t));
    }

    /// Legs spread over two days; the pattern proof is made after the last leg and its
    /// window covers every leg.
    function test_honest_legsOverTwoDays() public {
        bytes32 t = _tradeId("honest-spread");
        uint256 start = block.timestamp;
        t = _register(alice, t, 3);
        _recordLegs(alice, t, 3, 1 days);
        _finalize(alice, t, J0_THRESHOLD, block.timestamp - start + 1 hours, block.timestamp);
        assertTrue(_finalized(t));
    }

    /// A user who finalized one split can open another.
    function test_honest_secondTradeAfterFinalized() public {
        bytes32 t1 = _tradeId("honest-a");
        t1 = _register(alice, t1, 2);
        _recordLegs(alice, t1, 2, 0);
        _finalize(alice, t1, J0_THRESHOLD, 1 days, block.timestamp);
        bytes32 t2 = _tradeId("honest-b");
        t2 = _register(alice, t2, 2);
        _recordLegs(alice, t2, 2, 0);
        _finalize(alice, t2, J0_THRESHOLD, 1 days, block.timestamp);
        assertTrue(_finalized(t2));
    }

    /// A settlement with more legs than one pattern proof can analyse (17) is registered
    /// as two trades (15 + 2), each finalized by its own pattern proof.
    function test_honest_seventeenLegsAsTwoTrades() public {
        bytes32 t1 = _register(alice, _tradeId("honest-17a"), 15);
        bytes32 t2 = _register(alice, _tradeId("honest-17b"), 2);
        _recordLegs(alice, t1, 15, 0);
        _finalize(alice, t1, J0_THRESHOLD, 1 days, block.timestamp);
        _recordLegs(alice, t2, 2, 0);
        _finalize(alice, t2, J0_THRESHOLD, 1 days, block.timestamp);
        assertTrue(_finalized(t1) && _finalized(t2));
    }

    /// A leg genuinely fails: the trade expires with one of three legs recorded, and the
    /// user settles the remainder as a new split.
    function test_honest_recoverAfterLegFailure() public {
        bytes32 failed = _register(alice, _tradeId("honest-failed"), 3);
        _recordLegs(alice, failed, 1, 0);
        vm.warp(block.timestamp + 7 days + 1);
        registry.expireTrade(failed);
        bytes32 retry = _register(alice, _tradeId("honest-retry"), 2);
        _recordLegs(alice, retry, 2, 0);
        _finalize(alice, retry, J0_THRESHOLD, 1 days, block.timestamp);
        assertTrue(_finalized(retry));
    }

    /// Two splits open at once, legs interleaved, both finalized.
    function test_honest_concurrentTrades() public {
        bytes32 a = _register(alice, _tradeId("honest-conc-a"), 2);
        bytes32 b = _register(alice, _tradeId("honest-conc-b"), 2);
        vm.warp(block.timestamp + 1 minutes);
        for (uint8 i; i < 2; i++) {
            bytes32 legA = _submitCompliance(alice, 0);
            bytes32 legB = _submitCompliance(alice, 0);
            vm.startPrank(alice);
            registry.recordSubSettlement(a, i, legA);
            registry.recordSubSettlement(b, i, legB);
            vm.stopPrank();
        }
        _finalize(alice, a, J0_THRESHOLD, 1 days, block.timestamp);
        _finalize(alice, b, J0_THRESHOLD, 1 days, block.timestamp);
        assertTrue(_finalized(a) && _finalized(b));
    }

    /// Governance revokes the threshold copied onto an open trade (XIP-1 L7 cause 2): no
    /// closing proof can pass the Oracle, so the subject abandons without one.
    function test_honest_abandonWhenThresholdRevoked() public {
        bytes32 t = _register(alice, _tradeId("honest-threshold-revoked"), 3);
        _recordLegs(alice, t, 2, 0);
        vm.prank(owner);
        oracle.revokeReportingThreshold(bytes32(J0_THRESHOLD));
        vm.prank(alice);
        registry.markBlocked(t);
        // The block must hold, unbroken, past the trade's deadline (extended by the mark).
        vm.warp(registry.getSettlement(t).expiresAt + 1);
        vm.prank(alice);
        registry.abandonTrade(t, bytes32(0), "");
        assertTrue(registry.getSettlement(t).abandoned);
    }

    /// A PATTERN pause straddles the deadline and blocks the last leg; the subject marks the
    /// trade blocked, then records and finalizes in the extension once the pause lifts.
    function test_honest_finishAfterPauseStraddlesExpiry() public {
        bytes32 t = _register(alice, _tradeId("honest-straddle"), 2);
        _recordLegs(alice, t, 1, 0);
        vm.warp(block.timestamp + 7 days - 1 hours);
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.PATTERN);
        vm.prank(alice);
        registry.markBlocked(t);
        vm.warp(block.timestamp + 2 hours);
        vm.prank(owner);
        oracle.unpauseProofType(ProofTypes.PATTERN);
        bytes32 leg = _submitCompliance(alice, 0);
        vm.prank(alice);
        registry.recordSubSettlement(t, 1, leg);
        _finalize(alice, t, J0_THRESHOLD, 14 days, block.timestamp);
        assertTrue(_finalized(t));
    }

    // ---------------------------------------------------------------------
    // Attacks (pass = refused)
    // ---------------------------------------------------------------------

    /// One compliance attestation backs a leg of two different trades.
    function test_attack_crossTradeLegReuse() public {
        bytes32 a = _tradeId("reuse-a");
        bytes32 b = _tradeId("reuse-b");
        a = _register(alice, a, 2);
        b = _register(alice, b, 2);
        bytes32 leg = _submitCompliance(alice, 0);
        vm.prank(alice);
        registry.recordSubSettlement(a, 0, leg);
        vm.prank(alice);
        (bool ok, bytes memory ret) = address(registry).call(abi.encodeCall(registry.recordSubSettlement, (b, 0, leg)));
        _assertRefused(ok, ret, ISettlementRegistry.DuplicateSubSettlementProof.selector, "attestation reused");
    }

    /// Bob copies Alice's tradeId from the mempool and registers it first.
    function test_attack_tradeIdFrontrun() public {
        bytes32 t = _tradeId("frontrun");
        _register(bob, t, 2);
        vm.prank(alice);
        (bool ok,) = address(registry).call(abi.encodeCall(registry.registerTrade, (t, 0, 2)));
        assertTrue(ok, "victim locked out of her own tradeId");
    }

    /// Pattern proof analysed against another jurisdiction's (higher) threshold.
    function test_attack_foreignThreshold() public {
        bytes32 t = _tradeId("foreign");
        t = _register(alice, t, 2);
        _recordLegs(alice, t, 2, 0);
        _assertFinalizeRefused(
            alice, t, FOREIGN_THRESHOLD, 1 days, ISettlementRegistry.ReportingThresholdMismatch.selector, "foreign"
        );
    }

    /// Pattern proof generated after leg 0 but before leg 1 is recorded; finalized later.
    function test_attack_patternPredatesLastLeg() public {
        bytes32 t = _tradeId("early-pattern");
        t = _register(alice, t, 2);
        vm.warp(block.timestamp + 10 minutes);
        bytes32 leg0 = _submitCompliance(alice, 0);
        bytes32 leg1 = _submitCompliance(alice, 0);
        vm.prank(alice);
        registry.recordSubSettlement(t, 0, leg0);
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = leg0;
        hashes[1] = leg1;
        bytes32 root = _offchainRoot(2, hashes);
        vm.warp(block.timestamp + 20 minutes);
        (bytes32 pattern, bytes memory inputs) =
            _submitPattern(alice, STRUCTURING, J0_THRESHOLD, 1 days, root, block.timestamp);
        vm.warp(block.timestamp + 2 hours);
        vm.prank(alice);
        registry.recordSubSettlement(t, 1, leg1);
        vm.prank(alice);
        (bool ok, bytes memory ret) =
            address(registry).call(abi.encodeCall(registry.finalizeTrade, (t, pattern, inputs)));
        _assertRefused(ok, ret, ISettlementRegistry.PatternProofPredatesLastLeg.selector, "pattern before last leg");
    }

    /// Legs over three days, pattern window of one hour: the analysis covers at most the
    /// last leg.
    function test_attack_windowDoesNotCoverLegs() public {
        bytes32 t = _tradeId("short-window");
        t = _register(alice, t, 3);
        _recordLegs(alice, t, 3, 36 hours);
        _assertFinalizeRefused(
            alice, t, J0_THRESHOLD, 1 hours, ISettlementRegistry.PatternWindowTooShort.selector, "1h window"
        );
    }

    /// 17 legs finalized by one pattern proof; the circuit analyses at most 16 amounts.
    function test_attack_moreLegsThanCircuitCapacity() public {
        bytes32 t = _tradeId("seventeen");
        vm.prank(alice);
        (bool ok, bytes memory ret) = address(registry).call(abi.encodeCall(registry.registerTrade, (t, 0, 17)));
        _assertRefused(ok, ret, ISettlementRegistry.InvalidSubTradeCount.selector, "17 legs registered");
    }

    /// A leg's attestation is invalidated after it was recorded; the trade still finalizes
    /// on the strength of it.
    function test_attack_invalidatedLegFinalizes() public {
        bytes32 t = _register(alice, _tradeId("invalidated-leg"), 2);
        _recordLegs(alice, t, 2, 0);
        bytes32 leg = registry.getSubSettlements(t)[0].proofHash;
        vm.prank(owner);
        oracle.invalidateAttestation(leg);
        _assertFinalizeRefused(
            alice, t, J0_THRESHOLD, 1 days, ISettlementRegistry.AttestationRevoked.selector, "invalidated leg"
        );
    }

    /// Expired trade must never read as finalized.
    function test_attack_expiredReadsFinalized() public {
        bytes32 t = _tradeId("expired");
        t = _register(alice, t, 2);
        _recordLegs(alice, t, 2, 0);
        vm.warp(block.timestamp + 7 days + 1);
        registry.expireTrade(t);
        assertFalse(_finalized(t), "expired trade reads finalized");
    }

    /// One pattern proof finalizes two trades.
    function test_attack_patternReuse() public {
        bytes32 a = _tradeId("pr-a");
        a = _register(alice, a, 2);
        _recordLegs(alice, a, 2, 0);
        (bytes32 pattern, bytes memory inputs) =
            _submitPattern(alice, STRUCTURING, J0_THRESHOLD, 1 days, registry.computeSettlementRoot(a), block.timestamp);
        vm.prank(alice);
        registry.finalizeTrade(a, pattern, inputs);
        bytes32 b = _tradeId("pr-b");
        b = _register(alice, b, 2);
        _recordLegs(alice, b, 2, 0);
        vm.prank(alice);
        (bool ok, bytes memory ret) =
            address(registry).call(abi.encodeCall(registry.finalizeTrade, (b, pattern, inputs)));
        _assertRefused(ok, ret, ISettlementRegistry.PatternProofAlreadyUsed.selector, "pattern proof reused");
    }

    /// A VELOCITY analysis stands in for STRUCTURING.
    function test_attack_wrongAnalysisType() public {
        bytes32 t = _tradeId("velocity");
        t = _register(alice, t, 2);
        _recordLegs(alice, t, 2, 0);
        (bytes32 pattern, bytes memory inputs) =
            _submitPattern(alice, VELOCITY, J0_THRESHOLD, 1 days, registry.computeSettlementRoot(t), block.timestamp);
        vm.prank(alice);
        (bool ok, bytes memory ret) =
            address(registry).call(abi.encodeCall(registry.finalizeTrade, (t, pattern, inputs)));
        _assertRefused(ok, ret, ISettlementRegistry.PatternAnalysisTypeMismatch.selector, "velocity proof");
    }

    /// Pattern proof not bound to this trade's legs.
    function test_attack_unboundSettlementRoot() public {
        bytes32 t = _tradeId("unbound");
        t = _register(alice, t, 2);
        _recordLegs(alice, t, 2, 0);
        (bytes32 pattern, bytes memory inputs) =
            _submitPattern(alice, STRUCTURING, J0_THRESHOLD, 1 days, bytes32(0), block.timestamp);
        vm.prank(alice);
        (bool ok, bytes memory ret) =
            address(registry).call(abi.encodeCall(registry.finalizeTrade, (t, pattern, inputs)));
        _assertRefused(ok, ret, ISettlementRegistry.SettlementRootMismatch.selector, "unbound pattern proof");
    }

    /// A third party expires a trade with a revoked leg first, to stop its subject from ever
    /// abandoning it (it would then stay unresolved). The abandon must still succeed.
    function test_attack_expireBlocksAbandon() public {
        bytes32 t = _register(alice, _tradeId("expire-griefs-abandon"), 2);
        _recordLegs(alice, t, 2, 0);
        bytes32 leg = registry.getSubSettlements(t)[0].proofHash;
        vm.prank(owner);
        oracle.invalidateAttestation(leg);
        vm.warp(block.timestamp + 7 days + 1);
        vm.prank(bob);
        registry.expireTrade(t);
        vm.prank(alice);
        registry.abandonTrade(t, bytes32(0), "");
        assertTrue(registry.getSettlement(t).abandoned, "subject locked out of abandon");
    }

    /// A fully recorded trade that can still close: the subject abandons it during a
    /// one-block GUARDIAN PATTERN pause, unrelated to the trade, to skip analysis.
    function test_attack_transientPauseAbandon() public {
        bytes32 t = _register(alice, _tradeId("transient-pause"), 16);
        _recordLegs(alice, t, 16, 0);
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.PATTERN);
        vm.prank(alice);
        (bool ok, bytes memory ret) = address(registry).call(abi.encodeCall(registry.abandonTrade, (t, bytes32(0), "")));
        _assertRefused(ok, ret, ISettlementRegistry.ClosingBlockedTransiently.selector, "abandoned during a pause");
    }

    /// Two unrelated one-block PATTERN pauses, the first marked on day 0 and the second after
    /// the deadline: the subject abandons a 16-leg trade it recorded in between (re-review 2 A-1).
    function test_attack_twoSeparatePausesAbandon() public {
        bytes32 t = _register(alice, _tradeId("two-pauses"), 16);
        vm.startPrank(owner);
        oracle.pauseProofType(ProofTypes.PATTERN);
        registry.markBlocked(t);
        oracle.unpauseProofType(ProofTypes.PATTERN);
        vm.stopPrank();
        _recordLegs(alice, t, 16, 0);
        vm.warp(registry.getSettlement(t).createdAt + 7 days + 1 hours);
        vm.prank(owner);
        oracle.pauseProofType(ProofTypes.PATTERN);
        vm.prank(alice);
        (bool ok, bytes memory ret) = address(registry).call(abi.encodeCall(registry.abandonTrade, (t, bytes32(0), "")));
        _assertRefused(ok, ret, ISettlementRegistry.ClosingBlockedTransiently.selector, "two pauses joined");
    }

    /// After a revoked leg opens the proof-less abandon, the subject keeps paying legs into
    /// the trade, then abandons it: none of those legs is ever analysed for structuring.
    function test_attack_revokedLegThenMoreLegs() public {
        bytes32 t = _register(alice, _tradeId("revoked-then-legs"), 16);
        _recordLegs(alice, t, 1, 0);
        bytes32 first = registry.getSubSettlements(t)[0].proofHash;
        vm.prank(owner);
        oracle.invalidateAttestation(first);
        vm.warp(block.timestamp + 1 hours);
        bytes32 leg = _submitCompliance(alice, 0);
        vm.prank(alice);
        (bool ok, bytes memory ret) = address(registry).call(abi.encodeCall(registry.recordSubSettlement, (t, 1, leg)));
        _assertRefused(ok, ret, ISettlementRegistry.TradeUnprovable.selector, "leg paid after hatch opened");
    }

    // ---------------------------------------------------------------------
    // Helpers (MAY change with the design; attack goals MUST NOT)
    // ---------------------------------------------------------------------

    function _tradeId(string memory label) internal pure returns (bytes32) {
        return keccak256(bytes(label));
    }

    /// Register `t` as `who`'s trade reference; returns the registry's trade id.
    function _register(address who, bytes32 t, uint8 n) internal returns (bytes32) {
        vm.prank(who);
        return registry.registerTrade(t, 0, n);
    }

    /// Submit and record `n` legs, `spacing` seconds apart (first leg after 1 minute).
    function _recordLegs(address who, bytes32 t, uint8 n, uint256 spacing) internal {
        for (uint8 i; i < n; i++) {
            vm.warp(block.timestamp + (i == 0 ? 1 minutes : spacing));
            bytes32 leg = _submitCompliance(who, 0);
            vm.prank(who);
            registry.recordSubSettlement(t, i, leg);
        }
    }

    function _finalize(address who, bytes32 t, uint256 threshold, uint256 window, uint256 ts) internal {
        (bytes32 pattern, bytes memory inputs) =
            _submitPattern(who, STRUCTURING, threshold, window, registry.computeSettlementRoot(t), ts);
        vm.prank(who);
        registry.finalizeTrade(t, pattern, inputs);
    }

    /// Submit a STRUCTURING proof bound to `t` (the Oracle must accept it), then require the
    /// registry to refuse finalizing with exactly `selector`.
    function _assertFinalizeRefused(
        address who,
        bytes32 t,
        uint256 threshold,
        uint256 window,
        bytes4 selector,
        string memory what
    ) internal {
        (bytes32 pattern, bytes memory inputs) = _submitPattern(
            who, STRUCTURING, threshold, window, registry.computeSettlementRoot(t), block.timestamp
        );
        vm.prank(who);
        (bool ok, bytes memory ret) =
            address(registry).call(abi.encodeCall(registry.finalizeTrade, (t, pattern, inputs)));
        _assertRefused(ok, ret, selector, what);
    }

    /// Refused, and for the intended reason.
    function _assertRefused(bool ok, bytes memory ret, bytes4 selector, string memory what) internal pure {
        assertFalse(ok, what);
        assertGe(ret.length, 4, what);
        assertEq(bytes4(ret), selector, what);
    }

    function _finalized(bytes32 t) internal view returns (bool) {
        return registry.getSettlement(t).finalized;
    }

    function _offchainRoot(uint8 n, bytes32[] memory hashes) internal pure returns (bytes32) {
        uint256 modulus = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
        return bytes32(uint256(keccak256(abi.encode(n, hashes))) % modulus);
    }

    function _proof() internal returns (bytes memory proof) {
        _nonce++;
        proof = new bytes(2144);
        bytes32 n = bytes32(_nonce);
        for (uint256 i; i < 32; i++) {
            proof[i] = n[i];
        }
    }

    function _submitCompliance(address who, uint8 jurisdictionId) internal returns (bytes32) {
        bytes memory proof = _proof();
        bytes memory inputs = abi.encodePacked(
            bytes32(uint256(jurisdictionId)),
            DEFAULT_PROVIDER_SET_HASH,
            INITIAL_CONFIG,
            bytes32(block.timestamp),
            bytes32(uint256(1)),
            bytes32(uint256(uint160(who)))
        );
        vm.prank(who);
        oracle.submitCompliance(jurisdictionId, ProofTypes.COMPLIANCE, proof, inputs, DEFAULT_PROVIDER_SET_HASH);
        return oracle.computeProofHash(proof, ProofTypes.COMPLIANCE);
    }

    function _submitPattern(
        address who,
        uint256 analysisType,
        uint256 threshold,
        uint256 window,
        bytes32 root,
        uint256 ts
    ) internal returns (bytes32, bytes memory inputs) {
        bytes memory proof = _proof();
        inputs = abi.encodePacked(
            bytes32(analysisType),
            bytes32(uint256(1)),
            bytes32(threshold),
            bytes32(window),
            bytes32(uint256(0xabcd)),
            bytes32(uint256(uint160(who))),
            root,
            bytes32(ts)
        );
        vm.prank(who);
        oracle.submitCompliance(0, ProofTypes.PATTERN, proof, inputs, bytes32(0));
        return (oracle.computeProofHash(proof, ProofTypes.PATTERN), inputs);
    }
}
