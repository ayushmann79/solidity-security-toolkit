// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {TimelockController} from "../../src/utils/TimelockController.sol";
import {AccessControl} from "../../src/access/AccessControl.sol";

/// @title TimelockHarness
/// @dev Minimal concrete `TimelockController`, granting `DEFAULT_ADMIN_ROLE`
///      to `admin` on construction so tests can then grant the
///      operational roles (`PROPOSER_ROLE`, `EXECUTOR_ROLE`,
///      `CANCELLER_ROLE`) explicitly, exactly as a real deployment would.
contract TimelockHarness is TimelockController {
    constructor(uint256 initialMinDelay, address admin) TimelockController(initialMinDelay) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }
}

/// @title CallTarget
/// @dev A trivial external contract for the timelock to call into, used
///      to prove `execute` actually performs the call (not just marks
///      internal state) and correctly forwards value and calldata.
contract CallTarget {
    uint256 public value;
    uint256 public ethReceived;

    function setValue(uint256 newValue) external payable {
        value = newValue;
        ethReceived += msg.value;
    }

    function alwaysReverts() external pure {
        revert("nope");
    }
}

/// @title TimelockControllerTest
/// @notice Unit tests for `src/utils/TimelockController.sol`.
/// @dev WHY THIS FILE EXISTS
///      A timelock's entire value proposition rests on properties that
///      are easy to accidentally violate: that execution truly cannot
///      happen before the delay elapses, that an operation cannot be
///      executed twice, that role separation is real (a proposer cannot
///      also execute), and that self-administration (`updateDelay`)
///      cannot be bypassed by any external caller. Each is tested
///      explicitly below rather than assumed from code review alone.
contract TimelockControllerTest is Test {
    TimelockHarness internal timelock;
    CallTarget internal target;

    address internal admin = makeAddr("admin");
    address internal proposer = makeAddr("proposer");
    address internal executor = makeAddr("executor");
    address internal canceller = makeAddr("canceller");
    address internal stranger = makeAddr("stranger");

    uint256 internal constant MIN_DELAY = 1 days;

    function setUp() public {
        timelock = new TimelockHarness(MIN_DELAY, admin);
        target = new CallTarget();

        vm.startPrank(admin);
        timelock.grantRole(timelock.PROPOSER_ROLE(), proposer);
        timelock.grantRole(timelock.EXECUTOR_ROLE(), executor);
        timelock.grantRole(timelock.CANCELLER_ROLE(), canceller);
        vm.stopPrank();
    }

    function _scheduleSetValue(uint256 newValue, uint256 delay)
        internal
        returns (bytes32 id, bytes memory data)
    {
        data = abi.encodeCall(CallTarget.setValue, (newValue));
        vm.prank(proposer);
        id = timelock.schedule(address(target), 0, data, bytes32(0), bytes32(uint256(newValue)), delay);
    }

    // ---------------------------------------------------------------------
    // schedule
    // ---------------------------------------------------------------------

    function test_Schedule_SetsReadyTimestamp() public {
        (bytes32 id,) = _scheduleSetValue(42, MIN_DELAY);
        assertEq(timelock.getTimestamp(id), block.timestamp + MIN_DELAY);
        assertTrue(timelock.isOperationPending(id));
        assertFalse(timelock.isOperationReady(id));
    }

    function test_RevertWhen_DelayBelowMinimum() public {
        bytes memory data = abi.encodeCall(CallTarget.setValue, (1));
        vm.prank(proposer);
        vm.expectRevert(
            abi.encodeWithSelector(
                TimelockController.TimelockInsufficientDelay.selector, MIN_DELAY - 1, MIN_DELAY
            )
        );
        timelock.schedule(address(target), 0, data, bytes32(0), bytes32(0), MIN_DELAY - 1);
    }

    function test_RevertWhen_SchedulingDuplicateOperation() public {
        (bytes32 id, bytes memory data) = _scheduleSetValue(42, MIN_DELAY);

        vm.prank(proposer);
        vm.expectRevert(
            abi.encodeWithSelector(TimelockController.TimelockOperationAlreadyScheduled.selector, id)
        );
        timelock.schedule(address(target), 0, data, bytes32(0), bytes32(uint256(42)), MIN_DELAY);
    }

    function test_RevertWhen_NonProposerSchedules() public {
        bytes memory data = abi.encodeCall(CallTarget.setValue, (1));
        bytes32 proposerRole = timelock.PROPOSER_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, stranger, proposerRole
            )
        );
        timelock.schedule(address(target), 0, data, bytes32(0), bytes32(0), MIN_DELAY);
    }

    // ---------------------------------------------------------------------
    // execute
    // ---------------------------------------------------------------------

    function test_RevertWhen_ExecutingBeforeDelayElapses() public {
        (bytes32 id, bytes memory data) = _scheduleSetValue(42, MIN_DELAY);

        vm.warp(block.timestamp + MIN_DELAY - 1);
        vm.prank(executor);
        vm.expectRevert(
            abi.encodeWithSelector(TimelockController.TimelockOperationNotReady.selector, id)
        );
        timelock.execute(address(target), 0, data, bytes32(0), bytes32(uint256(42)));
    }

    function test_Execute_RunsTheCallOnceReady() public {
        (, bytes memory data) = _scheduleSetValue(42, MIN_DELAY);

        vm.warp(block.timestamp + MIN_DELAY);
        vm.prank(executor);
        timelock.execute(address(target), 0, data, bytes32(0), bytes32(uint256(42)));

        assertEq(target.value(), 42);
    }

    function test_Execute_MarksOperationDone() public {
        (bytes32 id, bytes memory data) = _scheduleSetValue(42, MIN_DELAY);

        vm.warp(block.timestamp + MIN_DELAY);
        vm.prank(executor);
        timelock.execute(address(target), 0, data, bytes32(0), bytes32(uint256(42)));

        assertTrue(timelock.isOperationDone(id));
        assertFalse(timelock.isOperationPending(id));
    }

    function test_RevertWhen_ExecutingTheSameOperationTwice() public {
        (bytes32 id, bytes memory data) = _scheduleSetValue(42, MIN_DELAY);

        vm.warp(block.timestamp + MIN_DELAY);
        vm.prank(executor);
        timelock.execute(address(target), 0, data, bytes32(0), bytes32(uint256(42)));

        vm.prank(executor);
        vm.expectRevert(
            abi.encodeWithSelector(TimelockController.TimelockOperationNotReady.selector, id)
        );
        timelock.execute(address(target), 0, data, bytes32(0), bytes32(uint256(42)));
    }

    function test_RevertWhen_NonExecutorExecutes() public {
        (, bytes memory data) = _scheduleSetValue(42, MIN_DELAY);
        vm.warp(block.timestamp + MIN_DELAY);

        bytes32 executorRole = timelock.EXECUTOR_ROLE();
        vm.prank(proposer);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, proposer, executorRole
            )
        );
        timelock.execute(address(target), 0, data, bytes32(0), bytes32(uint256(42)));
    }

    function test_RevertWhen_UnderlyingCallReverts() public {
        bytes memory data = abi.encodeCall(CallTarget.alwaysReverts, ());
        vm.prank(proposer);
        bytes32 id =
            timelock.schedule(address(target), 0, data, bytes32(0), bytes32(0), MIN_DELAY);

        vm.warp(block.timestamp + MIN_DELAY);
        vm.prank(executor);
        vm.expectRevert(abi.encodeWithSelector(TimelockController.TimelockCallReverted.selector, id));
        timelock.execute(address(target), 0, data, bytes32(0), bytes32(0));
    }

    function test_Execute_ForwardsEthValue() public {
        bytes memory data = abi.encodeCall(CallTarget.setValue, (7));
        vm.prank(proposer);
        timelock.schedule(address(target), 1 ether, data, bytes32(0), bytes32(0), MIN_DELAY);

        vm.deal(address(timelock), 1 ether);
        vm.warp(block.timestamp + MIN_DELAY);
        vm.prank(executor);
        timelock.execute{value: 0}(address(target), 1 ether, data, bytes32(0), bytes32(0));

        assertEq(target.ethReceived(), 1 ether);
    }

    // ---------------------------------------------------------------------
    // predecessor ordering
    // ---------------------------------------------------------------------

    function test_RevertWhen_PredecessorNotYetDone() public {
        (bytes32 firstId, bytes memory firstData) = _scheduleSetValue(1, MIN_DELAY);

        bytes memory secondData = abi.encodeCall(CallTarget.setValue, (2));
        vm.prank(proposer);
        bytes32 secondId = timelock.schedule(
            address(target), 0, secondData, firstId, bytes32(uint256(2)), MIN_DELAY
        );

        vm.warp(block.timestamp + MIN_DELAY);

        vm.prank(executor);
        vm.expectRevert(
            abi.encodeWithSelector(TimelockController.TimelockPredecessorNotDone.selector, firstId)
        );
        timelock.execute(address(target), 0, secondData, firstId, bytes32(uint256(2)));

        // Executing the predecessor first must unblock the successor.
        vm.prank(executor);
        timelock.execute(address(target), 0, firstData, bytes32(0), bytes32(uint256(1)));

        vm.prank(executor);
        timelock.execute(address(target), 0, secondData, firstId, bytes32(uint256(2)));
        assertEq(target.value(), 2);
        assertTrue(timelock.isOperationDone(secondId));
    }

    // ---------------------------------------------------------------------
    // cancel
    // ---------------------------------------------------------------------

    function test_Cancel_RemovesPendingOperation() public {
        (bytes32 id,) = _scheduleSetValue(42, MIN_DELAY);

        vm.prank(canceller);
        timelock.cancel(id);

        assertFalse(timelock.isOperationPending(id));
        assertEq(timelock.getTimestamp(id), 0);
    }

    function test_RevertWhen_CancellingNonPendingOperation() public {
        bytes32 neverScheduled = keccak256("nope");
        vm.prank(canceller);
        vm.expectRevert(
            abi.encodeWithSelector(
                TimelockController.TimelockOperationNotPending.selector, neverScheduled
            )
        );
        timelock.cancel(neverScheduled);
    }

    function test_RevertWhen_NonCancellerCancels() public {
        (bytes32 id,) = _scheduleSetValue(42, MIN_DELAY);

        bytes32 cancellerRole = timelock.CANCELLER_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, stranger, cancellerRole
            )
        );
        timelock.cancel(id);
    }

    function test_CancelledOperation_CanBeRescheduled() public {
        (bytes32 id, bytes memory data) = _scheduleSetValue(42, MIN_DELAY);
        vm.prank(canceller);
        timelock.cancel(id);

        // Same (target, value, data, predecessor, salt) can be scheduled
        // again now that the id has been freed.
        vm.prank(proposer);
        timelock.schedule(address(target), 0, data, bytes32(0), bytes32(uint256(42)), MIN_DELAY);
        assertTrue(timelock.isOperationPending(id));
    }

    // ---------------------------------------------------------------------
    // updateDelay self-administration
    // ---------------------------------------------------------------------

    function test_RevertWhen_UpdateDelayCalledExternally() public {
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(TimelockController.TimelockUnauthorizedCaller.selector, admin)
        );
        timelock.updateDelay(2 days);
    }

    function test_UpdateDelay_SucceedsViaSelfScheduledExecution() public {
        bytes memory data = abi.encodeCall(TimelockController.updateDelay, (2 days));

        vm.prank(proposer);
        timelock.schedule(address(timelock), 0, data, bytes32(0), bytes32(0), MIN_DELAY);

        vm.warp(block.timestamp + MIN_DELAY);
        vm.prank(executor);
        timelock.execute(address(timelock), 0, data, bytes32(0), bytes32(0));

        assertEq(timelock.minDelay(), 2 days);
    }

    function testFuzz_ExecuteRevertsBeforeReady_SucceedsAtOrAfterReady(uint256 warpTo) public {
        (, bytes memory data) = _scheduleSetValue(9, MIN_DELAY);
        uint256 readyAt = block.timestamp + MIN_DELAY;

        warpTo = bound(warpTo, block.timestamp, readyAt + 30 days);
        vm.warp(warpTo);

        vm.prank(executor);
        if (warpTo < readyAt) {
            vm.expectRevert();
            timelock.execute(address(target), 0, data, bytes32(0), bytes32(uint256(9)));
        } else {
            timelock.execute(address(target), 0, data, bytes32(0), bytes32(uint256(9)));
            assertEq(target.value(), 9);
        }
    }
}
