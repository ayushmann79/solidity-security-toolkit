// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {Pausable} from "../../src/utils/Pausable.sol";

/// @title PausableHarness
/// @dev Exposes `_pause`/`_unpause` (internal by design, see
///      `Pausable.sol`) as unguarded external wrappers so the state
///      machine can be tested in isolation from any particular
///      authorization scheme.
contract PausableHarness is Pausable {
    uint256 public value;

    function pause() external {
        _pause();
    }

    function unpause() external {
        _unpause();
    }

    function setValue(uint256 newValue) external whenNotPaused {
        value = newValue;
    }

    function emergencyValue() external view whenPaused returns (uint256) {
        return value;
    }
}

/// @title PausableTest
/// @notice Unit tests for `src/utils/Pausable.sol`.
/// @dev Focuses on the state machine itself: initial state, valid
///      transitions, and that `whenNotPaused`/`whenPaused` correctly gate
///      functions in both directions (a common source of bugs is
///      swapping the two, e.g. accidentally guarding a normal-operation
///      function with `whenPaused`).
contract PausableTest is Test {
    PausableHarness internal p;

    function setUp() public {
        p = new PausableHarness();
    }

    function test_InitialState_IsNotPaused() public view {
        assertFalse(p.paused());
    }

    function test_Pause_SetsState() public {
        p.pause();
        assertTrue(p.paused());
    }

    function test_Pause_EmitsPaused() public {
        vm.expectEmit(true, false, false, false, address(p));
        emit Pausable.Paused(address(this));
        p.pause();
    }

    function test_Unpause_ClearsState() public {
        p.pause();
        p.unpause();
        assertFalse(p.paused());
    }

    function test_Unpause_EmitsUnpaused() public {
        p.pause();
        vm.expectEmit(true, false, false, false, address(p));
        emit Pausable.Unpaused(address(this));
        p.unpause();
    }

    function test_RevertWhen_PausingAlreadyPausedContract() public {
        p.pause();
        vm.expectRevert(Pausable.EnforcedPause.selector);
        p.pause();
    }

    function test_RevertWhen_UnpausingAlreadyUnpausedContract() public {
        vm.expectRevert(Pausable.ExpectedPause.selector);
        p.unpause();
    }

    function test_WhenNotPaused_AllowsCallWhileUnpaused() public {
        p.setValue(5);
        assertEq(p.value(), 5);
    }

    function test_RevertWhen_WhenNotPausedFunctionCalledWhilePaused() public {
        p.pause();
        vm.expectRevert(Pausable.EnforcedPause.selector);
        p.setValue(5);
    }

    function test_WhenPaused_AllowsCallWhilePaused() public {
        p.pause();
        assertEq(p.emergencyValue(), 0);
    }

    function test_RevertWhen_WhenPausedFunctionCalledWhileNotPaused() public {
        vm.expectRevert(Pausable.ExpectedPause.selector);
        p.emergencyValue();
    }

    function test_PauseUnpauseCycle_RestoresNormalOperation() public {
        p.pause();
        p.unpause();
        p.setValue(10);
        assertEq(p.value(), 10);
    }
}
