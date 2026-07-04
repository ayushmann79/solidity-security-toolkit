// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ReentrancyGuard} from "../../src/utils/ReentrancyGuard.sol";

/// @title ReentrancyGuardHarness
/// @dev A tiny vault-like contract whose `withdrawAllGuarded` is guarded
///      by `nonReentrant`, plus an intentionally *unguarded* twin
///      (`withdrawAllUnguarded`) used to prove the attack the guard
///      prevents actually succeeds without it. This positive control
///      matters: a reentrancy test that only checks the guarded path can
///      pass even if the guard is a no-op, if the "attack" it simulates
///      wasn't a real reentrancy vector to begin with.
///
///      WHY "WITHDRAW ALL", NOT "WITHDRAW(amount)"
///      An earlier version of this harness took a `uint256 amount` and
///      did `balanceOf[msg.sender] -= amount` as its (vulnerable) effect
///      step. That pattern is realistic, but under Solidity 0.8's
///      checked arithmetic it accidentally *hides* the vulnerability
///      instead of demonstrating it: each nested reentrant call reads
///      the same not-yet-decremented balance and sends `amount` again,
///      but on unwind every stack frame tries to subtract `amount` from
///      what is by then an already-zeroed balance — the second
///      subtraction underflows, panics, and that panic bubbles up
///      through each low-level `.call` as `ok == false`, reverting the
///      *entire* transaction. The exploit's own bookkeeping error
///      accidentally cancels the exploit, and the test fails with a
///      confusing "transfer failed" instead of showing the drain.
///      Reading the full balance once and *setting* it to zero (rather
///      than subtracting) is idempotent — safe to repeat at every nested
///      call — so the exploit actually completes, which is what this
///      harness needs to demonstrate the guard is doing real work.
contract ReentrancyGuardHarness is ReentrancyGuard {
    mapping(address => uint256) public balanceOf;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    /// @dev Vulnerable ordering: sends ETH before clearing the balance
    ///      that authorized the send.
    function withdrawAllUnguarded() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balanceOf[msg.sender] = 0;
    }

    /// @dev Same vulnerable ordering as `withdrawAllUnguarded`, but
    ///      protected by `nonReentrant`.
    function withdrawAllGuarded() external nonReentrant {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balanceOf[msg.sender] = 0;
    }

    function isEntered() external view returns (bool) {
        return _reentrancyGuardEntered();
    }

    receive() external payable {}
}

/// @title ReentrancyAttacker
/// @dev Deposits once, then on receiving ETH from a withdrawal,
///      immediately calls back into the same withdraw function to try to
///      drain additional funds before the first call's balance update
///      has taken effect. Capped at `MAX_REENTRIES` so the attack (and
///      the test) terminates instead of looping until the target is dry.
contract ReentrancyAttacker {
    ReentrancyGuardHarness public target;
    bool public guardedMode;
    uint256 public reentryAttempts;
    uint256 public constant MAX_REENTRIES = 3;

    constructor(ReentrancyGuardHarness _target) {
        target = _target;
    }

    function attack(bool _guardedMode) external payable {
        guardedMode = _guardedMode;
        target.deposit{value: msg.value}();
        _withdraw();
    }

    function _withdraw() internal {
        if (guardedMode) {
            target.withdrawAllGuarded();
        } else {
            target.withdrawAllUnguarded();
        }
    }

    receive() external payable {
        if (reentryAttempts < MAX_REENTRIES && target.balanceOf(address(this)) > 0) {
            reentryAttempts++;
            _withdraw();
        }
    }
}

/// @title ReentrancyGuardTest
/// @notice Unit tests for `src/utils/ReentrancyGuard.sol`.
/// @dev WHY THIS FILE EXISTS
///      A reentrancy guard that doesn't actually stop reentrancy is worse
///      than no guard at all, since it creates false confidence. These
///      tests exist to prove the guard blocks a real reentrant call
///      (via `ReentrancyAttacker`) rather than only checking the trivial
///      "does a direct nested call revert" case, and to demonstrate the
///      unguarded twin function *is* actually exploitable — establishing
///      that the guard, not some other property of the harness, is what
///      prevents the drain.
///
///      Declares its own `receive()` so the test contract itself can act
///      as a depositor/withdrawer in the direct (non-attacker) tests
///      below — without it, `withdrawAllGuarded`'s ETH transfer back to
///      `address(this)` would fail for the trivial reason that this
///      contract couldn't accept plain ETH, not for anything related to
///      reentrancy.
contract ReentrancyGuardTest is Test {
    ReentrancyGuardHarness internal target;

    function setUp() public {
        target = new ReentrancyGuardHarness();
        vm.deal(address(target), 10 ether);
    }

    receive() external payable {}

    function test_InitialState_IsNotEntered() public view {
        assertFalse(target.isEntered());
    }

    function test_NonReentrantFunction_SucceedsOnNormalCall() public {
        vm.deal(address(this), 1 ether);
        target.deposit{value: 1 ether}();
        target.withdrawAllGuarded();
        assertEq(target.balanceOf(address(this)), 0);
    }

    function test_UnguardedFunction_IsExploitableByReentrancy() public {
        ReentrancyAttacker attacker = new ReentrancyAttacker(target);
        //vm.deal(address(attacker), 1 ether);

        uint256 targetBalanceBefore = address(target).balance;
        attacker.attack{value: 1 ether}(false);

        // The attacker only ever deposited 1 ether, but reentered 3
        // extra times before any of the four nested calls' balance
        // updates took effect, draining 4 ether total — 3 ether more
        // than it was ever entitled to.
        assertEq(attacker.reentryAttempts(), 3);
        assertEq(address(attacker).balance, 4 ether, "attacker should have drained extra funds");
        assertEq(
            address(target).balance,
            targetBalanceBefore + 1 ether - 4 ether,
            "target should have paid out more than the attacker deposited"
        );
        // The tracked balance still ends up correctly at zero — the
        // accounting *looks* consistent even though 3 ether of it came
        // from funds the attacker had no claim to. In a vault with other
        // depositors, that difference is silently paid out of their
        // balances, which is the actual harm a real exploit would cause.
        assertEq(target.balanceOf(address(attacker)), 0);
    }

    function test_GuardedFunction_BlocksTheSameReentrancyAttack() public {
        ReentrancyAttacker attacker = new ReentrancyAttacker(target);
        vm.deal(address(attacker), 1 ether);

        uint256 targetBalanceBefore = address(target).balance;

        // The reentrant call inside `receive()` must revert with
        // ReentrancyGuardReentrantCall, which bubbles up (via the
        // low-level call returning `ok == false`) and reverts the outer
        // `attack` call entirely, so the whole attack transaction
        // reverts and no funds move.
        vm.expectRevert();
        attacker.attack{value: 1 ether}(true);

        assertEq(attacker.reentryAttempts(), 0, "guarded path must never even complete one reentry");
        assertEq(address(target).balance, targetBalanceBefore, "no funds should have moved");
    }

    function testFuzz_GuardedWithdraw_NeverLeavesGuardEngaged(uint96 amount) public {
        vm.assume(amount > 0 && amount <= 5 ether);
        vm.deal(address(this), amount);
        target.deposit{value: amount}();

        target.withdrawAllGuarded();

        // Regardless of the amount, the guard must always reset to
        // "not entered" after a call completes, so subsequent calls are
        // never permanently blocked.
        assertFalse(target.isEntered());
    }
}
