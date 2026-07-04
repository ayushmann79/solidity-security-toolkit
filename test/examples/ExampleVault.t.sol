// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ExampleVault} from "../../src/examples/ExampleVault.sol";
import {Ownable} from "../../src/access/Ownable.sol";
import {AccessControl} from "../../src/access/AccessControl.sol";
import {Pausable} from "../../src/utils/Pausable.sol";

/// @title ExampleVaultTest
/// @notice Unit tests for `src/examples/ExampleVault.sol`.
/// @dev WHY THIS FILE EXISTS
///      `ExampleVault` is the toolkit's proof that `Ownable`,
///      `AccessControl`, `Pausable`, and `ReentrancyGuard` compose
///      without gaps at the seams — e.g. that `OPERATOR_ROLE` genuinely
///      cannot pause, that `PAUSER_ROLE` genuinely cannot move funds, and
///      that the owner's emergency sweep genuinely works even while
///      paused. Those seam properties are exactly what a module's own
///      unit tests (Ownable.t.sol, AccessControl.t.sol) cannot verify in
///      isolation, since each only knows about itself.
contract ExampleVaultTest is Test {
    ExampleVault internal vault;

    address internal owner = makeAddr("owner");
    address internal admin = makeAddr("admin");
    address internal operator = makeAddr("operator");
    address internal pauser = makeAddr("pauser");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        vault = new ExampleVault(owner, admin);

        vm.startPrank(admin);
        vault.grantRole(vault.OPERATOR_ROLE(), operator);
        vault.grantRole(vault.PAUSER_ROLE(), pauser);
        vm.stopPrank();

        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
    }

    // ---------------------------------------------------------------------
    // deposit / withdraw
    // ---------------------------------------------------------------------

    function test_Deposit_CreditsBalance() public {
        vm.prank(alice);
        vault.deposit{value: 1 ether}();
        assertEq(vault.balanceOf(alice), 1 ether);
        assertEq(address(vault).balance, 1 ether);
    }

    function test_RevertWhen_DepositingZero() public {
        vm.prank(alice);
        vm.expectRevert(ExampleVault.ZeroAmount.selector);
        vault.deposit{value: 0}();
    }

    function test_Withdraw_DebitsBalanceAndSendsEth() public {
        vm.prank(alice);
        vault.deposit{value: 2 ether}();

        uint256 balanceBefore = alice.balance;
        vm.prank(alice);
        vault.withdraw(1 ether);

        assertEq(vault.balanceOf(alice), 1 ether);
        assertEq(alice.balance, balanceBefore + 1 ether);
    }

    function test_RevertWhen_WithdrawingMoreThanBalance() public {
        vm.prank(alice);
        vault.deposit{value: 1 ether}();

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(ExampleVault.InsufficientBalance.selector, 2 ether, 1 ether)
        );
        vault.withdraw(2 ether);
    }

    function test_Withdraw_NeverAffectsOtherDepositors() public {
        vm.prank(alice);
        vault.deposit{value: 5 ether}();
        vm.prank(bob);
        vault.deposit{value: 5 ether}();

        vm.prank(alice);
        vault.withdraw(5 ether);

        assertEq(vault.balanceOf(alice), 0);
        assertEq(vault.balanceOf(bob), 5 ether, "bob's balance must be untouched");
    }

    // ---------------------------------------------------------------------
    // OPERATOR_ROLE: withdraw limits
    // ---------------------------------------------------------------------

    function test_OperatorCanSetWithdrawLimit() public {
        vm.prank(operator);
        vault.setWithdrawLimit(alice, 1 ether);
        assertEq(vault.withdrawLimitOf(alice), 1 ether);
    }

    function test_RevertWhen_WithdrawalExceedsLimit() public {
        vm.prank(alice);
        vault.deposit{value: 5 ether}();

        vm.prank(operator);
        vault.setWithdrawLimit(alice, 1 ether);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(ExampleVault.ExceedsWithdrawLimit.selector, 2 ether, 1 ether)
        );
        vault.withdraw(2 ether);
    }

    function test_ZeroLimitFallsBackToFullBalance() public {
        vm.prank(alice);
        vault.deposit{value: 3 ether}();
        // No limit set (defaults to 0 => full balance).
        vm.prank(alice);
        vault.withdraw(3 ether);
        assertEq(vault.balanceOf(alice), 0);
    }

    function test_RevertWhen_NonOperatorSetsWithdrawLimit() public {
        bytes32 operatorRole = vault.OPERATOR_ROLE();
        vm.prank(pauser);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, pauser, operatorRole
            )
        );
        vault.setWithdrawLimit(alice, 1 ether);
    }

    // ---------------------------------------------------------------------
    // PAUSER_ROLE: pause / unpause, and cross-role seam checks
    // ---------------------------------------------------------------------

    function test_PauserCanPauseAndUnpause() public {
        vm.prank(pauser);
        vault.pause();
        assertTrue(vault.paused());

        vm.prank(pauser);
        vault.unpause();
        assertFalse(vault.paused());
    }

    function test_RevertWhen_DepositingWhilePaused() public {
        vm.prank(pauser);
        vault.pause();

        vm.prank(alice);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        vault.deposit{value: 1 ether}();
    }

    function test_RevertWhen_WithdrawingWhilePaused() public {
        vm.prank(alice);
        vault.deposit{value: 1 ether}();

        vm.prank(pauser);
        vault.pause();

        vm.prank(alice);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        vault.withdraw(1 ether);
    }

    /// @dev Seam check: OPERATOR_ROLE must not be able to pause the vault.
    function test_RevertWhen_OperatorTriesToPause() public {
        bytes32 pauserRole = vault.PAUSER_ROLE();
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, operator, pauserRole
            )
        );
        vault.pause();
    }

    /// @dev Seam check: PAUSER_ROLE must not be able to set withdrawal
    ///      limits or otherwise move/control funds.
    function test_RevertWhen_PauserTriesToSetWithdrawLimit() public {
        bytes32 operatorRole = vault.OPERATOR_ROLE();
        vm.prank(pauser);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, pauser, operatorRole
            )
        );
        vault.setWithdrawLimit(alice, 1 ether);
    }

    /// @dev Seam check: PAUSER_ROLE must not be able to trigger the
    ///      owner-only emergency sweep.
    function test_RevertWhen_PauserTriesToSweep() public {
        vm.prank(pauser);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, pauser));
        vault.emergencySweep(payable(pauser));
    }

    // ---------------------------------------------------------------------
    // Owner-only emergency sweep
    // ---------------------------------------------------------------------

    function test_OwnerCanSweepFunds() public {
        vm.prank(alice);
        vault.deposit{value: 4 ether}();

        uint256 ownerBalanceBefore = owner.balance;
        vm.prank(owner);
        vault.emergencySweep(payable(owner));

        assertEq(address(vault).balance, 0);
        assertEq(owner.balance, ownerBalanceBefore + 4 ether);
    }

    /// @dev The emergency sweep is the vault's actual recovery
    ///      mechanism, so it must work precisely when the vault is
    ///      paused (that's the scenario it exists for) — pausing must
    ///      not accidentally lock funds in along with normal activity.
    function test_OwnerCanSweepFundsWhilePaused() public {
        vm.prank(alice);
        vault.deposit{value: 4 ether}();

        vm.prank(pauser);
        vault.pause();

        vm.prank(owner);
        vault.emergencySweep(payable(owner));

        assertEq(address(vault).balance, 0);
    }

    function test_RevertWhen_NonOwnerCallsEmergencySweep() public {
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, admin));
        vault.emergencySweep(payable(admin));
    }

    // ---------------------------------------------------------------------
    // Fuzz
    // ---------------------------------------------------------------------

    function testFuzz_DepositThenWithdrawFullBalance_ZerosOutAccount(uint96 amount) public {
        vm.assume(amount > 0);
        vm.deal(alice, uint256(amount));

        vm.startPrank(alice);
        vault.deposit{value: amount}();
        vault.withdraw(amount);
        vm.stopPrank();

        assertEq(vault.balanceOf(alice), 0);
    }

    function testFuzz_WithdrawLimit_BlocksExcessRegardlessOfAmount(uint96 deposited, uint96 limit)
        public
    {
        vm.assume(deposited > 0 && limit > 0 && limit < deposited);
        vm.deal(alice, uint256(deposited));

        vm.prank(alice);
        vault.deposit{value: deposited}();

        vm.prank(operator);
        vault.setWithdrawLimit(alice, limit);

        uint256 tooMuch = uint256(limit) + 1;
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(ExampleVault.ExceedsWithdrawLimit.selector, tooMuch, limit)
        );
        vault.withdraw(tooMuch);
    }
}
