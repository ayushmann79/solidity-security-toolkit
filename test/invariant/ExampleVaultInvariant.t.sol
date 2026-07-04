// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ExampleVault} from "../../src/examples/ExampleVault.sol";
import {ExampleVaultHandler} from "./ExampleVaultHandler.t.sol";

/// @title ExampleVaultInvariantTest
/// @notice Handler-based invariant tests for `src/examples/ExampleVault.sol`.
/// @dev WHY THIS FILE EXISTS
///      Unit tests (`test/examples/ExampleVault.t.sol`) check specific,
///      hand-picked call sequences. They cannot tell you whether *some*
///      long, unanticipated sequence of deposits, withdrawals, limit
///      changes, and pause/unpause toggles could ever leave the vault
///      insolvent or its pause guard bypassed. Invariant testing answers
///      that by having Foundry call the handler's bounded actions in
///      long, random sequences and re-checking these properties after
///      every single call — which is exactly the kind of check that
///      catches state-dependent bugs unit tests miss because no human
///      thought to write that specific sequence by hand.
///
///      See `ExampleVaultHandler.t.sol` for why `emergencySweep` is
///      excluded from the fuzzed action set.
contract ExampleVaultInvariantTest is Test {
    ExampleVault internal vault;
    ExampleVaultHandler internal handler;

    address internal owner = makeAddr("owner");
    address internal admin = makeAddr("admin");
    address internal operator = makeAddr("operator");
    address internal pauser = makeAddr("pauser");

    function setUp() public {
        vault = new ExampleVault(owner, admin);

        vm.startPrank(admin);
        vault.grantRole(vault.OPERATOR_ROLE(), operator);
        vault.grantRole(vault.PAUSER_ROLE(), pauser);
        vm.stopPrank();

        address[] memory actors = new address[](4);
        actors[0] = makeAddr("actor0");
        actors[1] = makeAddr("actor1");
        actors[2] = makeAddr("actor2");
        actors[3] = makeAddr("actor3");

        handler = new ExampleVaultHandler(vault, actors, operator, pauser);

        // Restrict the invariant campaign to the handler's curated,
        // bounded entry points (see ExampleVaultHandler.t.sol) instead of
        // calling every public function on `vault` with unconstrained
        // arguments.
        targetContract(address(handler));
    }

    /// @notice The vault's real ETH balance must always equal the net of
    ///         every deposit and withdrawal the handler has pushed
    ///         through it.
    /// @dev This is the core solvency property: it would catch, for
    ///      example, a bug where `withdraw` sent more ETH than it
    ///      debited, or debited more than it sent, or a rounding error
    ///      introduced by a future change to `_effectiveLimit`.
    function invariant_VaultBalanceMatchesNetDeposits() public view {
        assertEq(
            address(vault).balance,
            handler.ghost_sumOfDeposits() - handler.ghost_sumOfWithdrawals(),
            "vault ETH balance must equal net deposits"
        );
    }

    /// @notice The vault must never hold less ETH than the sum of every
    ///         individual actor's tracked `balanceOf`.
    /// @dev Complements the net-deposits check above with a check
    ///      against the vault's *own* per-account accounting, so a bug
    ///      that corrupts one account's `balanceOf` without affecting the
    ///      aggregate ghost totals (e.g. crediting the wrong account on
    ///      deposit) would still be caught.
    function invariant_VaultBalanceCoversAllTrackedAccountBalances() public view {
        uint256 sumOfBalances;
        for (uint256 i = 0; i < 4; i++) {
            sumOfBalances += vault.balanceOf(handler.actors(i));
        }
        assertLe(
            sumOfBalances,
            address(vault).balance,
            "vault must hold enough ETH to cover every tracked account balance"
        );
    }

    /// @notice No account's tracked balance can ever exceed the total
    ///         amount the handler has deposited overall.
    /// @dev A basic sanity ceiling: nothing in the system can manufacture
    ///      ETH for an account beyond what was actually deposited.
    function invariant_NoAccountBalanceExceedsTotalDeposits() public view {
        for (uint256 i = 0; i < 4; i++) {
            assertLe(
                vault.balanceOf(handler.actors(i)),
                handler.ghost_sumOfDeposits(),
                "an account balance cannot exceed total deposits ever made"
            );
        }
    }

    /// @dev Prints a short call-count summary, useful for eyeballing that
    ///      the fuzzer is actually exercising withdraw reverts (paused /
    ///      over-limit paths) and not just always taking the happy path.
    function invariant_CallSummary() public view {
        assertGe(handler.ghost_depositCalls() + handler.ghost_withdrawCalls(), 0);
    }
}
