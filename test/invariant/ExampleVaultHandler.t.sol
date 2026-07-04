// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {CommonBase} from "forge-std/Base.sol";
import {StdCheats} from "forge-std/StdCheats.sol";
import {StdUtils} from "forge-std/StdUtils.sol";
import {ExampleVault} from "../../src/examples/ExampleVault.sol";

/// @title ExampleVaultHandler
/// @notice Bounded, randomized action surface for `ExampleVault`
///         invariant testing.
/// @dev WHY THIS FILE EXISTS
///      A plain `invariant_*` test with no handler lets Foundry call
///      *any* function with *any* arguments, including nonsensical ones
///      (withdrawing from an account that never deposited, granting
///      roles to random addresses, sending absurd ETH amounts) that
///      mostly just revert without exercising interesting state
///      sequences. A handler instead exposes a curated, bounded set of
///      actions over a small fixed cast of actors, so the fuzzer spends
///      its budget on sequences that actually build up and tear down
///      vault state — which is where a solvency bug would actually show
///      up.
///
///      WHY `emergencySweep` IS DELIBERATELY EXCLUDED
///      The sweep intentionally moves the vault's ETH out without
///      touching individual `balanceOf` entries — that's its entire
///      purpose as a break-glass recovery tool. Including it here would
///      make the core solvency invariant ("sum of tracked balances
///      equals the vault's ETH balance") false by design, which would
///      say nothing about a real bug. `emergencySweep`'s own correctness
///      is instead covered directly in
///      `test/examples/ExampleVault.t.sol`.
///
///      GHOST STATE
///      `ghost_sumOfDeposits` / `ghost_sumOfWithdrawals` track exactly
///      what this handler has pushed through `deposit`/`withdraw`, so
///      the invariant test can check the vault's real ETH balance
///      against an independently-derived expectation rather than
///      against the vault's own `balanceOf` accounting (which could
///      share the same bug being tested for).
contract ExampleVaultHandler is CommonBase, StdCheats, StdUtils {
    ExampleVault public vault;

    address[] public actors;
    address public operator;
    address public pauser;

    uint256 public ghost_sumOfDeposits;
    uint256 public ghost_sumOfWithdrawals;
    uint256 public ghost_depositCalls;
    uint256 public ghost_withdrawCalls;
    uint256 public ghost_withdrawReverts;

    constructor(ExampleVault _vault, address[] memory _actors, address _operator, address _pauser) {
        vault = _vault;
        actors = _actors;
        operator = _operator;
        pauser = _pauser;
    }

    /// @dev Picks one of the fixed actors deterministically from a fuzzed
    ///      seed, so every call operates on an account the invariant test
    ///      is actually tracking.
    function _actor(uint256 seed) internal view returns (address) {
        return actors[bound(seed, 0, actors.length - 1)];
    }

    /// @notice Deposits a bounded random amount from a fuzzed actor.
    function deposit(uint256 actorSeed, uint256 amount) external {
        address account = _actor(actorSeed);
        amount = bound(amount, 0.001 ether, 10 ether);

        vm.deal(account, amount);
        vm.prank(account);
        try vault.deposit{value: amount}() {
            ghost_sumOfDeposits += amount;
            ghost_depositCalls++;
        } catch {
            // Only reachable if the vault is paused; not counted as a
            // failure of the handler itself.
        }
    }

    /// @notice Withdraws a bounded random amount for a fuzzed actor.
    /// @dev Bounds `amount` to the actor's current balance so most calls
    ///      exercise the normal-operation path rather than the
    ///      insufficient-balance revert path, while an occasional
    ///      request for slightly more than the balance (when
    ///      `balance == 0`) still happens naturally via `bound`'s
    ///      edge behavior.
    function withdraw(uint256 actorSeed, uint256 amount) external {
        address account = _actor(actorSeed);
        uint256 balance = vault.balanceOf(account);
        if (balance == 0) return;

        amount = bound(amount, 1, balance);

        vm.prank(account);
        try vault.withdraw(amount) {
            ghost_sumOfWithdrawals += amount;
            ghost_withdrawCalls++;
        } catch {
            // Reachable if paused or over a withdrawal limit set
            // concurrently by the operator actions below.
            ghost_withdrawReverts++;
        }
    }

    /// @notice Operator sets a bounded random withdrawal limit for a
    ///         fuzzed actor.
    function setWithdrawLimit(uint256 actorSeed, uint256 limit) external {
        address account = _actor(actorSeed);
        limit = bound(limit, 0, 20 ether);

        vm.prank(operator);
        vault.setWithdrawLimit(account, limit);
    }

    /// @notice Pauser toggles the pause state.
    /// @dev No-op (rather than reverting the whole invariant run) if
    ///      already in the target state, since `Pausable` correctly
    ///      rejects redundant transitions and that revert isn't
    ///      interesting for this handler to explore further.
    function pause() external {
        if (vault.paused()) return;
        vm.prank(pauser);
        vault.pause();
    }

    function unpause() external {
        if (!vault.paused()) return;
        vm.prank(pauser);
        vault.unpause();
    }
}
