// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title ReentrancyGuard
/// @author Solidity Security Toolkit
/// @notice A minimal reentrancy guard: a `nonReentrant` modifier that
///         prevents a guarded function from being re-entered while it is
///         already executing.
/// @dev WHY THIS FILE EXISTS
///      Reentrancy is one of the oldest and still most common classes of
///      smart contract exploit (The DAO, and countless vaults/lending
///      markets since). Any contract that performs an external call
///      (transferring ETH or tokens) before or after mutating its own
///      state is a candidate. Rather than have every contract in this
///      toolkit re-derive its own guard — and risk a subtle bug in the
///      derivation — this module exists as the single audited
///      implementation to inherit.
///
///      DESIGN NOTES
///      - Uses a `uint256` status flag (`NOT_ENTERED` / `ENTERED`) rather
///        than a `bool`. Flipping a non-zero value to a different
///        non-zero value costs less gas than flipping `false`/`true`,
///        because writing zero to a previously non-zero slot triggers a
///        more expensive SSTORE than writing between two non-zero
///        values. This is the same technique used by OpenZeppelin's
///        `ReentrancyGuard` and is considered current best practice.
///      - The guard is *per-contract*, not per-function: entering any
///        `nonReentrant` function blocks re-entering any other
///        `nonReentrant` function on the same contract for the duration
///        of the outer call. This is deliberately conservative — a
///        finer-grained (per-function) guard is more complex and easier
///        to misuse (e.g. accidentally allowing a cross-function
///        reentrancy the author didn't consider).
///
///      HOW IT IS USED
///      Inherit `ReentrancyGuard` and add `nonReentrant` to any function
///      that makes an external call and must not be re-entered. See
///      `src/examples/ExampleVault.sol`, whose `withdraw` function is
///      guarded this way.
abstract contract ReentrancyGuard {
    // ---------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------

    uint256 private constant NOT_ENTERED = 1;
    uint256 private constant ENTERED = 2;

    uint256 private _status;

    // ---------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------

    /// @notice Reverts when a `nonReentrant` function is called while
    ///         another `nonReentrant` function on the same contract is
    ///         already executing.
    error ReentrancyGuardReentrantCall();

    // ---------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------

    constructor() {
        _status = NOT_ENTERED;
    }

    // ---------------------------------------------------------------------
    // Modifier
    // ---------------------------------------------------------------------

    /// @notice Prevents a function from being re-entered while it is
    ///         still executing (directly, or via a call chain that loops
    ///         back into this contract).
    modifier nonReentrant() {
        _nonReentrantBefore();
        _;
        _nonReentrantAfter();
    }

    // ---------------------------------------------------------------------
    // View function
    // ---------------------------------------------------------------------

    /// @notice Returns whether a `nonReentrant` call is currently in
    ///         progress on this contract. Exposed primarily for testing;
    ///         downstream contracts generally shouldn't need to branch on
    ///         this directly.
    function _reentrancyGuardEntered() internal view returns (bool) {
        return _status == ENTERED;
    }

    // ---------------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------------

    function _nonReentrantBefore() private {
        if (_status == ENTERED) revert ReentrancyGuardReentrantCall();
        _status = ENTERED;
    }

    function _nonReentrantAfter() private {
        _status = NOT_ENTERED;
    }
}
