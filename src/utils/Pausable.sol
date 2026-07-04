// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title Pausable
/// @author Solidity Security Toolkit
/// @notice A minimal emergency-stop primitive: an internal `paused` flag
///         plus `whenNotPaused` / `whenPaused` modifiers and internal
///         `_pause` / `_unpause` state transitions.
/// @dev WHY THIS FILE EXISTS
///      `ExampleVault` (Phase 1) originally hand-rolled its own `paused`
///      bool and `whenNotPaused` modifier directly. That's fine for one
///      contract, but duplicating it in every contract that needs an
///      emergency stop is exactly the kind of repeated, unaudited-per-copy
///      logic this toolkit exists to eliminate. This module factors that
///      pattern out so it is written, tested, and reviewed exactly once.
///
///      DESIGN NOTES
///      - Deliberately does **not** decide who is allowed to pause —
///        `_pause` / `_unpause` are `internal`, so the inheriting
///        contract wires them to whatever authorization it wants (e.g.
///        `AccessControl`'s `PAUSER_ROLE`, as `ExampleVault` does). This
///        keeps `Pausable` composable with either `Ownable` or
///        `AccessControl` (or a custom scheme) rather than baking in an
///        opinion about which.
///      - `whenPaused` is included alongside `whenNotPaused` because some
///        recovery actions (e.g. a guarded emergency withdrawal for
///        depositors) are only meant to be usable *while* paused.
///
///      HOW IT IS USED
///      Inherit `Pausable`, call `_pause()` / `_unpause()` from your own
///      access-controlled functions, and guard normal-operation functions
///      with `whenNotPaused`. See `src/examples/ExampleVault.sol`.
abstract contract Pausable {
    // ---------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------

    bool private _paused;

    // ---------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------

    /// @notice Emitted when the contract transitions into the paused state.
    event Paused(address indexed account);

    /// @notice Emitted when the contract transitions out of the paused state.
    event Unpaused(address indexed account);

    // ---------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------

    /// @notice Reverts when a `whenNotPaused` function is called while paused.
    error EnforcedPause();

    /// @notice Reverts when a `whenPaused` function is called while not paused.
    error ExpectedPause();

    // ---------------------------------------------------------------------
    // Modifiers
    // ---------------------------------------------------------------------

    /// @notice Restricts a function to only run while not paused.
    modifier whenNotPaused() {
        _requireNotPaused();
        _;
    }

    /// @notice Restricts a function to only run while paused.
    modifier whenPaused() {
        _requirePaused();
        _;
    }

    // ---------------------------------------------------------------------
    // View function
    // ---------------------------------------------------------------------

    /// @notice Returns whether the contract is currently paused.
    function paused() public view virtual returns (bool) {
        return _paused;
    }

    // ---------------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------------

    function _requireNotPaused() internal view virtual {
        if (paused()) revert EnforcedPause();
    }

    function _requirePaused() internal view virtual {
        if (!paused()) revert ExpectedPause();
    }

    /// @dev Transitions to paused. Internal and unguarded — the
    ///      inheriting contract must gate calls to this behind its own
    ///      authorization check.
    function _pause() internal virtual whenNotPaused {
        _paused = true;
        emit Paused(msg.sender);
    }

    /// @dev Transitions to unpaused. Internal and unguarded, for the same
    ///      reason as `_pause`.
    function _unpause() internal virtual whenPaused {
        _paused = false;
        emit Unpaused(msg.sender);
    }
}
