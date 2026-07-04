// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title Ownable
/// @author Solidity Security Toolkit
/// @notice A minimal, single-owner access control primitive with a
///         two-step ownership transfer flow.
/// @dev WHY THIS FILE EXISTS
///      Almost every non-trivial contract needs a single privileged
///      address for admin-only actions (pausing, upgrades, parameter
///      changes). Re-implementing this from scratch in every project is
///      both wasted effort and a recurring source of bugs. This module
///      exists to be the one audited, reusable implementation that the
///      rest of this toolkit (and any downstream contract) inherits from.
///
///      WHY TWO-STEP TRANSFER, NOT ONE-STEP
///      A naive `transferOwnership(newOwner)` that immediately overwrites
///      `owner` is a classic footgun: a single typo'd address (or a copy
///      of an address on the wrong chain) permanently and irrecoverably
///      bricks ownership of the contract. Splitting the transfer into
///      "propose" (`transferOwnership`) and "accept" (`acceptOwnership`)
///      means the new owner must control the proposed address and
///      affirmatively claim it, so mistakes are caught before they become
///      permanent. This mirrors the pattern used by OpenZeppelin's
///      `Ownable2Step` and is considered current best practice.
///
///      HOW IT IS USED
///      Inherit from `Ownable` and pass the initial owner to the
///      constructor. Guard privileged functions with the `onlyOwner`
///      modifier. See `src/examples/ExampleVault.sol` for a worked
///      example.
abstract contract Ownable {
    // ---------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------

    /// @notice The current owner of the contract.
    address private _owner;

    /// @notice The address that has been proposed as the next owner but
    ///         has not yet accepted the role.
    /// @dev Zero address means "no pending transfer".
    address private _pendingOwner;

    // ---------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------

    /// @notice Emitted when a new owner is proposed via `transferOwnership`.
    /// @param previousOwner The current owner at the time of proposal.
    /// @param newOwner The address proposed to become the next owner.
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);

    /// @notice Emitted when ownership actually changes hands, i.e. after
    ///         the pending owner calls `acceptOwnership`, or when ownership
    ///         is renounced.
    /// @param previousOwner The owner before the change.
    /// @param newOwner The owner after the change (zero address if renounced).
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    // ---------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------

    /// @notice Reverts when `account` calls an `onlyOwner` function but is
    ///         not the current owner.
    error OwnableUnauthorizedAccount(address account);

    /// @notice Reverts when a proposed or initial owner is invalid
    ///         (currently: the zero address).
    error OwnableInvalidOwner(address owner);

    /// @notice Reverts when `acceptOwnership` is called by an address that
    ///         is not the currently pending owner.
    error OwnableInvalidPendingOwner(address account);

    // ---------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------

    /// @notice Sets the initial owner of the contract.
    /// @param initialOwner The address to install as the first owner.
    /// @dev Reverts if `initialOwner` is the zero address, which would
    ///      otherwise permanently lock every `onlyOwner` function.
    constructor(address initialOwner) {
        if (initialOwner == address(0)) revert OwnableInvalidOwner(address(0));
        _transferOwnership(initialOwner);
    }

    // ---------------------------------------------------------------------
    // Modifiers
    // ---------------------------------------------------------------------

    /// @notice Restricts a function to the current owner.
    modifier onlyOwner() {
        _checkOwner();
        _;
    }

    // ---------------------------------------------------------------------
    // View functions
    // ---------------------------------------------------------------------

    /// @notice Returns the current owner.
    function owner() public view virtual returns (address) {
        return _owner;
    }

    /// @notice Returns the address proposed to become the next owner, or
    ///         the zero address if no transfer is pending.
    function pendingOwner() public view virtual returns (address) {
        return _pendingOwner;
    }

    // ---------------------------------------------------------------------
    // Owner-gated actions
    // ---------------------------------------------------------------------

    /// @notice Step 1 of 2: propose `newOwner` as the next owner.
    /// @dev Does not change `owner()` yet — the proposal only takes effect
    ///      once `newOwner` calls `acceptOwnership`. Overwrites any
    ///      previously pending proposal.
    /// @param newOwner The address to propose as the next owner.
    function transferOwnership(address newOwner) public virtual onlyOwner {
        if (newOwner == address(0)) revert OwnableInvalidOwner(newOwner);
        _pendingOwner = newOwner;
        emit OwnershipTransferStarted(_owner, newOwner);
    }

    /// @notice Irreversibly removes the owner, permanently disabling every
    ///         `onlyOwner` function.
    /// @dev Deliberately kept as an explicit, separate action from
    ///      `transferOwnership` so it cannot be triggered by a mistaken
    ///      transfer to the zero address.
    function renounceOwnership() public virtual onlyOwner {
        _pendingOwner = address(0);
        _transferOwnership(address(0));
    }

    // ---------------------------------------------------------------------
    // Pending-owner-gated action
    // ---------------------------------------------------------------------

    /// @notice Step 2 of 2: accept a pending ownership proposal.
    /// @dev Must be called by the address currently stored in
    ///      `pendingOwner`. Completing this call is what actually updates
    ///      `owner()`.
    function acceptOwnership() public virtual {
        if (msg.sender != _pendingOwner) revert OwnableInvalidPendingOwner(msg.sender);
        _transferOwnership(msg.sender);
    }

    // ---------------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------------

    /// @dev Reverts if `msg.sender` is not the current owner. Split out
    ///      from the `onlyOwner` modifier so subclasses can reuse the
    ///      check (e.g. in a function with additional custom modifiers)
    ///      without duplicating the revert logic.
    function _checkOwner() internal view virtual {
        if (owner() != msg.sender) revert OwnableUnauthorizedAccount(msg.sender);
    }

    /// @dev Unconditionally sets `_owner` to `newOwner` and clears any
    ///      pending proposal, emitting `OwnershipTransferred`. Internal
    ///      because callers must first perform whatever validation is
    ///      appropriate for their call site (see `transferOwnership`,
    ///      `acceptOwnership`, `renounceOwnership`, and the constructor).
    function _transferOwnership(address newOwner) internal virtual {
        address previousOwner = _owner;
        _owner = newOwner;
        delete _pendingOwner;
        emit OwnershipTransferred(previousOwner, newOwner);
    }
}
