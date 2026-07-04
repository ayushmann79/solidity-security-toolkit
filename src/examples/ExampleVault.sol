// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Ownable} from "../access/Ownable.sol";
import {AccessControl} from "../access/AccessControl.sol";
import {Pausable} from "../utils/Pausable.sol";
import {ReentrancyGuard} from "../utils/ReentrancyGuard.sol";

/// @title ExampleVault
/// @author Solidity Security Toolkit
/// @notice A minimal ETH vault demonstrating how `Ownable`,
///         `AccessControl`, `Pausable`, and `ReentrancyGuard` compose in
///         a realistic contract.
/// @dev WHY THIS FILE EXISTS
///      Access control (and safety) modules are only useful if it's
///      obvious how to wire them into a real contract correctly. This
///      example exists as living documentation: it is compiled and
///      tested/fuzzed/invariant-tested alongside the toolkit itself, so
///      it can never silently drift out of date with the modules'
///      actual APIs the way a README code snippet could.
///
///      WHY EACH MODULE IS HERE
///        - `Ownable` supplies a single, rarely-used "break glass"
///          authority (the `owner`) for the emergency sweep. Ownership
///          is meant to sit with something high-friction to use, like a
///          multisig or timelock, and its two-step transfer protects
///          that address from being lost to a typo.
///        - `AccessControl` supplies day-to-day, higher-frequency,
///          multi-holder permissions: many addresses can hold
///          `OPERATOR_ROLE` to service withdrawal limits, and a
///          separate `PAUSER_ROLE` can halt the vault without being
///          able to touch funds or limits at all. Modeling this with a
///          single `Ownable` address would force one of two bad
///          outcomes: over-privileging the pauser, or funneling every
///          routine action through the same rarely-used owner key.
///        - `Pausable` factors out the emergency-stop state machine
///          (Phase 1 had this hand-rolled directly in this contract;
///          Phase 3 replaced it with the reusable module so the pattern
///          is written and tested once, not per-contract).
///        - `ReentrancyGuard` guards `withdraw`, the one function here
///          that both mutates state and makes an external call to an
///          address the vault does not control.
///
///      This is intentionally simple (no yield, no shares, no external
///      calls to other protocols) so the *access control and safety
///      wiring* stays the focus rather than the vault mechanics.
contract ExampleVault is Ownable, AccessControl, Pausable, ReentrancyGuard {
    // ---------------------------------------------------------------------
    // Roles
    // ---------------------------------------------------------------------

    /// @notice May adjust each depositor's per-transaction withdrawal
    ///         limit via `setWithdrawLimit`.
    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE");

    /// @notice May halt/resume deposits and withdrawals via `pause` /
    ///         `unpause`, but cannot move funds or change limits.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    // ---------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------

    /// @notice Each depositor's current ETH balance in the vault.
    mapping(address account => uint256 balance) public balanceOf;

    /// @notice Per-account cap on how much can be withdrawn in a single
    ///         `withdraw` call. Zero means "no custom limit set", in
    ///         which case `withdraw` falls back to the account's full
    ///         balance (see `_effectiveLimit`).
    mapping(address account => uint256 limit) public withdrawLimitOf;

    // ---------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);
    event WithdrawLimitSet(address indexed account, uint256 limit);
    event EmergencySwept(address indexed to, uint256 amount);

    // ---------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------

    error ZeroAmount();
    error InsufficientBalance(uint256 requested, uint256 available);
    error ExceedsWithdrawLimit(uint256 requested, uint256 limit);
    error EthTransferFailed();

    // ---------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------

    /// @param initialOwner Address to install as the `Ownable` owner
    ///        (intended to be a multisig/timelock; see contract NatSpec).
    /// @param initialAdmin Address granted `DEFAULT_ADMIN_ROLE`, and thus
    ///        able to grant/revoke `OPERATOR_ROLE` and `PAUSER_ROLE`.
    ///        May be the same or different address as `initialOwner`
    ///        depending on the deployer's operational security model.
    constructor(address initialOwner, address initialAdmin) Ownable(initialOwner) {
        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin);
    }

    // ---------------------------------------------------------------------
    // User actions
    // ---------------------------------------------------------------------

    /// @notice Deposits `msg.value` ETH into the caller's vault balance.
    function deposit() external payable whenNotPaused {
        if (msg.value == 0) revert ZeroAmount();
        balanceOf[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Withdraws `amount` ETH from the caller's vault balance.
    /// @dev Follows checks-effects-interactions (balance is debited
    ///      before the external ETH transfer) *and* is guarded by
    ///      `nonReentrant`, deliberately in combination: CEI alone is
    ///      normally sufficient here, but layering the guard removes any
    ///      reliance on every future edit preserving that ordering
    ///      exactly, and costs one warm SSTORE per call.
    /// @param amount The amount of ETH (in wei) to withdraw.
    function withdraw(uint256 amount) external whenNotPaused nonReentrant {
        if (amount == 0) revert ZeroAmount();

        uint256 balance = balanceOf[msg.sender];
        if (amount > balance) revert InsufficientBalance(amount, balance);

        uint256 limit = _effectiveLimit(msg.sender, balance);
        if (amount > limit) revert ExceedsWithdrawLimit(amount, limit);

        balanceOf[msg.sender] = balance - amount;

        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert EthTransferFailed();

        emit Withdrawn(msg.sender, amount);
    }

    // ---------------------------------------------------------------------
    // OPERATOR_ROLE actions
    // ---------------------------------------------------------------------

    /// @notice Sets the maximum amount `account` may withdraw in a single
    ///         `withdraw` call. Pass `0` to remove the custom limit and
    ///         fall back to the account's full balance.
    /// @param account The depositor whose limit is being set.
    /// @param limit The new per-transaction withdrawal cap, in wei.
    function setWithdrawLimit(address account, uint256 limit) external onlyRole(OPERATOR_ROLE) {
        withdrawLimitOf[account] = limit;
        emit WithdrawLimitSet(account, limit);
    }

    // ---------------------------------------------------------------------
    // PAUSER_ROLE actions
    // ---------------------------------------------------------------------

    /// @notice Halts deposits and withdrawals.
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice Resumes deposits and withdrawals.
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    // ---------------------------------------------------------------------
    // Owner-only action
    // ---------------------------------------------------------------------

    /// @notice Emergency-sweeps the vault's entire ETH balance to the
    ///         owner, bypassing individual account balances and limits.
    /// @dev Deliberately gated by `Ownable`, not `AccessControl`: this is
    ///      a last-resort action (e.g. responding to a live exploit
    ///      elsewhere in the system) intended for a high-friction,
    ///      rarely-used key, not the more routinely-used operator/pauser
    ///      roles. It works even while paused, since pausing alone
    ///      cannot move already-deposited funds to safety. Guarded by
    ///      `nonReentrant` for the same reason as `withdraw`.
    function emergencySweep(address payable to) external onlyOwner nonReentrant {
        uint256 amount = address(this).balance;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert EthTransferFailed();
        emit EmergencySwept(to, amount);
    }

    // ---------------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------------

    /// @dev Returns the withdrawal cap that currently applies to
    ///      `account`: their custom limit if one has been set via
    ///      `setWithdrawLimit`, otherwise their full `balance`.
    function _effectiveLimit(address account, uint256 balance) internal view returns (uint256) {
        uint256 customLimit = withdrawLimitOf[account];
        return customLimit == 0 ? balance : customLimit;
    }
}
