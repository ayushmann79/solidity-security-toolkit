// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {AccessControl} from "../access/AccessControl.sol";

/// @title TimelockController
/// @author Solidity Security Toolkit
/// @notice A minimal timelock: privileged calls must be scheduled, wait
///         out a minimum delay, and only then be executed — giving
///         anyone watching the chain a guaranteed window to react before
///         a sensitive action takes effect.
/// @dev WHY THIS FILE EXISTS
///      `Ownable` and `AccessControl` both answer "who can act"; neither
///      answers "how much warning does everyone else get before that
///      action lands". For genuinely sensitive operations — upgrading a
///      contract, changing a fee, replacing an oracle — an instantly
///      effective privileged call is a single point of failure: a
///      compromised key can act with zero warning. Routing such calls
///      through a timelock means even a fully compromised proposer key
///      cannot cause immediate, silent damage; the community/other
///      signers have `minDelay` to notice and, if governed by e.g. a
///      multisig `CANCELLER_ROLE`, to cancel it.
///
///      DESIGN NOTES
///      - **Three roles, separated on purpose:** `PROPOSER_ROLE` can
///        schedule, `EXECUTOR_ROLE` can execute once ready, and
///        `CANCELLER_ROLE` can cancel a pending (not yet executed)
///        operation. Splitting these means a compromised proposer key
///        alone cannot also force-execute early or prevent cancellation.
///        (A single address can hold more than one role if the deployer
///        prefers a simpler operational model — this module doesn't
///        force separation, it just makes it possible.)
///      - **Self-administration for `minDelay`:** `updateDelay` can only
///        be called by the timelock contract itself, i.e. only via a
///        scheduled-and-executed timelock operation targeting the
///        timelock's own address. This mirrors OpenZeppelin's
///        `TimelockController` and ensures even *changing the delay*
///        goes through the delay.
///      - **Operations are identified by a hash** of
///        `(target, value, data, predecessor, salt)`, so the same
///        logical call can be distinguished across separate proposals by
///        varying `salt`, and `predecessor` lets a proposer express "do
///        not execute this until operation X has executed", for
///        ordering dependent actions.
///
///      HOW IT IS USED
///      Deploy, grant `PROPOSER_ROLE`/`EXECUTOR_ROLE`/`CANCELLER_ROLE` as
///      appropriate (e.g. a multisig as proposer, `address(0)` is
///      deliberately *not* supported as "anyone can execute" in this
///      minimal version — grant `EXECUTOR_ROLE` explicitly), then
///      `schedule` a call, wait `minDelay`, and `execute` it.
abstract contract TimelockController is AccessControl {
    // ---------------------------------------------------------------------
    // Roles
    // ---------------------------------------------------------------------

    bytes32 public constant PROPOSER_ROLE = keccak256("PROPOSER_ROLE");
    bytes32 public constant EXECUTOR_ROLE = keccak256("EXECUTOR_ROLE");
    bytes32 public constant CANCELLER_ROLE = keccak256("CANCELLER_ROLE");

    // ---------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------

    /// @dev Sentinel stored for an operation's timestamp once executed,
    ///      distinguishing "done" from "never scheduled" (0) and from a
    ///      real future-ready timestamp (always > 1 in practice).
    uint256 private constant _DONE_TIMESTAMP = 1;

    // ---------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------

    /// @notice The minimum delay, in seconds, between scheduling and
    ///         executing any operation.
    uint256 public minDelay;

    /// @dev operation id => ready timestamp (0 = never scheduled,
    ///      1 = executed, >1 = the timestamp at/after which it may run).
    mapping(bytes32 id => uint256) private _timestamps;

    // ---------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------

    event CallScheduled(
        bytes32 indexed id,
        address indexed target,
        uint256 value,
        bytes data,
        bytes32 predecessor,
        uint256 delay
    );
    event CallExecuted(bytes32 indexed id, address indexed target, uint256 value, bytes data);
    event CallCancelled(bytes32 indexed id);
    event MinDelayChanged(uint256 oldDelay, uint256 newDelay);

    // ---------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------

    error TimelockInsufficientDelay(uint256 provided, uint256 minimum);
    error TimelockOperationAlreadyScheduled(bytes32 id);
    error TimelockOperationNotReady(bytes32 id);
    error TimelockOperationNotPending(bytes32 id);
    error TimelockPredecessorNotDone(bytes32 predecessor);
    error TimelockUnauthorizedCaller(address caller);
    error TimelockCallReverted(bytes32 id);

    // ---------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------

    constructor(uint256 initialMinDelay) {
        minDelay = initialMinDelay;
        emit MinDelayChanged(0, initialMinDelay);
    }

    // ---------------------------------------------------------------------
    // View functions
    // ---------------------------------------------------------------------

    /// @notice Derives the operation id for a given call.
    function hashOperation(
        address target,
        uint256 value,
        bytes calldata data,
        bytes32 predecessor,
        bytes32 salt
    ) public pure virtual returns (bytes32) {
        return keccak256(abi.encode(target, value, data, predecessor, salt));
    }

    /// @notice Returns the stored ready-timestamp for `id` (0 if never scheduled).
    function getTimestamp(bytes32 id) public view virtual returns (uint256) {
        return _timestamps[id];
    }

    /// @notice Whether `id` has been scheduled and not yet executed or cancelled.
    function isOperationPending(bytes32 id) public view virtual returns (bool) {
        return _timestamps[id] > _DONE_TIMESTAMP;
    }

    /// @notice Whether `id` is pending and its delay has elapsed.
    function isOperationReady(bytes32 id) public view virtual returns (bool) {
        uint256 ts = _timestamps[id];
        return ts > _DONE_TIMESTAMP && ts <= block.timestamp;
    }

    /// @notice Whether `id` has already been executed.
    function isOperationDone(bytes32 id) public view virtual returns (bool) {
        return _timestamps[id] == _DONE_TIMESTAMP;
    }

    // ---------------------------------------------------------------------
    // PROPOSER_ROLE actions
    // ---------------------------------------------------------------------

    /// @notice Schedules a call to be executable after `delay` seconds.
    /// @param target The address to call on execution.
    /// @param value The ETH value to send with the call.
    /// @param data The calldata for the call.
    /// @param predecessor An operation id that must be done first, or
    ///        `bytes32(0)` for no dependency.
    /// @param salt Arbitrary value distinguishing this proposal from any
    ///        other with the same `(target, value, data, predecessor)`.
    /// @param delay Must be `>= minDelay`.
    function schedule(
        address target,
        uint256 value,
        bytes calldata data,
        bytes32 predecessor,
        bytes32 salt,
        uint256 delay
    ) external virtual onlyRole(PROPOSER_ROLE) returns (bytes32 id) {
        if (delay < minDelay) revert TimelockInsufficientDelay(delay, minDelay);

        id = hashOperation(target, value, data, predecessor, salt);
        if (_timestamps[id] != 0) revert TimelockOperationAlreadyScheduled(id);

        _timestamps[id] = block.timestamp + delay;
        emit CallScheduled(id, target, value, data, predecessor, delay);
    }

    // ---------------------------------------------------------------------
    // CANCELLER_ROLE action
    // ---------------------------------------------------------------------

    /// @notice Cancels a pending (not yet executed) operation.
    function cancel(bytes32 id) external virtual onlyRole(CANCELLER_ROLE) {
        if (!isOperationPending(id)) revert TimelockOperationNotPending(id);
        delete _timestamps[id];
        emit CallCancelled(id);
    }

    // ---------------------------------------------------------------------
    // EXECUTOR_ROLE action
    // ---------------------------------------------------------------------

    /// @notice Executes a previously scheduled call once its delay has elapsed.
    /// @dev Marks the operation done *before* making the external call
    ///      (checks-effects-interactions), so the call itself cannot
    ///      re-execute the same operation id via reentrancy.
    function execute(
        address target,
        uint256 value,
        bytes calldata data,
        bytes32 predecessor,
        bytes32 salt
    ) external payable virtual onlyRole(EXECUTOR_ROLE) {
        bytes32 id = hashOperation(target, value, data, predecessor, salt);
        if (!isOperationReady(id)) revert TimelockOperationNotReady(id);
        if (predecessor != bytes32(0) && !isOperationDone(predecessor)) {
            revert TimelockPredecessorNotDone(predecessor);
        }

        _timestamps[id] = _DONE_TIMESTAMP;

        (bool ok,) = target.call{value: value}(data);
        if (!ok) revert TimelockCallReverted(id);

        emit CallExecuted(id, target, value, data);
    }

    // ---------------------------------------------------------------------
    // Self-administration
    // ---------------------------------------------------------------------

    /// @notice Updates `minDelay`. Callable only by the timelock itself,
    ///         i.e. only via a scheduled-and-executed operation targeting
    ///         this contract's own address (see contract NatSpec).
    function updateDelay(uint256 newDelay) external virtual {
        if (msg.sender != address(this)) revert TimelockUnauthorizedCaller(msg.sender);
        emit MinDelayChanged(minDelay, newDelay);
        minDelay = newDelay;
    }

    // ---------------------------------------------------------------------
    // ETH receipt
    // ---------------------------------------------------------------------

    /// @dev Allows the timelock to hold ETH so that scheduled operations
    ///      with a non-zero `value` can be funded and executed.
    receive() external payable virtual {}
}
