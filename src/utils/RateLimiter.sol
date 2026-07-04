// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title RateLimiter
/// @author Solidity Security Toolkit
/// @notice A generic sliding-window rate limiter: caps how much of an
///         arbitrary `uint256` quantity a given key (an address, a role,
///         a token id — whatever the inheriting contract chooses) can
///         consume within a rolling time window.
/// @dev WHY THIS FILE EXISTS
///      Access control answers "who is allowed to do this at all";
///      it says nothing about "how much, how fast". A single compromised
///      but otherwise-authorized operator key, or a legitimate operator
///      making a costly mistake, can still drain a system instantly if
///      nothing caps throughput. A rate limiter is a second, independent
///      layer of defense — the kind of control that turns "the operator
///      key got phished" into "the operator key got phished and capped
///      damage to one window's worth of limit" instead of a total loss.
///
///      DESIGN NOTES
///      - **Fixed window, not token bucket.** Each key has a
///        `windowStart` and `windowUsed`. When `consume` is called and
///        the current time has moved past `windowStart + windowSize`,
///        the window resets: `windowStart` snaps to the current
///        timestamp and `windowUsed` zeroes out. This is simpler and
///        cheaper than a token-bucket or true sliding-log approach, at
///        the cost of allowing up to `2x limit` to be consumed across a
///        window boundary (e.g. the full limit just before a reset, then
///        the full limit again just after). That trade-off is
///        deliberate: this module is meant as a coarse circuit breaker,
///        not a precise throughput guarantee — precise smoothing can be
///        layered on by a contract that needs it.
///      - **Keyed by `bytes32`**, not `address`, so it can rate-limit by
///        role, by asset id, by an address cast to `bytes32`, or by any
///        other identifier scheme the inheriting contract prefers.
///      - **`_setRateLimit` is internal**, consistent with the other
///        modules in this toolkit: this module has no opinion on who is
///        allowed to configure limits — wire it to `Ownable`,
///        `AccessControl`, or a custom scheme as appropriate.
///
///      HOW IT IS USED
///      Inherit `RateLimiter`, call `_setRateLimit(key, limit, windowSize)`
///      once per key you want to cap, and call `_consumeRateLimit(key, amount)`
///      at the point where that key's action actually happens (it
///      reverts if the action would exceed the remaining allowance for
///      the current window).
abstract contract RateLimiter {
    // ---------------------------------------------------------------------
    // Types
    // ---------------------------------------------------------------------

    struct RateLimit {
        /// @dev Maximum total `amount` consumable within one window.
        uint256 limit;
        /// @dev Length of one window, in seconds.
        uint256 windowSize;
        /// @dev Timestamp at which the current window started.
        uint256 windowStart;
        /// @dev Amount already consumed within the current window.
        uint256 windowUsed;
    }

    // ---------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------

    mapping(bytes32 key => RateLimit) private _rateLimits;

    // ---------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------

    /// @notice Emitted when a key's rate limit configuration is set or updated.
    event RateLimitSet(bytes32 indexed key, uint256 limit, uint256 windowSize);

    /// @notice Emitted whenever `amount` is successfully consumed against `key`.
    event RateLimitConsumed(bytes32 indexed key, uint256 amount, uint256 windowUsed);

    // ---------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------

    /// @notice Reverts when `amount` would push `key`'s usage in the
    ///         current window above its configured limit.
    error RateLimitExceeded(bytes32 key, uint256 requested, uint256 remaining);

    /// @notice Reverts when configuring a rate limit with a zero window
    ///         size, which would make every call start a "new" window
    ///         and defeat the limiter entirely.
    error InvalidRateLimitWindow();

    // ---------------------------------------------------------------------
    // View functions
    // ---------------------------------------------------------------------

    /// @notice Returns the full stored configuration/state for `key`.
    function getRateLimit(bytes32 key) public view virtual returns (RateLimit memory) {
        return _rateLimits[key];
    }

    /// @notice Returns how much of `key`'s limit remains available right
    ///         now, accounting for a window reset if one is due.
    function remainingRateLimit(bytes32 key) public view virtual returns (uint256) {
        RateLimit storage rl = _rateLimits[key];
        if (block.timestamp >= rl.windowStart + rl.windowSize) {
            return rl.limit;
        }
        return rl.limit - rl.windowUsed;
    }

    // ---------------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------------

    /// @dev Sets (or replaces) the rate limit configuration for `key` and
    ///      starts a fresh window immediately. Internal — see contract
    ///      NatSpec for why authorization is left to the inheriting
    ///      contract.
    function _setRateLimit(bytes32 key, uint256 limit, uint256 windowSize) internal virtual {
        if (windowSize == 0) revert InvalidRateLimitWindow();
        _rateLimits[key] =
            RateLimit({limit: limit, windowSize: windowSize, windowStart: block.timestamp, windowUsed: 0});
        emit RateLimitSet(key, limit, windowSize);
    }

    /// @dev Attempts to consume `amount` against `key`'s current window,
    ///      rolling the window over first if it has expired. Reverts
    ///      with `RateLimitExceeded` if `amount` would exceed the
    ///      remaining allowance. Internal — call this at the point in
    ///      your own function where the limited action actually occurs.
    function _consumeRateLimit(bytes32 key, uint256 amount) internal virtual {
        RateLimit storage rl = _rateLimits[key];

        if (block.timestamp >= rl.windowStart + rl.windowSize) {
            rl.windowStart = block.timestamp;
            rl.windowUsed = 0;
        }

        uint256 remaining = rl.limit - rl.windowUsed;
        if (amount > remaining) revert RateLimitExceeded(key, amount, remaining);

        rl.windowUsed += amount;
        emit RateLimitConsumed(key, amount, rl.windowUsed);
    }
}
