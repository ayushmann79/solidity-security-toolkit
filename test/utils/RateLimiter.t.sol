// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {RateLimiter} from "../../src/utils/RateLimiter.sol";

/// @title RateLimiterHarness
/// @dev Exposes `_setRateLimit`/`_consumeRateLimit` (internal by design)
///      as unguarded external wrappers, keyed by a plain `address` cast
///      to `bytes32`, so the limiter's own logic can be tested without
///      an unrelated authorization scheme in the way.
contract RateLimiterHarness is RateLimiter {
    function setLimit(address key, uint256 limit, uint256 windowSize) external {
        _setRateLimit(bytes32(uint256(uint160(key))), limit, windowSize);
    }

    function consume(address key, uint256 amount) external {
        _consumeRateLimit(bytes32(uint256(uint160(key))), amount);
    }

    function remaining(address key) external view returns (uint256) {
        return remainingRateLimit(bytes32(uint256(uint160(key))));
    }
}

/// @title RateLimiterTest
/// @notice Unit and fuzz tests for `src/utils/RateLimiter.sol`.
/// @dev WHY THIS FILE EXISTS
///      A rate limiter is a defense-in-depth control specifically meant
///      to hold even when other assumptions fail (e.g. a compromised
///      operator key). A limiter with an off-by-one that allows slightly
///      more than its configured cap, or one that never resets and
///      permanently locks a key out, both defeat its purpose in opposite
///      directions. These tests pin down: enforcement at exactly the
///      limit, window rollover timing, and independence between keys.
contract RateLimiterTest is Test {
    RateLimiterHarness internal rl;
    address internal keyA = makeAddr("keyA");
    address internal keyB = makeAddr("keyB");

    function setUp() public {
        rl = new RateLimiterHarness();
    }

    function test_RevertWhen_ConfiguringZeroWindow() public {
        vm.expectRevert(RateLimiter.InvalidRateLimitWindow.selector);
        rl.setLimit(keyA, 100, 0);
    }

    function test_FreshKey_AllowsUpToTheLimit() public {
        rl.setLimit(keyA, 100, 1 days);
        rl.consume(keyA, 100);
        assertEq(rl.remaining(keyA), 0);
    }

    function test_RevertWhen_ConsumingOverTheLimitInOneCall() public {
        rl.setLimit(keyA, 100, 1 days);
        vm.expectRevert(
            abi.encodeWithSelector(
                RateLimiter.RateLimitExceeded.selector,
                bytes32(uint256(uint160(keyA))),
                101,
                100
            )
        );
        rl.consume(keyA, 101);
    }

    function test_RevertWhen_CumulativeConsumptionExceedsLimit() public {
        rl.setLimit(keyA, 100, 1 days);
        rl.consume(keyA, 60);
        assertEq(rl.remaining(keyA), 40);

        vm.expectRevert(
            abi.encodeWithSelector(
                RateLimiter.RateLimitExceeded.selector,
                bytes32(uint256(uint160(keyA))),
                41,
                40
            )
        );
        rl.consume(keyA, 41);
    }

    function test_WindowResets_AfterWindowSizeElapses() public {
        rl.setLimit(keyA, 100, 1 hours);
        rl.consume(keyA, 100);
        assertEq(rl.remaining(keyA), 0);

        vm.warp(block.timestamp + 1 hours);

        assertEq(rl.remaining(keyA), 100, "window should have fully reset");
        rl.consume(keyA, 100);
        assertEq(rl.remaining(keyA), 0);
    }

    function test_WindowDoesNotResetBeforeItElapses() public {
        rl.setLimit(keyA, 100, 1 hours);
        rl.consume(keyA, 100);

        vm.warp(block.timestamp + 1 hours - 1);

        assertEq(rl.remaining(keyA), 0, "window must not reset early");
        vm.expectRevert(
            abi.encodeWithSelector(
                RateLimiter.RateLimitExceeded.selector, bytes32(uint256(uint160(keyA))), 1, 0
            )
        );
        rl.consume(keyA, 1);
    }

    function test_KeysAreIndependent() public {
        rl.setLimit(keyA, 100, 1 days);
        rl.setLimit(keyB, 50, 1 days);

        rl.consume(keyA, 100);

        assertEq(rl.remaining(keyA), 0);
        assertEq(rl.remaining(keyB), 50, "keyB's limit must be unaffected by keyA's usage");
    }

    function test_ReconfiguringLimit_StartsFreshWindow() public {
        rl.setLimit(keyA, 100, 1 days);
        rl.consume(keyA, 100);

        // Reconfiguring (even to the same limit) is defined to start a
        // fresh window immediately, per `_setRateLimit`'s NatSpec.
        rl.setLimit(keyA, 100, 1 days);
        assertEq(rl.remaining(keyA), 100);
    }

    function testFuzz_NeverAllowsConsumptionAboveLimitWithinAWindow(
        uint128 limit,
        uint128 firstAmount,
        uint128 secondAmount
    ) public {
        vm.assume(limit > 0);
        rl.setLimit(keyA, limit, 1 days);

        firstAmount = uint128(bound(firstAmount, 0, limit));
        rl.consume(keyA, firstAmount);

        uint256 remaining = rl.remaining(keyA);
        if (secondAmount > remaining) {
            vm.expectRevert(
                abi.encodeWithSelector(
                    RateLimiter.RateLimitExceeded.selector,
                    bytes32(uint256(uint160(keyA))),
                    secondAmount,
                    remaining
                )
            );
            rl.consume(keyA, secondAmount);
        } else {
            rl.consume(keyA, secondAmount);
            assertEq(rl.remaining(keyA), remaining - secondAmount);
        }
    }
}
